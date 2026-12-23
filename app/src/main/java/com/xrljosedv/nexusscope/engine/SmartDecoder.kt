package com.xrljosedv.nexusscope.engine

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLDecoder

object SmartDecoder {

    data class DecodeResult(val method: String, val output: String)

    private val B64_CANDIDATE_RE = Regex("""^[A-Za-z0-9+/_-]{12,}={0,2}$""")
    private val HEX_CANDIDATE_RE = Regex("""^[0-9a-fA-F]{10,}$""")
    private val ESCAPE_RE = Regex("""\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})""")
    private val CHARCODE_RE = Regex("""String\.fromCharCode\s*\(\s*([\d\s,]{5,400})\s*\)""")
    private val ATOB_RE = Regex("""atob\s*\(\s*["']([A-Za-z0-9+/=_-]{12,})["']\s*\)""")

    fun smartDecode(input: String): List<DecodeResult> {
        val s = input.trim()
        if (s.isEmpty()) return emptyList()
        val out = ArrayList<DecodeResult>()
        fun add(method: String, value: String) {
            val v = value.trim()
            if (v.isNotEmpty() && v != s && v.any { it.code in 32..126 }) {
                out.add(DecodeResult(method, v.take(8000)))
            }
        }

        try {
            if (s.contains('%') || s.contains('+')) {
                val ud = URLDecoder.decode(s, "UTF-8")
                if (ud != s) add("URL-decode", ud)
            }
        } catch (_: Exception) {}

        try {
            if (B64_CANDIDATE_RE.matches(s) && !PatternEngine.isJwt(s)) {
                val norm = s.replace('-', '+').replace('_', '/')
                val padded = norm + "=".repeat((4 - norm.length % 4) % 4)
                val decoded = String(Base64.decode(padded, Base64.DEFAULT), Charsets.UTF_8)
                val printableRatio = decoded.count { it.code in 32..126 || it == '\n' || it == '\r' || it == '\t' }.toFloat() / maxOf(1, decoded.length)
                if (printableRatio > 0.85f) add("Base64", decoded)
            }
        } catch (_: Exception) {}

        try {
            if (HEX_CANDIDATE_RE.matches(s) && s.length % 2 == 0) {
                val bytes = ByteArray(s.length / 2) { idx ->
                    s.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
                }
                val decoded = String(bytes, Charsets.UTF_8)
                val printableRatio = decoded.count { it.code in 32..126 }.toFloat() / maxOf(1, decoded.length)
                if (printableRatio > 0.85f) add("Hex", decoded)
            }
        } catch (_: Exception) {}

        try {
            if (ESCAPE_RE.containsMatchIn(s)) {
                val dec = ESCAPE_RE.replace(s) { m ->
                    val hex = m.groupValues[1].ifEmpty { m.groupValues[2] }
                    hex.toInt(16).toChar().toString()
                }
                if (dec != s) add("Escapes \\x/\\u", dec)
            }
        } catch (_: Exception) {}

        try {
            if (PatternEngine.isJwt(s)) {
                PatternEngine.decodeJwt(s)?.let { jwt ->
                    val expTxt = if (jwt.expired == true) "\nEXPIRADO: SÍ" else if (jwt.expired == false) "\nEXPIRADO: NO" else ""
                    add("JWT Decodificado", "HEADER:\n${jwt.header}\n\nPAYLOAD:\n${jwt.payload}$expTxt")
                }
            }
        } catch (_: Exception) {}

        try {
            if (s.startsWith("{")) add("JSON Formateado", JSONObject(s).toString(2))
            else if (s.startsWith("[")) add("JSON Array", JSONArray(s).toString(2))
        } catch (_: Exception) {}

        return out
    }

    fun findObfuscatedStrings(text: String): List<Triple<String, String, String>> {
        if (text.length < 12) return emptyList()
        val out = ArrayList<Triple<String, String, String>>()
        val seen = HashSet<String>()

        for (m in ATOB_RE.findAll(text)) {
            if (out.size >= 40) break
            val enc = m.groupValues[1]
            try {
                val dec = String(Base64.decode(enc, Base64.DEFAULT), Charsets.UTF_8)
                if (dec.length in 5..1200 && dec.all { it.code in 9..126 } && seen.add(dec)) {
                    out.add(Triple("atob/base64", enc.take(60), dec))
                }
            } catch (_: Exception) {}
        }

        for (m in CHARCODE_RE.findAll(text)) {
            if (out.size >= 60) break
            try {
                val chars = m.groupValues[1].split(",").mapNotNull { it.trim().toIntOrNull() }.filter { it in 9..126 }
                if (chars.size >= 4) {
                    val dec = String(chars.map { it.toChar() }.toCharArray())
                    if (seen.add(dec)) out.add(Triple("fromCharCode", m.groupValues[1].take(40), dec))
                }
            } catch (_: Exception) {}
        }

        val escRe = Regex("""["']((?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}){4,})["']""")
        for (m in escRe.findAll(text)) {
            if (out.size >= 80) break
            val enc = m.groupValues[1]
            try {
                val dec = ESCAPE_RE.replace(enc) { em ->
                    val hex = em.groupValues[1].ifEmpty { em.groupValues[2] }
                    hex.toInt(16).toChar().toString()
                }
                if (dec.length >= 4 && seen.add(dec)) out.add(Triple("hex/unicode", enc.take(50), dec))
            } catch (_: Exception) {}
        }

        return out
    }
}
