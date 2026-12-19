package com.xrljosedv.nexusscope.engine

import android.util.Base64
import java.io.InputStream

object NativeMtlsScanner {

    data class NativeScanResult(
        val passwordCandidates: List<Pair<String, String>>,
        val urls: List<String>,
        val tokens: List<Pair<String, String>>,
        val contextSnippets: List<String>
    )

    private val ANCHOR_NEEDLES = listOf(
        ".pfx", ".p12", "client.pfx", "PKCS12", "pkcs12", "passphrase", "PFX_PASS",
        "useCertificateChain", "usePrivateKey", "SecurityContext", "KeyStore",
        "KeyManagerFactory", "mTLS", "mtls", "AUTH_TOKEN", "API_PATH", "x-api-key", "x-auth-token"
    )

    private val URL_RE = Regex("""https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{6,320}""", RegexOption.IGNORE_CASE)
    private val BEARER_RE = Regex("""(?:Bearer|Basic|Token)\s+[A-Za-z0-9_.\-+/=]{16,240}""", RegexOption.IGNORE_CASE)
    private val JWT_RE = Regex("""eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}""")

    fun scanStream(
        input: InputStream,
        entryName: String,
        extraNeedles: List<String> = emptyList(),
        maxBytes: Long = 38L * 1024L * 1024L
    ): NativeScanResult {
        val pwds = ArrayList<Pair<String, String>>()
        val pwdSeen = HashSet<String>()
        val urls = LinkedHashSet<String>()
        val tokens = ArrayList<Pair<String, String>>()
        val snippets = ArrayList<String>()

        if (SdkNoiseFilter.isThirdPartyNativeLib(entryName)) {
            return NativeScanResult(emptyList(), emptyList(), emptyList(), emptyList())
        }
        val allNeedles = (ANCHOR_NEEDLES + extraNeedles.filter { it.length >= 4 }).distinct()
        val shortName = entryName.substringAfterLast('/')
        val chunkSize = 512 * 1024
        val overlap = 4096
        val buf = ByteArray(chunkSize + overlap)
        var carry = 0
        var totalRead = 0L

        fun addCand(cand: String, tag: String) {
            val v = cand.trim()
            if (!SdkNoiseFilter.isValidPasswordCandidate(v) || v.length < 3) return
            if (v.startsWith("package:")) return
            if (pwdSeen.add(v) && pwds.size < 900) {
                pwds.add(v to tag)
                if (v.length in 8..140 && Regex("""^[A-Za-z0-9+/_-]+={0,2}$""").matches(v)) {
                    try {
                        val norm = v.replace('-', '+').replace('_', '/')
                        val padded = norm + "=".repeat((4 - norm.length % 4) % 4)
                        val dec = String(Base64.decode(padded, Base64.DEFAULT), Charsets.UTF_8).trim()
                        if (dec.length in 3..72 && dec.all { it.code in 32..126 } && pwdSeen.add(dec)) {
                            pwds.add(dec to "b64($tag)")
                        }
                    } catch (_: Exception) {}
                }
            }
        }

        try {
            while (totalRead < maxBytes) {
                val read = input.read(buf, carry, chunkSize)
                if (read <= 0) break
                val validLen = carry + read
                totalRead += read

                val ascii = String(buf, 0, validLen, Charsets.ISO_8859_1)

                // Harvest URLs & tokens directly from libapp.so / .so / bundle
                if (urls.size < 200) {
                    for (m in URL_RE.findAll(ascii)) {
                        val u = m.value.trimEnd('.', ',', ';', ')', '"', '\'', '>', '\\', ']')
                        if (!DeviceFilter.isDeviceOsNoiseUrl(u) && !SdkNoiseFilter.isAdOrSdkHost(u)) urls.add(u)
                        if (urls.size >= 200) break
                    }
                }
                if (tokens.size < 40) {
                    for (m in BEARER_RE.findAll(ascii)) tokens.add("native:$shortName" to m.value)
                    for (m in JWT_RE.findAll(ascii)) tokens.add("native-jwt:$shortName" to m.value)
                }

                // Search for mTLS / PFX / password anchors and harvest every printable string within ±3 KB!
                for (needle in allNeedles) {
                    var idx = ascii.indexOf(needle, 0, ignoreCase = needle.length > 5)
                    var hits = 0
                    while (idx >= 0 && hits < 8) {
                        hits++
                        val winStart = maxOf(0, idx - 3072)
                        val winEnd = minOf(validLen, idx + needle.length + 3072)
                        val windowStrings = extractPrintableFromRange(buf, winStart, winEnd, minLen = 3, maxLen = 84)
                        for (ws in windowStrings) {
                            addCand(ws, "native:$shortName~$needle")
                        }
                        if (snippets.size < 25) {
                            snippets.add("[$shortName @ $needle] " + windowStrings.take(12).joinToString(" | "))
                        }
                        idx = ascii.indexOf(needle, idx + needle.length + 128, ignoreCase = needle.length > 5)
                    }
                }

                if (validLen > overlap) {
                    System.arraycopy(buf, validLen - overlap, buf, 0, overlap)
                    carry = overlap
                } else {
                    carry = validLen
                }
            }
        } catch (_: Throwable) {
        }

        return NativeScanResult(pwds, urls.toList(), tokens.distinctBy { it.second }, snippets)
    }

    private fun extractPrintableFromRange(
        data: ByteArray,
        start: Int,
        end: Int,
        minLen: Int,
        maxLen: Int
    ): List<String> {
        val out = ArrayList<String>(64)
        val seen = HashSet<String>()
        val sb = StringBuilder(64)
        var i = start
        while (i < end) {
            val b = data[i].toInt() and 0xFF
            if (b in 32..126) {
                if (sb.length < maxLen + 4) sb.append(b.toChar())
            } else {
                if (sb.length in minLen..maxLen) {
                    val s = sb.toString().trim()
                    if (s.length >= minLen && seen.add(s)) out.add(s)
                }
                sb.setLength(0)
            }
            i++
        }
        if (sb.length in minLen..maxLen) {
            val s = sb.toString().trim()
            if (s.length >= minLen && seen.add(s)) out.add(s)
        }
        return out
    }
}
