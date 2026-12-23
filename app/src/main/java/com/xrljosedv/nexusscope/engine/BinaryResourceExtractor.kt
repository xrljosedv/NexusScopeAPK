package com.xrljosedv.nexusscope.engine

import com.xrljosedv.nexusscope.model.ArscResourceEntry
import com.xrljosedv.nexusscope.model.ManifestMetaEntry
import java.nio.ByteBuffer
import java.nio.ByteOrder

object BinaryResourceExtractor {

    data class ArscParseResult(
        val idToString: Map<Int, String>,
        val idToName: Map<Int, String>,
        val entries: List<ArscResourceEntry>
    )

    data class ManifestParseResult(
        val metaEntries: List<ManifestMetaEntry>,
        val deepLinks: List<String>,
        val networkSecurityConfigRef: String?
    )

    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_TABLE_TYPE = 0x0002
    private const val RES_XML_TYPE = 0x0003
    private const val RES_XML_START_ELEMENT_TYPE = 0x0102
    private const val RES_TABLE_PACKAGE_TYPE = 0x0200
    private const val RES_TABLE_TYPE_TYPE = 0x0201
    private const val TYPE_REFERENCE = 0x01
    private const val TYPE_STRING = 0x03
    private const val TYPE_INT_DEC = 0x10
    private const val TYPE_INT_HEX = 0x11
    private const val TYPE_INT_BOOLEAN = 0x12

    private val INTERESTING_RES_NAME_RE = Regex(
        """(?:api|key|token|secret|auth|client|app_id|appid|firebase|google|gcp|aws|azure|stripe|mapbox|sentry|supabase|oauth|url|host|endpoint|base|server|domain|pass|pwd|pfx|cert|webhook|dsn|project_id|sender_id|bucket|algolia|amplitude|mixpanel|onesignal|pusher|twilio|openai|gemini|groq)""",
        RegexOption.IGNORE_CASE
    )

    fun parseResourcesArsc(
        arscBytes: ByteArray,
        packageName: String,
        appName: String
    ): ArscParseResult {
        val idToString = HashMap<Int, String>(512)
        val idToName = HashMap<Int, String>(512)
        val entries = ArrayList<ArscResourceEntry>(256)
        if (arscBytes.size < 16) return ArscParseResult(idToString, idToName, entries)

        try {
            val buf = ByteBuffer.wrap(arscBytes).order(ByteOrder.LITTLE_ENDIAN)
            val rootType = buf.getShort(0).toInt() and 0xFFFF
            if (rootType != RES_TABLE_TYPE) return ArscParseResult(idToString, idToName, entries)
            val rootHeaderSize = buf.getShort(2).toInt() and 0xFFFF
            val rootSize = minOf(buf.getInt(4), arscBytes.size)

            var globalStrings: List<String> = emptyList()
            var pos = rootHeaderSize

            while (pos + 8 <= rootSize) {
                val cType = buf.getShort(pos).toInt() and 0xFFFF
                val cHeaderSize = buf.getShort(pos + 2).toInt() and 0xFFFF
                val cSize = buf.getInt(pos + 4)
                if (cSize < 8 || pos + cSize > rootSize) break

                when (cType) {
                    RES_STRING_POOL_TYPE -> {
                        if (globalStrings.isEmpty()) {
                            globalStrings = parseStringPool(arscBytes, buf, pos, cHeaderSize, cSize)
                        }
                    }
                    RES_TABLE_PACKAGE_TYPE -> {
                        if (cHeaderSize >= 288 && pos + cHeaderSize <= rootSize) {
                            val pkgId = buf.getInt(pos + 8)
                            val typeStringsOff = buf.getInt(pos + 268)
                            val keyStringsOff = buf.getInt(pos + 276)

                            val typeStrings = if (typeStringsOff > 0 && pos + typeStringsOff + 8 <= pos + cSize) {
                                val tOff = pos + typeStringsOff
                                parseStringPool(arscBytes, buf, tOff, buf.getShort(tOff + 2).toInt() and 0xFFFF, buf.getInt(tOff + 4))
                            } else emptyList()

                            val keyStrings = if (keyStringsOff > 0 && pos + keyStringsOff + 8 <= pos + cSize) {
                                val kOff = pos + keyStringsOff
                                parseStringPool(arscBytes, buf, kOff, buf.getShort(kOff + 2).toInt() and 0xFFFF, buf.getInt(kOff + 4))
                            } else emptyList()

                            var subPos = pos + cHeaderSize
                            val pkgEnd = pos + cSize
                            while (subPos + 8 <= pkgEnd) {
                                val sType = buf.getShort(subPos).toInt() and 0xFFFF
                                val sHeaderSize = buf.getShort(subPos + 2).toInt() and 0xFFFF
                                val sSize = buf.getInt(subPos + 4)
                                if (sSize < 8 || subPos + sSize > pkgEnd) break

                                if (sType == RES_TABLE_TYPE_TYPE && sHeaderSize >= 20 && subPos + sHeaderSize <= pkgEnd) {
                                    val typeId = arscBytes[subPos + 8].toInt() and 0xFF
                                    val entryCount = buf.getInt(subPos + 12)
                                    val entriesStart = buf.getInt(subPos + 16)
                                    val typeName = typeStrings.getOrNull(typeId - 1) ?: "type_$typeId"

                                    if ((typeName == "string" || typeName == "raw" || typeName == "xml") &&
                                        entryCount in 1..40000 && entriesStart >= sHeaderSize
                                    ) {
                                        val offsetsBase = subPos + sHeaderSize
                                        val dataBase = subPos + entriesStart
                                        val maxE = minOf(entryCount, (dataBase - offsetsBase) / 4)
                                        for (ei in 0 until maxE) {
                                            val offPos = offsetsBase + ei * 4
                                            if (offPos + 4 > pkgEnd) break
                                            val entryRelOff = buf.getInt(offPos)
                                            if (entryRelOff == -1 || entryRelOff < 0) continue
                                            val eOff = dataBase + entryRelOff
                                            if (eOff + 16 > pkgEnd) continue

                                            val entrySize = buf.getShort(eOff).toInt() and 0xFFFF
                                            val entryFlags = buf.getShort(eOff + 2).toInt() and 0xFFFF
                                            val keyIdx = buf.getInt(eOff + 4)
                                            if ((entryFlags and 0x0001) != 0) continue // skip complex bag entries

                                            val valOff = eOff + entrySize
                                            if (valOff + 8 > pkgEnd) continue
                                            val dataType = arscBytes[valOff + 3].toInt() and 0xFF
                                            val dataVal = buf.getInt(valOff + 4)
                                            if (dataType == TYPE_STRING && dataVal in globalStrings.indices) {
                                                val resId = (pkgId shl 24) or (typeId shl 16) or (ei and 0xFFFF)
                                                val resName = keyStrings.getOrNull(keyIdx) ?: "res_$ei"
                                                val resVal = globalStrings[dataVal].trim()
                                                if (resVal.isNotEmpty() && resVal.length <= 1024) {
                                                    if (!idToString.containsKey(resId)) {
                                                        idToString[resId] = resVal
                                                        idToName[resId] = resName
                                                    }
                                                    val interesting = INTERESTING_RES_NAME_RE.containsMatchIn(resName) ||
                                                        resVal.startsWith("http://", true) ||
                                                        resVal.startsWith("https://", true) ||
                                                        resVal.startsWith("AIza") ||
                                                        resVal.startsWith("sk_") ||
                                                        resVal.startsWith("pk_") ||
                                                        resVal.startsWith("eyJ") ||
                                                        resVal.contains(".pfx", true) ||
                                                        resVal.contains(".p12", true)
                                                    if (interesting && entries.size < 400) {
                                                        entries.add(
                                                            ArscResourceEntry(
                                                                packageName = packageName,
                                                                appName = appName,
                                                                resourceIdHex = "0x${resId.toUInt().toString(16)}",
                                                                resourceType = typeName,
                                                                name = resName,
                                                                value = resVal
                                                            )
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                subPos += sSize
                            }
                        }
                    }
                }
                pos += cSize
            }
        } catch (_: Throwable) {
        }

        return ArscParseResult(idToString, idToName, entries.distinctBy { "${it.name}|${it.value}" })
    }

    fun parseBinaryManifest(
        axmlBytes: ByteArray,
        arscIdMap: Map<Int, String>,
        packageName: String,
        appName: String
    ): ManifestParseResult {
        val metaEntries = ArrayList<ManifestMetaEntry>()
        val deepLinks = LinkedHashSet<String>()
        var nscRef: String? = null
        if (axmlBytes.size < 16) return ManifestParseResult(metaEntries, emptyList(), null)

        try {
            val buf = ByteBuffer.wrap(axmlBytes).order(ByteOrder.LITTLE_ENDIAN)
            val rootType = buf.getShort(0).toInt() and 0xFFFF
            if (rootType != RES_XML_TYPE) return ManifestParseResult(metaEntries, emptyList(), null)
            val rootHeaderSize = buf.getShort(2).toInt() and 0xFFFF
            val rootSize = minOf(buf.getInt(4), axmlBytes.size)

            var strings: List<String> = emptyList()
            var pos = rootHeaderSize
            val seenMeta = HashSet<String>()

            while (pos + 8 <= rootSize) {
                val cType = buf.getShort(pos).toInt() and 0xFFFF
                val cHeaderSize = buf.getShort(pos + 2).toInt() and 0xFFFF
                val cSize = buf.getInt(pos + 4)
                if (cSize < 8 || pos + cSize > rootSize) break

                when (cType) {
                    RES_STRING_POOL_TYPE -> {
                        if (strings.isEmpty()) {
                            strings = parseStringPool(axmlBytes, buf, pos, cHeaderSize, cSize)
                        }
                    }
                    RES_XML_START_ELEMENT_TYPE -> {
                        if (pos + 36 <= pos + cSize && strings.isNotEmpty()) {
                            val nameIdx = buf.getInt(pos + 20)
                            val attrStart = buf.getShort(pos + 24).toInt() and 0xFFFF
                            val attrSize = buf.getShort(pos + 26).toInt() and 0xFFFF
                            val attrCount = buf.getShort(pos + 28).toInt() and 0xFFFF
                            val tagName = strings.getOrNull(nameIdx).orEmpty()

                            if (attrSize >= 20 && attrCount in 1..64) {
                                val attrs = LinkedHashMap<String, String>()
                                val attrsBase = pos + cHeaderSize + attrStart
                                for (ai in 0 until attrCount) {
                                    val aOff = attrsBase + ai * attrSize
                                    if (aOff + 20 > pos + cSize) break
                                    val aNameIdx = buf.getInt(aOff + 4)
                                    val aRawValIdx = buf.getInt(aOff + 8)
                                    val aValType = axmlBytes[aOff + 15].toInt() and 0xFF
                                    val aValData = buf.getInt(aOff + 16)
                                    val aName = strings.getOrNull(aNameIdx).orEmpty()
                                    if (aName.isBlank()) continue

                                    val resolvedVal = when {
                                        aValType == TYPE_STRING && aValData in strings.indices -> strings[aValData]
                                        aRawValIdx in strings.indices -> strings[aRawValIdx]
                                        aValType == TYPE_REFERENCE -> arscIdMap[aValData] ?: "@0x${aValData.toUInt().toString(16)}"
                                        aValType == TYPE_INT_BOOLEAN -> if (aValData != 0) "true" else "false"
                                        aValType == TYPE_INT_DEC -> aValData.toString()
                                        aValType == TYPE_INT_HEX -> "0x${aValData.toUInt().toString(16)}"
                                        else -> ""
                                    }
                                    if (resolvedVal.isNotEmpty()) attrs[aName] = resolvedVal
                                }

                                when (tagName) {
                                    "meta-data" -> {
                                        val mName = attrs["name"].orEmpty()
                                        val mVal = attrs["value"] ?: attrs["resource"].orEmpty()
                                        if (mName.isNotBlank() && mVal.isNotBlank() && seenMeta.add("$mName|$mVal")) {
                                            metaEntries.add(ManifestMetaEntry(packageName, appName, "meta-data", mName, mVal))
                                        }
                                    }
                                    "application" -> {
                                        attrs["networkSecurityConfig"]?.let { nscRef = it }
                                        attrs["name"]?.let {
                                            if (seenMeta.add("application|$it")) {
                                                metaEntries.add(ManifestMetaEntry(packageName, appName, "application", "android:name", it))
                                            }
                                        }
                                    }
                                    "data" -> {
                                        val scheme = attrs["scheme"].orEmpty()
                                        val host = attrs["host"].orEmpty()
                                        val path = attrs["pathPrefix"] ?: attrs["path"] ?: ""
                                        if (scheme.isNotBlank() && scheme !in setOf("http", "https")) {
                                            deepLinks.add("$scheme://$host$path")
                                        } else if (scheme in setOf("http", "https") && host.isNotBlank()) {
                                            deepLinks.add("$scheme://$host$path")
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                pos += cSize
            }
        } catch (_: Throwable) {
        }

        return ManifestParseResult(metaEntries, deepLinks.toList().take(80), nscRef)
    }


    data class XmlSecurityConfigResult(
        val domains: List<String>,
        val pins: List<String>,
        val trustsUserCerts: Boolean,
        val cleartextAllowed: Boolean,
        val rawStrings: List<String>
    )

    fun parseResXmlSecurityConfig(axmlBytes: ByteArray): XmlSecurityConfigResult {
        val domains = LinkedHashSet<String>()
        val pins = LinkedHashSet<String>()
        val rawStrings = ArrayList<String>()
        var trustsUser = false
        var cleartext = false
        if (axmlBytes.size < 16) return XmlSecurityConfigResult(emptyList(), emptyList(), false, false, emptyList())
        try {
            val buf = ByteBuffer.wrap(axmlBytes).order(ByteOrder.LITTLE_ENDIAN)
            if ((buf.getShort(0).toInt() and 0xFFFF) != RES_XML_TYPE) {
                // Plain text XML fallback
                val txt = String(axmlBytes, Charsets.UTF_8)
                Regex("""<domain[^>]*>([^<]+)</domain>""", RegexOption.IGNORE_CASE).findAll(txt).forEach { domains.add(it.groupValues[1].trim()) }
                Regex("""<pin[^>]*>([A-Za-z0-9+/=]{32,64})</pin>""", RegexOption.IGNORE_CASE).findAll(txt).forEach { pins.add("sha256/${it.groupValues[1].trim()}") }
                if (txt.contains("src=\"user\"", true)) trustsUser = true
                if (txt.contains("cleartextTrafficPermitted=\"true\"", true)) cleartext = true
                return XmlSecurityConfigResult(domains.toList(), pins.toList(), trustsUser, cleartext, emptyList())
            }
            val rootHeader = buf.getShort(2).toInt() and 0xFFFF
            val rootSize = minOf(buf.getInt(4), axmlBytes.size)
            var pos = rootHeader
            while (pos + 8 <= rootSize) {
                val cType = buf.getShort(pos).toInt() and 0xFFFF
                val cHeader = buf.getShort(pos + 2).toInt() and 0xFFFF
                val cSize = buf.getInt(pos + 4)
                if (cSize < 8 || pos + cSize > rootSize) break
                if (cType == RES_STRING_POOL_TYPE) {
                    val pool = parseStringPool(axmlBytes, buf, pos, cHeader, cSize)
                    for (s in pool) {
                        val t = s.trim()
                        if (t.isEmpty()) continue
                        rawStrings.add(t)
                        if (t.equals("user", true)) trustsUser = true
                        if (t.equals("cleartextTrafficPermitted", true)) cleartext = true
                        if (Regex("""^[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,12}$""").matches(t) && !t.startsWith("android.") && !t.startsWith("schemas.")) {
                            domains.add(t.lowercase())
                        }
                        if (Regex("""^[A-Za-z0-9+/]{42,44}={0,2}$""").matches(t)) {
                            pins.add("sha256/$t")
                        }
                    }
                    break
                }
                pos += cSize
            }
        } catch (_: Throwable) {}
        return XmlSecurityConfigResult(domains.toList(), pins.toList(), trustsUser, cleartext, rawStrings.take(120))
    }

    private fun parseStringPool(
        data: ByteArray,
        buf: ByteBuffer,
        chunkStart: Int,
        headerSize: Int,
        chunkSize: Int
    ): List<String> {
        if (headerSize < 28 || chunkStart + 28 > data.size) return emptyList()
        val stringCount = buf.getInt(chunkStart + 8)
        val flags = buf.getInt(chunkStart + 16)
        val stringsStart = buf.getInt(chunkStart + 20)
        if (stringCount <= 0 || stringCount > 120000) return emptyList()
        val isUtf8 = (flags and 0x00000100) != 0
        val offsetsStart = chunkStart + headerSize
        val dataStart = chunkStart + stringsStart
        val chunkEnd = minOf(data.size, chunkStart + chunkSize)
        if (dataStart >= chunkEnd) return emptyList()

        val out = ArrayList<String>(minOf(stringCount, 65000))
        val limit = minOf(stringCount, 65000)
        for (i in 0 until limit) {
            val offPos = offsetsStart + i * 4
            if (offPos + 4 > chunkEnd) break
            val rel = buf.getInt(offPos)
            if (rel < 0) {
                out.add("")
                continue
            }
            val sPos = dataStart + rel
            if (sPos >= chunkEnd) {
                out.add("")
                continue
            }
            val str = if (isUtf8) readPoolUtf8(data, sPos, chunkEnd) else readPoolUtf16(data, buf, sPos, chunkEnd)
            out.add(str)
        }
        return out
    }

    private fun readPoolUtf8(data: ByteArray, start: Int, limit: Int): String {
        var p = start
        if (p >= limit) return ""
        val first = data[p++].toInt() and 0xFF
        if ((first and 0x80) != 0 && p < limit) p++
        if (p >= limit) return ""
        var byteLen = data[p++].toInt() and 0xFF
        if ((byteLen and 0x80) != 0 && p < limit) {
            byteLen = ((byteLen and 0x7F) shl 8) or (data[p++].toInt() and 0xFF)
        }
        if (byteLen <= 0 || p + byteLen > limit) return ""
        return try { String(data, p, byteLen, Charsets.UTF_8) } catch (_: Exception) { "" }
    }

    private fun readPoolUtf16(data: ByteArray, buf: ByteBuffer, start: Int, limit: Int): String {
        var p = start
        if (p + 2 > limit) return ""
        var charLen = buf.getShort(p).toInt() and 0xFFFF
        p += 2
        if ((charLen and 0x8000) != 0) {
            if (p + 2 > limit) return ""
            charLen = ((charLen and 0x7FFF) shl 16) or (buf.getShort(p).toInt() and 0xFFFF)
            p += 2
        }
        val byteLen = charLen * 2
        if (charLen <= 0 || byteLen > 32768 || p + byteLen > limit) return ""
        return try { String(data, p, byteLen, Charsets.UTF_16LE) } catch (_: Exception) { "" }
    }
}
