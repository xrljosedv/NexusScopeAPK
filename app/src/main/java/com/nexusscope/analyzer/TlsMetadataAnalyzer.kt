package com.nexusscope.analyzer

object TlsMetadataAnalyzer {

    fun isClientHello(data: ByteArray, length: Int = data.size): Boolean {
        if (length < 6) return false
        return (data[0].toInt() and 0xFF) == 0x16 && (data[5].toInt() and 0xFF) == 0x01
    }

    fun expectedRecordLength(data: ByteArray, length: Int = data.size): Int {
        if (length < 5 || (data[0].toInt() and 0xFF) != 0x16) return 0
        val recordLen = ((data[3].toInt() and 0xFF) shl 8) or (data[4].toInt() and 0xFF)
        return 5 + recordLen
    }

    fun parseClientHello(data: ByteArray, length: Int = data.size): TlsObservedMetadata? {
        if (length < 44 || !isClientHello(data, length)) return null
        try {
            val legacyVersion = readU16(data, 9)
            var pos = 43
            if (pos >= length) return null
            val sessionIdLen = data[pos].toInt() and 0xFF
            pos += 1 + sessionIdLen
            if (pos + 2 > length) return null

            val cipherLen = readU16(data, pos)
            pos += 2 + cipherLen
            if (pos + 1 > length) return null

            val compLen = data[pos].toInt() and 0xFF
            pos += 1 + compLen
            if (pos + 2 > length) return null

            val extLenTotal = readU16(data, pos)
            pos += 2
            val end = minOf(length, pos + extLenTotal)

            var sni: String? = null
            var hasTls13 = false
            val alpnList = ArrayList<String>()

            while (pos + 4 <= end) {
                val extType = readU16(data, pos)
                val extLen = readU16(data, pos + 2)
                pos += 4
                if (pos + extLen > end) break

                when (extType) {
                    0 -> {
                        if (extLen >= 5) {
                            var sPos = pos + 2
                            val sEnd = pos + extLen
                            while (sPos + 3 <= sEnd) {
                                val nameType = data[sPos].toInt() and 0xFF
                                val nameLen = readU16(data, sPos + 1)
                                sPos += 3
                                if (nameType == 0 && nameLen > 0 && sPos + nameLen <= sEnd) {
                                    val candidate = String(data, sPos, nameLen, Charsets.US_ASCII).lowercase().trim()
                                    if (candidate.contains('.')) sni = candidate
                                }
                                sPos += nameLen
                            }
                        }
                    }
                    16 -> {
                        if (extLen >= 3) {
                            var aPos = pos + 2
                            val aEnd = pos + extLen
                            while (aPos < aEnd) {
                                val pLen = data[aPos++].toInt() and 0xFF
                                if (pLen > 0 && aPos + pLen <= aEnd) {
                                    alpnList.add(String(data, aPos, pLen, Charsets.US_ASCII))
                                }
                                aPos += pLen
                            }
                        }
                    }
                    43 -> {
                        if (extLen >= 3) {
                            var vPos = pos + 1
                            val vEnd = pos + extLen
                            while (vPos + 2 <= vEnd) {
                                if (readU16(data, vPos) == 0x0304) hasTls13 = true
                                vPos += 2
                            }
                        }
                    }
                }
                pos += extLen
            }

            val versionName = when {
                hasTls13 -> "TLS 1.3"
                legacyVersion == 0x0303 -> "TLS 1.2"
                legacyVersion == 0x0302 -> "TLS 1.1"
                else -> "TLS 1.0"
            }

            return TlsObservedMetadata(
                sniDomain = sni,
                tlsVersion = versionName,
                alpnProtocols = alpnList,
                cipherSuiteCount = cipherLen / 2
            )
        } catch (_: Exception) {
            return null
        }
    }

    private fun readU16(data: ByteArray, offset: Int): Int {
        return ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
    }
}
