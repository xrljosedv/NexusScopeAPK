package com.xrljosedv.nexusscope.engine

import java.security.MessageDigest

object TlsSniParser {

    data class TlsClientHelloInfo(
        val sni: String?,
        val tlsVersion: String,
        val ja3Hash: String,
        val ja3String: String,
        val cipherNames: List<String>,
        val alpnProtocols: List<String>,
        val supportedGroups: List<String>,
        val isPostQuantum: Boolean
    )

    private val GREASE_VALUES = setOf(
        0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
        0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa
    )

    private val CIPHER_NAMES = mapOf(
        0x1301 to "TLS_AES_128_GCM_SHA256",
        0x1302 to "TLS_AES_256_GCM_SHA384",
        0x1303 to "TLS_CHACHA20_POLY1305_SHA256",
        0xc02b to "ECDHE_ECDSA_AES_128_GCM",
        0xc02f to "ECDHE_RSA_AES_128_GCM",
        0xc02c to "ECDHE_ECDSA_AES_256_GCM",
        0xc030 to "ECDHE_RSA_AES_256_GCM",
        0xcca9 to "ECDHE_ECDSA_CHACHA20_POLY1305",
        0xcca8 to "ECDHE_RSA_CHACHA20_POLY1305",
        0xc013 to "ECDHE_RSA_AES_128_CBC_SHA",
        0xc014 to "ECDHE_RSA_AES_256_CBC_SHA",
        0x009c to "RSA_AES_128_GCM_SHA256",
        0x009d to "RSA_AES_256_GCM_SHA384",
        0x002f to "RSA_AES_128_CBC_SHA",
        0x0035 to "RSA_AES_256_CBC_SHA"
    )

    private val GROUP_NAMES = mapOf(
        0x11ec to "X25519MLKEM768 (PQ)",
        0x6399 to "X25519Kyber768 (PQ)",
        0x001d to "X25519",
        0x0017 to "secp256r1 (P-256)",
        0x0018 to "secp384r1 (P-384)",
        0x0019 to "secp521r1 (P-521)",
        0x001e to "X448"
    )

    fun isTlsClientHello(data: ByteArray, length: Int = data.size): Boolean {
        if (length < 6) return false
        return (data[0].toInt() and 0xFF) == 0x16 && (data[5].toInt() and 0xFF) == 0x01
    }

    fun expectedTlsRecordTotalLength(data: ByteArray, length: Int = data.size): Int {
        if (length < 5) return 0
        if ((data[0].toInt() and 0xFF) != 0x16) return 0
        val recordLen = ((data[3].toInt() and 0xFF) shl 8) or (data[4].toInt() and 0xFF)
        return 5 + recordLen
    }

    fun extractSni(data: ByteArray, length: Int = data.size): String? {
        return parseClientHello(data, length)?.sni
    }

    fun parseClientHello(data: ByteArray, length: Int = data.size): TlsClientHelloInfo? {
        if (length < 44 || !isTlsClientHello(data, length)) return null
        try {
            val clientVersionNum = readU16(data, 9)
            var pos = 43
            if (pos >= length) return null
            val sessionIdLen = data[pos].toInt() and 0xFF
            pos += 1 + sessionIdLen
            if (pos + 2 > length) return null

            val cipherSuitesLen = readU16(data, pos)
            pos += 2
            if (pos + cipherSuitesLen > length) return null
            val ciphers = ArrayList<Int>()
            var cPos = pos
            while (cPos + 2 <= pos + cipherSuitesLen) {
                val c = readU16(data, cPos)
                if (c !in GREASE_VALUES) ciphers.add(c)
                cPos += 2
            }
            pos += cipherSuitesLen
            if (pos + 1 > length) return null

            val compMethodsLen = data[pos].toInt() and 0xFF
            pos += 1 + compMethodsLen
            if (pos + 2 > length) return null

            val extensionsLen = readU16(data, pos)
            pos += 2
            val end = minOf(length, pos + extensionsLen)

            var sniHost: String? = null
            val extensions = ArrayList<Int>()
            val groups = ArrayList<Int>()
            val ecPointFormats = ArrayList<Int>()
            val alpnList = ArrayList<String>()
            var hasTls13 = false

            while (pos + 4 <= end) {
                val extType = readU16(data, pos)
                val extLen = readU16(data, pos + 2)
                pos += 4
                if (pos + extLen > end) break
                if (extType !in GREASE_VALUES) extensions.add(extType)

                when (extType) {
                    0 -> {
                        if (extLen >= 5) {
                            var sniPos = pos + 2
                            val sniEnd = pos + extLen
                            while (sniPos + 3 <= sniEnd) {
                                val nameType = data[sniPos].toInt() and 0xFF
                                val nameLen = readU16(data, sniPos + 1)
                                sniPos += 3
                                if (nameType == 0 && nameLen > 0 && sniPos + nameLen <= sniEnd) {
                                    val host = String(data, sniPos, nameLen, Charsets.US_ASCII).lowercase().trim()
                                    if (host.contains('.')) sniHost = host
                                }
                                sniPos += nameLen
                            }
                        }
                    }
                    10 -> {
                        if (extLen >= 4) {
                            var gPos = pos + 2
                            val gEnd = pos + extLen
                            while (gPos + 2 <= gEnd) {
                                val g = readU16(data, gPos)
                                if (g !in GREASE_VALUES) groups.add(g)
                                gPos += 2
                            }
                        }
                    }
                    11 -> {
                        if (extLen >= 2) {
                            val fmtCount = data[pos].toInt() and 0xFF
                            for (i in 0 until minOf(fmtCount, extLen - 1)) {
                                ecPointFormats.add(data[pos + 1 + i].toInt() and 0xFF)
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

            val tlsVersion = when {
                hasTls13 -> "TLS 1.3"
                clientVersionNum == 0x0303 -> "TLS 1.2"
                clientVersionNum == 0x0302 -> "TLS 1.1"
                else -> "TLS 1.0/0x${clientVersionNum.toString(16)}"
            }

            val ja3String = buildString {
                append(clientVersionNum).append(',')
                append(ciphers.joinToString("-")).append(',')
                append(extensions.joinToString("-")).append(',')
                append(groups.joinToString("-")).append(',')
                append(ecPointFormats.joinToString("-"))
            }
            val ja3Hash = md5Hex(ja3String)
            val cipherNames = ciphers.map { CIPHER_NAMES[it] ?: "0x${it.toString(16).uppercase()}" }.take(6)
            val groupNames = groups.map { GROUP_NAMES[it] ?: "0x${it.toString(16)}" }.take(6)
            val isPq = groups.any { it == 0x11ec || it == 0x6399 }

            return TlsClientHelloInfo(
                sni = sniHost,
                tlsVersion = tlsVersion,
                ja3Hash = ja3Hash,
                ja3String = ja3String,
                cipherNames = cipherNames,
                alpnProtocols = alpnList,
                supportedGroups = groupNames,
                isPostQuantum = isPq
            )
        } catch (_: Exception) {
            return null
        }
    }

    private fun readU16(data: ByteArray, off: Int): Int {
        return ((data[off].toInt() and 0xFF) shl 8) or (data[off + 1].toInt() and 0xFF)
    }

    private fun md5Hex(text: String): String {
        return try {
            MessageDigest.getInstance("MD5").digest(text.toByteArray(Charsets.US_ASCII))
                .joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            ""
        }
    }
}
