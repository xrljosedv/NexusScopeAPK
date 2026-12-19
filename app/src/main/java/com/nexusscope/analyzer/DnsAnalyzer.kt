package com.nexusscope.analyzer

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap

object DnsAnalyzer {

    data class UdpDatagramFrame(
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val srcPort: Int,
        val dstPort: Int,
        val payload: ByteArray
    )

    private val ipToDomainMap = ConcurrentHashMap<String, String>()

    fun resolveCachedDomain(ip: String): String? = ipToDomainMap[ip]

    fun cacheMapping(ip: String, domain: String) {
        if (ip.isBlank() || domain.isBlank()) return
        if (ipToDomainMap.size > 2000) ipToDomainMap.clear()
        ipToDomainMap[ip] = domain.lowercase()
    }

    fun parseQuery(dnsPayload: ByteArray): DnsObservedQuery? {
        if (dnsPayload.size < 17) return null
        val qdCount = ((dnsPayload[4].toInt() and 0xFF) shl 8) or (dnsPayload[5].toInt() and 0xFF)
        if (qdCount <= 0) return null
        var pos = 12
        val sb = StringBuilder()
        var labels = 0
        while (pos < dnsPayload.size && labels++ < 64) {
            val len = dnsPayload[pos].toInt() and 0xFF
            if (len == 0) {
                pos++
                break
            }
            if ((len and 0xC0) != 0) return null
            pos++
            if (pos + len > dnsPayload.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until len) sb.append((dnsPayload[pos + i].toInt() and 0xFF).toChar())
            pos += len
        }
        val domain = sb.toString().lowercase().trim()
        if (!domain.contains('.') || domain.length < 3) return null
        val qTypeCode = if (pos + 2 <= dnsPayload.size) {
            ((dnsPayload[pos].toInt() and 0xFF) shl 8) or (dnsPayload[pos + 1].toInt() and 0xFF)
        } else 1
        val qType = when (qTypeCode) {
            1 -> "A"
            28 -> "AAAA"
            5 -> "CNAME"
            16 -> "TXT"
            33 -> "SRV"
            65 -> "HTTPS"
            else -> "TYPE$qTypeCode"
        }
        return DnsObservedQuery(domain = domain, queryType = qType)
    }

    fun extractFirstARecordIp(dnsResponse: ByteArray, queriedDomain: String?): String? {
        if (dnsResponse.size < 16) return null
        try {
            val qdCount = ((dnsResponse[4].toInt() and 0xFF) shl 8) or (dnsResponse[5].toInt() and 0xFF)
            val anCount = ((dnsResponse[6].toInt() and 0xFF) shl 8) or (dnsResponse[7].toInt() and 0xFF)
            if (anCount <= 0 || anCount > 64) return null

            var pos = 12
            for (q in 0 until qdCount) {
                pos = skipName(dnsResponse, pos) + 4
                if (pos >= dnsResponse.size) return null
            }

            var firstIp: String? = null
            for (a in 0 until anCount) {
                if (pos >= dnsResponse.size) break
                pos = skipName(dnsResponse, pos)
                if (pos + 10 > dnsResponse.size) break
                val rType = ((dnsResponse[pos].toInt() and 0xFF) shl 8) or (dnsResponse[pos + 1].toInt() and 0xFF)
                val rdLen = ((dnsResponse[pos + 8].toInt() and 0xFF) shl 8) or (dnsResponse[pos + 9].toInt() and 0xFF)
                pos += 10
                if (pos + rdLen > dnsResponse.size) break
                if (rType == 1 && rdLen == 4) {
                    val ip = "${dnsResponse[pos].toInt() and 0xFF}.${dnsResponse[pos + 1].toInt() and 0xFF}.${dnsResponse[pos + 2].toInt() and 0xFF}.${dnsResponse[pos + 3].toInt() and 0xFF}"
                    if (!queriedDomain.isNullOrBlank()) cacheMapping(ip, queriedDomain)
                    if (firstIp == null) firstIp = ip
                }
                pos += rdLen
            }
            return firstIp
        } catch (_: Exception) {
            return null
        }
    }

    fun forwardDnsQuery(socket: DatagramSocket, dnsPayload: ByteArray): ByteArray? {
        val upstreams = listOf("8.8.8.8", "1.1.1.1", "8.8.4.4")
        for (upstream in upstreams) {
            try {
                socket.soTimeout = 2200
                val addr = InetAddress.getByName(upstream)
                socket.send(DatagramPacket(dnsPayload, dnsPayload.size, addr, 53))
                val recv = ByteArray(2048)
                val pkt = DatagramPacket(recv, recv.size)
                socket.receive(pkt)
                return recv.copyOf(pkt.length)
            } catch (_: Exception) {
            }
        }
        return null
    }

    fun buildIpv4UdpResponsePacket(frame: UdpDatagramFrame, responsePayload: ByteArray): ByteArray {
        val ipHeaderLen = 20
        val udpLen = 8 + responsePayload.size
        val totalLen = ipHeaderLen + udpLen
        val out = ByteArray(totalLen)
        val buf = ByteBuffer.wrap(out)

        out[0] = 0x45.toByte()
        out[1] = 0x00.toByte()
        buf.putShort(2, totalLen.toShort())
        buf.putShort(4, (System.nanoTime().toInt() and 0xFFFF).toShort())
        buf.putShort(6, 0x4000.toShort())
        out[8] = 64.toByte()
        out[9] = 17.toByte()
        buf.putShort(10, 0.toShort())

        System.arraycopy(frame.dstIp, 0, out, 12, 4)
        System.arraycopy(frame.srcIp, 0, out, 16, 4)
        buf.putShort(10, ipChecksum(out, 0, ipHeaderLen).toShort())

        buf.putShort(20, frame.dstPort.toShort())
        buf.putShort(22, frame.srcPort.toShort())
        buf.putShort(24, udpLen.toShort())
        buf.putShort(26, 0.toShort())
        System.arraycopy(responsePayload, 0, out, 28, responsePayload.size)

        buf.putShort(26, udpChecksum(out, 12, 16, 20, udpLen).toShort())
        return out
    }

    private fun skipName(data: ByteArray, start: Int): Int {
        var pos = start
        var guard = 0
        while (pos < data.size && guard++ < 64) {
            val len = data[pos].toInt() and 0xFF
            if (len == 0) return pos + 1
            if ((len and 0xC0) == 0xC0) return pos + 2
            pos += 1 + len
        }
        return pos
    }

    private fun ipChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) sum += (data[i].toInt() and 0xFF) shl 8
        while ((sum shr 16) != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun udpChecksum(packet: ByteArray, srcOff: Int, dstOff: Int, udpOff: Int, udpLen: Int): Int {
        var sum = 0L
        sum += ((packet[srcOff].toInt() and 0xFF) shl 8) or (packet[srcOff + 1].toInt() and 0xFF)
        sum += ((packet[srcOff + 2].toInt() and 0xFF) shl 8) or (packet[srcOff + 3].toInt() and 0xFF)
        sum += ((packet[dstOff].toInt() and 0xFF) shl 8) or (packet[dstOff + 1].toInt() and 0xFF)
        sum += ((packet[dstOff + 2].toInt() and 0xFF) shl 8) or (packet[dstOff + 3].toInt() and 0xFF)
        sum += 17L
        sum += udpLen.toLong()
        var i = udpOff
        val end = udpOff + udpLen
        while (i + 1 < end) {
            sum += ((packet[i].toInt() and 0xFF) shl 8) or (packet[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) sum += (packet[i].toInt() and 0xFF) shl 8
        while ((sum shr 16) != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        val res = (sum.inv() and 0xFFFF).toInt()
        return if (res == 0) 0xFFFF else res
    }
}
