package com.xrljosedv.nexusscope.engine

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap

object DnsPacketHandler {

    data class ParsedUdpPacket(
        val ipHeaderLen: Int,
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val srcPort: Int,
        val dstPort: Int,
        val dnsPayload: ByteArray,
        val queriedDomain: String?
    )

    private val ipToDomainCache = ConcurrentHashMap<String, String>()

    fun lookupDomainForIp(ip: String): String? = ipToDomainCache[ip]

    fun rememberIpDomain(ip: String, domain: String) {
        if (ip.isBlank() || domain.isBlank()) return
        if (ipToDomainCache.size > 2000) ipToDomainCache.clear()
        ipToDomainCache[ip] = domain.lowercase()
    }

    fun parseIpv4UdpDns(packet: ByteArray, length: Int): ParsedUdpPacket? {
        if (length < 28) return null
        val version = (packet[0].toInt() shr 4) and 0x0F
        if (version != 4) return null
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8) return null
        val protocol = packet[9].toInt() and 0xFF
        if (protocol != 17) return null

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)
        val srcPort = ((packet[ihl].toInt() and 0xFF) shl 8) or (packet[ihl + 1].toInt() and 0xFF)
        val dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
        if (dstPort != 53) return null

        val udpLen = ((packet[ihl + 4].toInt() and 0xFF) shl 8) or (packet[ihl + 5].toInt() and 0xFF)
        val payloadLen = minOf(udpLen - 8, length - (ihl + 8))
        if (payloadLen < 12) return null

        val dnsPayload = packet.copyOfRange(ihl + 8, ihl + 8 + payloadLen)
        val domain = extractDnsQueryDomain(dnsPayload)
        return ParsedUdpPacket(ihl, srcIp, dstIp, srcPort, dstPort, dnsPayload, domain)
    }

    fun extractDnsQueryDomain(dns: ByteArray): String? {
        if (dns.size < 13) return null
        var pos = 12
        val sb = StringBuilder()
        var guard = 0
        while (pos < dns.size && guard++ < 64) {
            val len = dns[pos].toInt() and 0xFF
            if (len == 0) break
            if ((len and 0xC0) != 0) break
            pos++
            if (pos + len > dns.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until len) sb.append((dns[pos + i].toInt() and 0xFF).toChar())
            pos += len
        }
        return sb.toString().lowercase().takeIf { it.contains('.') && it.length >= 3 }
    }

    fun indexARecordsFromResponse(dnsResp: ByteArray, fallbackDomain: String?) {
        if (dnsResp.size < 16) return
        try {
            val qdCount = ((dnsResp[4].toInt() and 0xFF) shl 8) or (dnsResp[5].toInt() and 0xFF)
            val anCount = ((dnsResp[6].toInt() and 0xFF) shl 8) or (dnsResp[7].toInt() and 0xFF)
            if (anCount <= 0 || anCount > 64) return
            val domain = fallbackDomain ?: extractDnsQueryDomain(dnsResp) ?: return

            var pos = 12
            for (q in 0 until qdCount) {
                pos = skipDnsName(dnsResp, pos)
                pos += 4
                if (pos >= dnsResp.size) return
            }
            for (a in 0 until anCount) {
                if (pos >= dnsResp.size) break
                pos = skipDnsName(dnsResp, pos)
                if (pos + 10 > dnsResp.size) break
                val rType = ((dnsResp[pos].toInt() and 0xFF) shl 8) or (dnsResp[pos + 1].toInt() and 0xFF)
                val rdLen = ((dnsResp[pos + 8].toInt() and 0xFF) shl 8) or (dnsResp[pos + 9].toInt() and 0xFF)
                pos += 10
                if (pos + rdLen > dnsResp.size) break
                if (rType == 1 && rdLen == 4) {
                    val ip = "${dnsResp[pos].toInt() and 0xFF}.${dnsResp[pos + 1].toInt() and 0xFF}.${dnsResp[pos + 2].toInt() and 0xFF}.${dnsResp[pos + 3].toInt() and 0xFF}"
                    rememberIpDomain(ip, domain)
                }
                pos += rdLen
            }
        } catch (_: Exception) {
        }
    }

    private fun skipDnsName(data: ByteArray, start: Int): Int {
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

    fun forwardDnsQuery(socket: DatagramSocket, dnsPayload: ByteArray, queriedDomain: String? = null): ByteArray? {
        val upstreams = listOf("8.8.8.8", "1.1.1.1", "8.8.4.4")
        for (up in upstreams) {
            try {
                socket.soTimeout = 2200
                val address = InetAddress.getByName(up)
                socket.send(DatagramPacket(dnsPayload, dnsPayload.size, address, 53))
                val recvBuf = ByteArray(2048)
                val recvPacket = DatagramPacket(recvBuf, recvBuf.size)
                socket.receive(recvPacket)
                val resp = recvBuf.copyOf(recvPacket.length)
                indexARecordsFromResponse(resp, queriedDomain)
                return resp
            } catch (_: Exception) {
            }
        }
        return null
    }

    fun buildIpv4UdpResponse(request: ParsedUdpPacket, dnsResponse: ByteArray): ByteArray {
        val ipHeaderLen = 20
        val udpLen = 8 + dnsResponse.size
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

        System.arraycopy(request.dstIp, 0, out, 12, 4)
        System.arraycopy(request.srcIp, 0, out, 16, 4)

        val ipChecksum = computeChecksum(out, 0, ipHeaderLen)
        buf.putShort(10, ipChecksum.toShort())

        buf.putShort(20, request.dstPort.toShort())
        buf.putShort(22, request.srcPort.toShort())
        buf.putShort(24, udpLen.toShort())
        buf.putShort(26, 0.toShort())

        System.arraycopy(dnsResponse, 0, out, 28, dnsResponse.size)

        val udpChecksum = computeUdpChecksum(out, 12, 16, 20, udpLen)
        buf.putShort(26, udpChecksum.toShort())
        return out
    }

    private fun computeChecksum(data: ByteArray, offset: Int, length: Int): Int {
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

    private fun computeUdpChecksum(packet: ByteArray, srcOff: Int, dstOff: Int, udpOff: Int, udpLen: Int): Int {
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
