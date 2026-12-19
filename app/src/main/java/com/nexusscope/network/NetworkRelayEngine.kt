package com.nexusscope.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import com.nexusscope.analyzer.DnsAnalyzer
import com.nexusscope.analyzer.HttpMetadataAnalyzer
import com.nexusscope.analyzer.TlsMetadataAnalyzer
import com.nexusscope.data.NexusTrafficRepository
import com.nexusscope.database.ConnectionEntity
import com.nexusscope.utils.AppPackageHelper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.io.ByteArrayOutputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class NetworkRelayEngine(
    private val context: Context,
    private val vpnService: VpnService,
    private val tunOutput: FileOutputStream,
    private val repository: NexusTrafficRepository,
    private val sessionId: Long
) {

    data class FlowKey(val srcIp: Int, val srcPort: Int, val dstIp: Int, val dstPort: Int)

    private inner class TcpSessionFlow(
        val key: FlowKey,
        val srcIpBytes: ByteArray,
        val dstIpBytes: ByteArray,
        val dstIpStr: String,
        val packageName: String,
        val appName: String,
        @Volatile var expectedClientSeq: Long,
        @Volatile var serverSeq: Long,
        @Volatile var clientAckedSeq: Long,
        @Volatile var clientWindow: Int
    ) {
        val outboundQueue = Channel<ByteArray>(Channel.UNLIMITED)
        val bytesSent = AtomicLong(0L)
        val bytesReceived = AtomicLong(0L)
        val closed = AtomicBoolean(false)
        val startedAt = System.currentTimeMillis()
        @Volatile var lastActiveAt = startedAt
        @Volatile var upstreamSocket: Socket? = null
        @Volatile var workerJob: Job? = null
        @Volatile var readerJob: Job? = null
        @Volatile var clientFinReceived = false
        @Volatile var protocol: String = if (key.dstPort == 443) "HTTPS" else if (key.dstPort == 80) "HTTP" else "TCP"
        @Volatile var domain: String? = DnsAnalyzer.resolveCachedDomain(dstIpStr)
        @Volatile var httpMethod: String? = null
        @Volatile var httpPath: String? = null
        @Volatile var httpStatusCode: Int? = null
        @Volatile var contentType: String? = null
        @Volatile var tlsVersion: String? = null
        @Volatile var tlsAlpn: String? = null
        @Volatile var metadataSummary: String? = null
        @Volatile var checkedPlainResponse = false

        fun closeAndFlush() {
            if (!closed.compareAndSet(false, true)) return
            outboundQueue.close()
            workerJob?.cancel()
            readerJob?.cancel()
            try { upstreamSocket?.close() } catch (_: Exception) {}
            upstreamSocket = null
            flows.remove(key)
            updateActiveCounter()
            flushObservedRecord()
        }

        fun flushObservedRecord() {
            val sent = bytesSent.get()
            val recv = bytesReceived.get()
            val resolvedDomain = domain ?: DnsAnalyzer.resolveCachedDomain(dstIpStr)
            val dedup = "$sessionId|$packageName|${resolvedDomain ?: dstIpStr}|${key.dstPort}|$protocol|${httpMethod.orEmpty()}|${httpPath.orEmpty()}"
            val entity = ConnectionEntity(
                sessionId = sessionId,
                dedupKey = dedup,
                appName = appName,
                packageName = packageName,
                domain = resolvedDomain,
                destinationIp = dstIpStr,
                destinationPort = key.dstPort,
                protocol = protocol,
                timestamp = System.currentTimeMillis(),
                bytesSent = sent,
                bytesReceived = recv,
                dnsDomain = DnsAnalyzer.resolveCachedDomain(dstIpStr),
                httpMethod = httpMethod,
                httpPath = httpPath,
                httpStatusCode = httpStatusCode,
                contentType = contentType,
                tlsVersion = tlsVersion,
                tlsAlpn = tlsAlpn,
                metadata = metadataSummary
            )
            persistScope.launch { repository.recordObservedConnection(entity) }
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    private val relayScope = CoroutineScope(SupervisorJob() + Dispatchers.IO.limitedParallelism(48))
    private val persistScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val flows = ConcurrentHashMap<FlowKey, TcpSessionFlow>()
    private val random = SecureRandom()
    private val tunWriteLock = Any()
    private var maintenanceJob: Job? = null

    fun startMaintenance() {
        maintenanceJob?.cancel()
        maintenanceJob = relayScope.launch {
            while (isActive) {
                delay(15_000L)
                val cutoff = System.currentTimeMillis() - 70_000L
                for (flow in flows.values) {
                    if (flow.lastActiveAt < cutoff) flow.closeAndFlush()
                }
            }
        }
    }

    fun shutdown() {
        maintenanceJob?.cancel()
        for (flow in flows.values) flow.closeAndFlush()
        flows.clear()
        updateActiveCounter()
        relayScope.cancel()
        persistScope.cancel()
    }

    fun processPacket(packet: ByteArray, length: Int) {
        if (length < 20) return
        val version = (packet[0].toInt() shr 4) and 0x0F
        if (version == 6) {
            handleIpv6FastRst(packet, length)
            return
        }
        if (version != 4) return
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8) return
        when (packet[9].toInt() and 0xFF) {
            17 -> handleUdpPacket(packet, length, ihl)
            6 -> handleTcpPacket(packet, length, ihl)
        }
    }

    private fun handleIpv6FastRst(packet: ByteArray, length: Int) {
        if (length < 60) return
        if ((packet[6].toInt() and 0xFF) != 6) return
        val flags = packet[53].toInt() and 0xFF
        if ((flags and FLAG_SYN) == 0 || (flags and FLAG_ACK) != 0) return

        val srcIp = packet.copyOfRange(8, 24)
        val dstIp = packet.copyOfRange(24, 40)
        val srcPort = readU16(packet, 40)
        val dstPort = readU16(packet, 42)
        val seq = readU32(packet, 44)

        val out = ByteArray(60)
        val buf = ByteBuffer.wrap(out)
        out[0] = 0x60.toByte()
        buf.putShort(4, 20.toShort())
        out[6] = 6.toByte()
        out[7] = 64.toByte()
        System.arraycopy(dstIp, 0, out, 8, 16)
        System.arraycopy(srcIp, 0, out, 24, 16)
        buf.putShort(40, dstPort.toShort())
        buf.putShort(42, srcPort.toShort())
        buf.putInt(44, 0)
        buf.putInt(48, ((seq + 1L) and 0xFFFFFFFFL).toInt())
        out[52] = 0x50.toByte()
        out[53] = (FLAG_RST or FLAG_ACK).toByte()

        var sum = 0L
        for (i in 8 until 40 step 2) sum += readU16(out, i).toLong()
        sum += 26L
        for (i in 40 until 60 step 2) sum += readU16(out, i).toLong()
        while ((sum shr 16) != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        buf.putShort(56, (sum.inv() and 0xFFFF).toShort())
        writeTun(out)
    }

    private fun handleUdpPacket(packet: ByteArray, length: Int, ihl: Int) {
        val srcPort = readU16(packet, ihl)
        val dstPort = readU16(packet, ihl + 2)
        if (dstPort == 443) return

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)
        val udpLen = readU16(packet, ihl + 4)
        val payloadLen = minOf(udpLen - 8, length - (ihl + 8))
        if (payloadLen <= 0) return
        val payload = packet.copyOfRange(ihl + 8, ihl + 8 + payloadLen)
        val frame = DnsAnalyzer.UdpDatagramFrame(srcIp, dstIp, srcPort, dstPort, payload)

        if (dstPort == 53) {
            val query = DnsAnalyzer.parseQuery(payload)
            val (pkgName, appName) = resolveOwnerApp(17, srcIp, srcPort, dstIp, dstPort)
            relayScope.launch {
                val ds = DatagramSocket()
                try {
                    vpnService.protect(ds)
                    val resp = DnsAnalyzer.forwardDnsQuery(ds, payload)
                    if (resp != null) {
                        val resolvedIp = DnsAnalyzer.extractFirstARecordIp(resp, query?.domain)
                        writeTun(DnsAnalyzer.buildIpv4UdpResponsePacket(frame, resp))
                        if (query != null) {
                            repository.recordDnsQuery(
                                sessionId = sessionId,
                                domain = query.domain,
                                appName = appName,
                                packageName = pkgName,
                                resolvedIp = resolvedIp,
                                queryType = query.queryType
                            )
                        }
                    }
                } catch (ex: Exception) {
                    persistScope.launch {
                        repository.recordError(sessionId, "DNS", "Error reenviando consulta DNS", ex.message)
                    }
                } finally {
                    ds.close()
                }
            }
            return
        }

        val (pkgName, appName) = resolveOwnerApp(17, srcIp, srcPort, dstIp, dstPort)
        val dstIpStr = ipBytesToString(dstIp)
        relayScope.launch {
            val ds = DatagramSocket()
            try {
                vpnService.protect(ds)
                ds.soTimeout = 3500
                ds.send(DatagramPacket(payload, payload.size, InetAddress.getByAddress(dstIp), dstPort))
                val buf = ByteArray(2048)
                val rp = DatagramPacket(buf, buf.size)
                ds.receive(rp)
                val respData = buf.copyOf(rp.length)
                writeTun(DnsAnalyzer.buildIpv4UdpResponsePacket(frame, respData))
                val cachedDomain = DnsAnalyzer.resolveCachedDomain(dstIpStr)
                repository.recordObservedConnection(
                    ConnectionEntity(
                        sessionId = sessionId,
                        dedupKey = "$sessionId|$pkgName|${cachedDomain ?: dstIpStr}|$dstPort|UDP",
                        appName = appName,
                        packageName = pkgName,
                        domain = cachedDomain,
                        destinationIp = dstIpStr,
                        destinationPort = dstPort,
                        protocol = "UDP",
                        timestamp = System.currentTimeMillis(),
                        bytesSent = payload.size.toLong(),
                        bytesReceived = respData.size.toLong(),
                        dnsDomain = cachedDomain,
                        metadata = "UDP datagram"
                    )
                )
            } catch (_: Exception) {
            } finally {
                ds.close()
            }
        }
    }

    private fun handleTcpPacket(packet: ByteArray, length: Int, ihl: Int) {
        if (length < ihl + 20) return
        val srcIpBytes = packet.copyOfRange(12, 16)
        val dstIpBytes = packet.copyOfRange(16, 20)
        val srcIpInt = readI32(packet, 12)
        val dstIpInt = readI32(packet, 16)
        val srcPort = readU16(packet, ihl)
        val dstPort = readU16(packet, ihl + 2)
        val seq = readU32(packet, ihl + 4)
        val ack = readU32(packet, ihl + 8)
        val tcpHeaderLen = ((packet[ihl + 12].toInt() ushr 4) and 0x0F) * 4
        if (tcpHeaderLen < 20 || length < ihl + tcpHeaderLen) return
        val flags = packet[ihl + 13].toInt() and 0xFF
        val window = readU16(packet, ihl + 14)

        val isSyn = (flags and FLAG_SYN) != 0
        val isAck = (flags and FLAG_ACK) != 0
        val isFin = (flags and FLAG_FIN) != 0
        val isRst = (flags and FLAG_RST) != 0

        val payloadOff = ihl + tcpHeaderLen
        val payloadLen = length - payloadOff
        val key = FlowKey(srcIpInt, srcPort, dstIpInt, dstPort)

        if (isRst) {
            flows[key]?.closeAndFlush()
            return
        }

        if (isSyn && !isAck) {
            if (dstPort == 853) {
                sendStandaloneRst(srcIpBytes, dstIpBytes, srcPort, dstPort, (seq + 1L) and 0xFFFFFFFFL)
                return
            }
            flows[key]?.closeAndFlush()
            if (flows.size >= 240) {
                flows.values.minByOrNull { it.lastActiveAt }?.closeAndFlush()
            }
            val dstIpStr = ipBytesToString(dstIpBytes)
            val (pkgName, appName) = resolveOwnerApp(6, srcIpBytes, srcPort, dstIpBytes, dstPort)
            val serverInitSeq = (random.nextInt() and 0x7FFFFFFF).toLong()
            val flow = TcpSessionFlow(
                key = key,
                srcIpBytes = srcIpBytes,
                dstIpBytes = dstIpBytes,
                dstIpStr = dstIpStr,
                packageName = pkgName,
                appName = appName,
                expectedClientSeq = (seq + 1L) and 0xFFFFFFFFL,
                serverSeq = serverInitSeq,
                clientAckedSeq = serverInitSeq,
                clientWindow = maxOf(window, 32768)
            )
            flows[key] = flow
            updateActiveCounter()

            sendTcpPacket(flow, FLAG_SYN or FLAG_ACK, null, includeMss = true)
            flow.serverSeq = (flow.serverSeq + 1L) and 0xFFFFFFFFL
            flow.workerJob = relayScope.launch { runTcpWorker(flow) }
            return
        }

        val flow = flows[key] ?: return
        flow.lastActiveAt = System.currentTimeMillis()
        if (isAck) {
            flow.clientAckedSeq = ack
            if (window > 0) flow.clientWindow = maxOf(window, 16384)
        }

        if (payloadLen > 0) {
            val delta = (seq - flow.expectedClientSeq).toInt()
            if (delta != 0) {
                sendTcpPacket(flow, FLAG_ACK, null, includeMss = false)
                return
            }
            val payload = packet.copyOfRange(payloadOff, payloadOff + payloadLen)
            flow.expectedClientSeq = (flow.expectedClientSeq + payloadLen.toLong()) and 0xFFFFFFFFL
            flow.bytesSent.addAndGet(payloadLen.toLong())
            sendTcpPacket(flow, FLAG_ACK, null, includeMss = false)
            flow.outboundQueue.trySend(payload)
        }

        if (isFin) {
            val finSeq = (seq + payloadLen.toLong()) and 0xFFFFFFFFL
            if ((finSeq - flow.expectedClientSeq).toInt() == 0) {
                flow.expectedClientSeq = (flow.expectedClientSeq + 1L) and 0xFFFFFFFFL
            }
            flow.clientFinReceived = true
            sendTcpPacket(flow, FLAG_ACK, null, includeMss = false)
            flow.outboundQueue.close()
        }
    }

    private suspend fun runTcpWorker(flow: TcpSessionFlow) {
        try {
            val waitMs = if (flow.key.dstPort in setOf(80, 443, 8080, 8443)) 2400L else 300L
            var firstPayload = withTimeoutOrNull(waitMs) { flow.outboundQueue.receiveCatching().getOrNull() }
            if (flow.closed.get()) return

            if (firstPayload != null && TlsMetadataAnalyzer.isClientHello(firstPayload)) {
                val needed = minOf(TlsMetadataAnalyzer.expectedRecordLength(firstPayload), 8192)
                if (needed > firstPayload.size) {
                    val merged = ByteArrayOutputStream(needed)
                    merged.write(firstPayload)
                    while (merged.size() < needed && !flow.closed.get()) {
                        val nextSeg = withTimeoutOrNull(550L) { flow.outboundQueue.receiveCatching().getOrNull() } ?: break
                        merged.write(nextSeg)
                    }
                    firstPayload = merged.toByteArray()
                }
                val tlsMeta = TlsMetadataAnalyzer.parseClientHello(firstPayload)
                flow.protocol = "HTTPS"
                if (tlsMeta != null) {
                    if (!tlsMeta.sniDomain.isNullOrBlank()) flow.domain = tlsMeta.sniDomain
                    flow.tlsVersion = tlsMeta.tlsVersion
                    flow.tlsAlpn = tlsMeta.alpnProtocols.takeIf { it.isNotEmpty() }?.joinToString(", ")
                    flow.metadataSummary = tlsMeta.toSummary()
                }
            } else if (firstPayload != null) {
                val httpReq = HttpMetadataAnalyzer.parsePlainRequest(firstPayload)
                if (httpReq != null) {
                    flow.protocol = "HTTP"
                    if (!httpReq.host.isNullOrBlank()) flow.domain = httpReq.host
                    flow.httpMethod = httpReq.method
                    flow.httpPath = httpReq.path
                    if (!httpReq.contentType.isNullOrBlank()) flow.contentType = httpReq.contentType
                    flow.metadataSummary = "HTTP ${httpReq.method} ${httpReq.path}"
                }
            }

            flow.flushObservedRecord()

            val upstream = Socket()
            vpnService.protect(upstream)
            upstream.tcpNoDelay = true
            upstream.connect(InetSocketAddress(flow.dstIpStr, flow.key.dstPort), 9000)

            if (flow.closed.get()) {
                try { upstream.close() } catch (_: Exception) {}
                return
            }

            flow.upstreamSocket = upstream
            val outStream = upstream.getOutputStream()
            val inStream = upstream.getInputStream()

            if (firstPayload != null) {
                outStream.write(firstPayload)
                outStream.flush()
            }

            flow.readerJob = relayScope.launch { readUpstream(flow, inStream) }

            for (chunk in flow.outboundQueue) {
                if (flow.closed.get()) break
                outStream.write(chunk)
                outStream.flush()
                flow.lastActiveAt = System.currentTimeMillis()
            }
            if (flow.clientFinReceived && !flow.closed.get()) {
                try { upstream.shutdownOutput() } catch (_: Exception) {}
            }
        } catch (ex: Exception) {
            if (!flow.closed.get()) {
                sendTcpPacket(flow, FLAG_RST or FLAG_ACK, null, includeMss = false)
                if (flow.metadataSummary == null) {
                    flow.metadataSummary = "Disconnect: ${ex.javaClass.simpleName}"
                }
            }
            flow.closeAndFlush()
        }
    }

    private suspend fun readUpstream(flow: TcpSessionFlow, input: InputStream) {
        val buf = ByteArray(1360)
        try {
            while (!flow.closed.get()) {
                val inFlight = (flow.serverSeq - flow.clientAckedSeq).toInt()
                val winLimit = maxOf(flow.clientWindow, 32768)
                if (inFlight > winLimit && inFlight < 1_000_000) {
                    delay(8L)
                    continue
                }
                val n = input.read(buf)
                if (n <= 0) break
                flow.lastActiveAt = System.currentTimeMillis()
                flow.bytesReceived.addAndGet(n.toLong())
                val chunk = buf.copyOf(n)

                if (flow.protocol == "HTTP" && !flow.checkedPlainResponse) {
                    flow.checkedPlainResponse = true
                    HttpMetadataAnalyzer.parsePlainResponse(chunk)?.let { resp ->
                        flow.httpStatusCode = resp.statusCode
                        if (!resp.contentType.isNullOrBlank()) flow.contentType = resp.contentType
                    }
                }

                sendTcpPacket(flow, FLAG_PSH or FLAG_ACK, chunk, includeMss = false)
                flow.serverSeq = (flow.serverSeq + n.toLong()) and 0xFFFFFFFFL
            }
            if (!flow.closed.get()) {
                sendTcpPacket(flow, FLAG_FIN or FLAG_ACK, null, includeMss = false)
                flow.serverSeq = (flow.serverSeq + 1L) and 0xFFFFFFFFL
            }
        } catch (_: Exception) {
            if (!flow.closed.get()) {
                sendTcpPacket(flow, FLAG_RST or FLAG_ACK, null, includeMss = false)
            }
        } finally {
            flow.closeAndFlush()
        }
    }

    private fun resolveOwnerApp(
        protocol: Int,
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int
    ): Pair<String, String> {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            try {
                val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                val local = InetSocketAddress(InetAddress.getByAddress(srcIp), srcPort)
                val remote = InetSocketAddress(InetAddress.getByAddress(dstIp), dstPort)
                val uid = cm.getConnectionOwnerUid(protocol, local, remote)
                AppPackageHelper.resolveAppForUid(context, uid)?.let { return it }
            } catch (_: Exception) {
            }
        }
        return "android.unknown" to "Sistema / Desconocida"
    }

    private fun updateActiveCounter() {
        repository.updateRuntimeStatus { it.copy(activeConnectionsCount = flows.size) }
    }

    private fun sendStandaloneRst(srcIp: ByteArray, dstIp: ByteArray, srcPort: Int, dstPort: Int, ackNum: Long) {
        val out = ByteArray(40)
        val buf = ByteBuffer.wrap(out)
        out[0] = 0x45.toByte()
        buf.putShort(2, 40.toShort())
        buf.putShort(4, (System.nanoTime().toInt() and 0xFFFF).toShort())
        buf.putShort(6, 0x4000.toShort())
        out[8] = 64.toByte()
        out[9] = 6.toByte()
        System.arraycopy(dstIp, 0, out, 12, 4)
        System.arraycopy(srcIp, 0, out, 16, 4)
        buf.putShort(10, ipChecksum(out, 0, 20).toShort())
        buf.putShort(20, dstPort.toShort())
        buf.putShort(22, srcPort.toShort())
        buf.putInt(24, 0)
        buf.putInt(28, ackNum.toInt())
        out[32] = 0x50.toByte()
        out[33] = (FLAG_RST or FLAG_ACK).toByte()
        buf.putShort(36, tcpChecksum(out, 12, 16, 20, 20).toShort())
        writeTun(out)
    }

    private fun sendTcpPacket(flow: TcpSessionFlow, flags: Int, payload: ByteArray?, includeMss: Boolean) {
        val ipHeaderLen = 20
        val tcpHeaderLen = if (includeMss) 24 else 20
        val payloadLen = payload?.size ?: 0
        val totalLen = ipHeaderLen + tcpHeaderLen + payloadLen
        val out = ByteArray(totalLen)
        val buf = ByteBuffer.wrap(out)

        out[0] = 0x45.toByte()
        buf.putShort(2, totalLen.toShort())
        buf.putShort(4, (System.nanoTime().toInt() and 0xFFFF).toShort())
        buf.putShort(6, 0x4000.toShort())
        out[8] = 64.toByte()
        out[9] = 6.toByte()
        System.arraycopy(flow.dstIpBytes, 0, out, 12, 4)
        System.arraycopy(flow.srcIpBytes, 0, out, 16, 4)
        buf.putShort(10, ipChecksum(out, 0, ipHeaderLen).toShort())

        buf.putShort(20, flow.key.dstPort.toShort())
        buf.putShort(22, flow.key.srcPort.toShort())
        buf.putInt(24, flow.serverSeq.toInt())
        buf.putInt(28, flow.expectedClientSeq.toInt())
        out[32] = ((tcpHeaderLen / 4) shl 4).toByte()
        out[33] = flags.toByte()
        buf.putShort(34, 65535.toShort())

        if (includeMss) {
            out[40] = 0x02.toByte()
            out[41] = 0x04.toByte()
            buf.putShort(42, 1360.toShort())
        }
        if (payload != null && payloadLen > 0) {
            System.arraycopy(payload, 0, out, ipHeaderLen + tcpHeaderLen, payloadLen)
        }
        buf.putShort(36, tcpChecksum(out, 12, 16, 20, tcpHeaderLen + payloadLen).toShort())
        writeTun(out)
    }

    private fun writeTun(packet: ByteArray) {
        synchronized(tunWriteLock) {
            try { tunOutput.write(packet) } catch (_: Exception) {}
        }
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

    private fun tcpChecksum(packet: ByteArray, srcOff: Int, dstOff: Int, tcpOff: Int, tcpLen: Int): Int {
        var sum = 0L
        sum += ((packet[srcOff].toInt() and 0xFF) shl 8) or (packet[srcOff + 1].toInt() and 0xFF)
        sum += ((packet[srcOff + 2].toInt() and 0xFF) shl 8) or (packet[srcOff + 3].toInt() and 0xFF)
        sum += ((packet[dstOff].toInt() and 0xFF) shl 8) or (packet[dstOff + 1].toInt() and 0xFF)
        sum += ((packet[dstOff + 2].toInt() and 0xFF) shl 8) or (packet[dstOff + 3].toInt() and 0xFF)
        sum += 6L
        sum += tcpLen.toLong()
        var i = tcpOff
        val end = tcpOff + tcpLen
        while (i + 1 < end) {
            sum += ((packet[i].toInt() and 0xFF) shl 8) or (packet[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) sum += (packet[i].toInt() and 0xFF) shl 8
        while ((sum shr 16) != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun readU16(b: ByteArray, off: Int): Int = ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)
    private fun readI32(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 24) or ((b[off + 1].toInt() and 0xFF) shl 16) or ((b[off + 2].toInt() and 0xFF) shl 8) or (b[off + 3].toInt() and 0xFF)
    private fun readU32(b: ByteArray, off: Int): Long = readI32(b, off).toLong() and 0xFFFFFFFFL
    private fun ipBytesToString(b: ByteArray): String =
        "${b[0].toInt() and 0xFF}.${b[1].toInt() and 0xFF}.${b[2].toInt() and 0xFF}.${b[3].toInt() and 0xFF}"

    companion object {
        private const val FLAG_FIN = 0x01
        private const val FLAG_SYN = 0x02
        private const val FLAG_RST = 0x04
        private const val FLAG_PSH = 0x08
        private const val FLAG_ACK = 0x10
    }
}
