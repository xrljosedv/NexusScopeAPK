package com.xrljosedv.nexusscope.engine

import android.content.Context
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.model.CaptureEntry
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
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

class VpnTcpRelay(
    private val context: Context,
    private val vpnService: VpnService,
    private val tunOutput: FileOutputStream,
    private val mitmPort: Int,
    private val onAppActivityDetected: (String, String) -> Unit
) {

    data class FlowKey(val srcIp: Int, val srcPort: Int, val dstIp: Int, val dstPort: Int)

    private inner class TcpFlow(
        val key: FlowKey,
        val srcIpBytes: ByteArray,
        val dstIpBytes: ByteArray,
        val dstIpStr: String,
        val pkgName: String,
        val appName: String,
        @Volatile var expectedClientSeq: Long,
        @Volatile var serverSeq: Long,
        @Volatile var clientAckedSeq: Long,
        @Volatile var clientWindow: Int
    ) {
        val outboundQueue = Channel<ByteArray>(Channel.UNLIMITED)
        @Volatile var upstreamSocket: Socket? = null
        @Volatile var workerJob: Job? = null
        @Volatile var readerJob: Job? = null
        @Volatile var clientFinReceived = false
        @Volatile var lastActiveAt: Long = System.currentTimeMillis()
        @Volatile var isPlainHttp = false
        @Volatile var plainHttpUrl: String = ""
        @Volatile var plainHttpMethod: String = ""
        @Volatile var plainReqHeaders: Map<String, String> = emptyMap()
        @Volatile var plainReqBody: String = ""
        @Volatile var plainRespCaptured = false
        val plainRespBuf = ByteArrayOutputStream(8192)
        val closed = AtomicBoolean(false)

        fun closeQuietly() {
            if (!closed.compareAndSet(false, true)) return
            outboundQueue.close()
            workerJob?.cancel()
            readerJob?.cancel()
            try { upstreamSocket?.close() } catch (_: Exception) {}
            upstreamSocket = null
            flows.remove(key)
        }
    }

    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val dnsScope = CoroutineScope(SupervisorJob() + Dispatchers.IO.limitedParallelism(24))
    private val flows = ConcurrentHashMap<FlowKey, TcpFlow>()
    private val recentLiveHostAt = ConcurrentHashMap<String, Long>()
    private val rand = SecureRandom()
    private val tunWriteLock = Any()
    private var cleanupJob: Job? = null

    fun startMaintenance() {
        cleanupJob?.cancel()
        cleanupJob = scope.launch {
            while (isActive) {
                delay(15_000L)
                val cutoff = System.currentTimeMillis() - 75_000L
                for (entry in flows.values) {
                    if (entry.lastActiveAt < cutoff) entry.closeQuietly()
                }
            }
        }
    }

    fun shutdown() {
        cleanupJob?.cancel()
        for (flow in flows.values) flow.closeQuietly()
        flows.clear()
        dnsScope.cancel()
        scope.cancel()
    }

    fun handleIpPacket(packet: ByteArray, length: Int) {
        if (length < 20) return
        val version = (packet[0].toInt() shr 4) and 0x0F
        if (version == 6) {
            handleIpv6FastFallback(packet, length)
            return
        }
        if (version != 4) return
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8) return
        val protocol = packet[9].toInt() and 0xFF
        when (protocol) {
            17 -> handleUdpPacket(packet, length, ihl)
            6 -> handleTcpPacket(packet, length, ihl)
        }
    }

    private fun handleIpv6FastFallback(packet: ByteArray, length: Int) {
        if (length < 60) return
        val nextHeader = packet[6].toInt() and 0xFF
        if (nextHeader != 6) return
        val flags = packet[53].toInt() and 0xFF
        val isSyn = (flags and FLAG_SYN) != 0
        val isAck = (flags and FLAG_ACK) != 0
        if (!isSyn || isAck) return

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
        buf.putShort(54, 0.toShort())
        buf.putShort(56, 0.toShort())
        buf.putShort(58, 0.toShort())

        var sum = 0L
        for (i in 8 until 40 step 2) sum += readU16(out, i).toLong()
        sum += 20L
        sum += 6L
        for (i in 40 until 60 step 2) sum += readU16(out, i).toLong()
        while ((sum shr 16) != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        buf.putShort(56, (sum.inv() and 0xFFFF).toShort())
        writeTunPacket(out)
    }

    private fun handleUdpPacket(packet: ByteArray, length: Int, ihl: Int) {
        val srcPort = readU16(packet, ihl)
        val dstPort = readU16(packet, ihl + 2)
        if (dstPort == 443) {
            // Drop QUIC/HTTP3 so apps cleanly fall back to TCP/443
            return
        }
        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)
        val udpLen = readU16(packet, ihl + 4)
        val payloadLen = minOf(udpLen - 8, length - (ihl + 8))
        if (payloadLen <= 0) return
        val payload = packet.copyOfRange(ihl + 8, ihl + 8 + payloadLen)

        if (dstPort == 53) {
            val domain = DnsPacketHandler.extractDnsQueryDomain(payload)
            val (pkgName, appName) = resolveOwnerApp(17, srcIp, srcPort, dstIp, dstPort)
            if (!domain.isNullOrBlank() && !DeviceFilter.isDeviceOsNoiseUrl("https://$domain")) {
                ScopeRepository.addEntry(
                    CaptureEntry(
                        id = 0L,
                        packageName = pkgName,
                        appName = appName,
                        kind = "vpn-dns",
                        method = "DNS",
                        url = "https://$domain",
                        host = domain,
                        sourceFile = "LIVE-DNS",
                        tags = setOf("NET", "LIVE")
                    ),
                    deduplicate = true
                )
            }
            val parsed = DnsPacketHandler.ParsedUdpPacket(ihl, srcIp, dstIp, srcPort, dstPort, payload, domain)
            dnsScope.launch {
                val ds = DatagramSocket()
                try {
                    vpnService.protect(ds)
                    val resp = DnsPacketHandler.forwardDnsQuery(ds, payload, domain)
                    if (resp != null) {
                        writeTunPacket(DnsPacketHandler.buildIpv4UdpResponse(parsed, resp))
                    }
                } finally {
                    ds.close()
                }
            }
            return
        }

        val parsedGeneric = DnsPacketHandler.ParsedUdpPacket(ihl, srcIp, dstIp, srcPort, dstPort, payload, null)
        dnsScope.launch {
            val ds = DatagramSocket()
            try {
                vpnService.protect(ds)
                ds.soTimeout = 3500
                val dstAddr = InetAddress.getByAddress(dstIp)
                ds.send(DatagramPacket(payload, payload.size, dstAddr, dstPort))
                val buf = ByteArray(2048)
                val rp = DatagramPacket(buf, buf.size)
                ds.receive(rp)
                writeTunPacket(DnsPacketHandler.buildIpv4UdpResponse(parsedGeneric, buf.copyOf(rp.length)))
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
            flows[key]?.closeQuietly()
            return
        }

        if (isSyn && !isAck) {
            if (dstPort == 853) {
                // Reject DNS-over-TLS so Android cleanly falls back to UDP/53 DNS
                sendStandaloneRst(srcIpBytes, dstIpBytes, srcPort, dstPort, (seq + 1L) and 0xFFFFFFFFL)
                return
            }

            flows[key]?.closeQuietly()
            if (flows.size > 360) {
                flows.values.minByOrNull { it.lastActiveAt }?.closeQuietly()
            }

            val dstIpStr = ipBytesToString(dstIpBytes)
            val (pkgName, appName) = resolveOwnerApp(6, srcIpBytes, srcPort, dstIpBytes, dstPort)
            val initServerSeq = (rand.nextInt() and 0x7FFFFFFF).toLong()

            val flow = TcpFlow(
                key = key,
                srcIpBytes = srcIpBytes,
                dstIpBytes = dstIpBytes,
                dstIpStr = dstIpStr,
                pkgName = pkgName,
                appName = appName,
                expectedClientSeq = (seq + 1L) and 0xFFFFFFFFL,
                serverSeq = initServerSeq,
                clientAckedSeq = initServerSeq,
                clientWindow = maxOf(window, 32768)
            )
            flows[key] = flow

            // Instant Deferred-Connect SYN-ACK (zero wasted sockets & zero swap races)
            sendTcpPacket(flow, FLAG_SYN or FLAG_ACK, null, includeMss = true)
            flow.serverSeq = (flow.serverSeq + 1L) and 0xFFFFFFFFL
            flow.workerJob = scope.launch { runFlowWorker(flow) }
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

    private suspend fun runFlowWorker(flow: TcpFlow) {
        try {
            val isClientFirstPort = flow.key.dstPort in setOf(80, 443, 8080, 8443)
            val waitMs = if (isClientFirstPort) 2500L else 250L
            var firstPayload = withTimeoutOrNull(waitMs) { flow.outboundQueue.receiveCatching().getOrNull() }

            if (flow.closed.get()) return

            // Reassemble multi-segment Post-Quantum TLS 1.3 ClientHello (Android 14-16 X25519MLKEM768 is ~1600-1800 bytes across 2 TCP segments!)
            if (firstPayload != null && TlsSniParser.isTlsClientHello(firstPayload)) {
                val needed = minOf(TlsSniParser.expectedTlsRecordTotalLength(firstPayload), 8192)
                if (needed > firstPayload.size) {
                    val combined = ByteArrayOutputStream(needed)
                    combined.write(firstPayload)
                    while (combined.size() < needed && !flow.closed.get()) {
                        val nextSeg = withTimeoutOrNull(600L) { flow.outboundQueue.receiveCatching().getOrNull() } ?: break
                        combined.write(nextSeg)
                    }
                    firstPayload = combined.toByteArray()
                }
            }

            var targetSocket: Socket? = null
            var resolvedDomain = DnsPacketHandler.lookupDomainForIp(flow.dstIpStr)

            if (firstPayload != null && TlsSniParser.isTlsClientHello(firstPayload)) {
                val tlsInfo = TlsSniParser.parseClientHello(firstPayload)
                val sni = tlsInfo?.sni ?: resolvedDomain ?: flow.dstIpStr
                resolvedDomain = sni
                if (tlsInfo != null && !DeviceFilter.isDeviceOsNoiseUrl("https://$sni")) {
                    CryptoSslAnalyzer.recordLiveTlsHandshake(flow.pkgName, flow.appName, sni, flow.key.dstPort, tlsInfo)
                }
                val activeFg = ScopeRepository.activeForegroundPackage.value
                if ((activeFg.isBlank() || flow.pkgName == activeFg) && !DeviceFilter.isDeviceOsNoiseUrl("https://$sni") && !SdkNoiseFilter.isAdOrSdkHost(sni)) {
                    ContinuousLiveCollector.onLiveHostObserved(
                        context = vpnService.applicationContext,
                        packageName = flow.pkgName,
                        appName = flow.appName,
                        host = sni
                    )
                }
                if (!DeviceFilter.isDeviceOsNoiseUrl("https://$sni")) {
                    val now = System.currentTimeMillis()
                    val burstKey = "${flow.pkgName}|$sni"
                    val prevAt = recentLiveHostAt[burstKey] ?: 0L
                    if (now - prevAt >= 350L) {
                        recentLiveHostAt[burstKey] = now
                        val portSuffix = if (flow.key.dstPort == 443) "" else ":${flow.key.dstPort}"
                        val tlsSummary = if (tlsInfo != null) {
                            "${tlsInfo.tlsVersion} · JA3: ${tlsInfo.ja3Hash}\nALPN: ${tlsInfo.alpnProtocols.joinToString(",")}\nCiphers: ${tlsInfo.cipherNames.joinToString(", ")}\nGroups: ${tlsInfo.supportedGroups.joinToString(", ")}"
                        } else ""
                        ScopeRepository.addEntry(
                            CaptureEntry(
                                id = 0L,
                                packageName = flow.pkgName,
                                appName = flow.appName,
                                kind = "proxy-https",
                                method = "TLS",
                                url = "https://$sni$portSuffix",
                                host = sni,
                                sourceFile = if (tlsInfo?.isPostQuantum == true) "LIVE-TLS1.3-PQ" else "LIVE-SSL",
                                respBody = tlsSummary,
                                tags = setOf("NET", "LIVE")
                            ),
                            deduplicate = false
                        )
                    }
                }

                if (LocalProxyServer.shouldMitmHost(sni) && mitmPort > 0) {
                    try {
                        val ms = Socket()
                        vpnService.protect(ms)
                        ms.tcpNoDelay = true
                        ms.connect(InetSocketAddress("127.0.0.1", mitmPort), 3500)
                        val safePkg = flow.pkgName.replace(" ", "_")
                        val safeApp = flow.appName.replace("\n", " ").replace("\r", " ")
                        val preamble = "NEXUSMITM $sni ${flow.dstIpStr} ${flow.key.dstPort} $safePkg $safeApp\n"
                        val os = ms.getOutputStream()
                        os.write(preamble.toByteArray(Charsets.UTF_8))
                        os.write(firstPayload)
                        os.flush()
                        targetSocket = ms
                    } catch (_: Exception) {
                        targetSocket = null
                    }
                }
            } else if (firstPayload != null) {
                inspectPlainHttpRequest(flow, firstPayload, resolvedDomain)
            }

            if (targetSocket == null) {
                if (!resolvedDomain.isNullOrBlank() && !DeviceFilter.isDeviceOsNoiseUrl("https://$resolvedDomain") && !flow.isPlainHttp) {
                    val scheme = if (flow.key.dstPort == 443) "https" else "http"
                    ScopeRepository.addEntry(
                        CaptureEntry(
                            id = 0L,
                            packageName = flow.pkgName,
                            appName = flow.appName,
                            kind = "proxy-https",
                            method = "TCP",
                            url = "$scheme://$resolvedDomain:${flow.key.dstPort}",
                            host = resolvedDomain,
                            sourceFile = "LIVE-TCP",
                            tags = setOf("NET", "LIVE")
                        ),
                        deduplicate = true
                    )
                }
                val direct = Socket()
                vpnService.protect(direct)
                direct.tcpNoDelay = true
                direct.soTimeout = 45000
                direct.connect(InetSocketAddress(flow.dstIpStr, flow.key.dstPort), 8000)
                if (firstPayload != null) {
                    val os = direct.getOutputStream()
                    os.write(firstPayload)
                    os.flush()
                }
                targetSocket = direct
            }

            if (flow.closed.get()) {
                try { targetSocket.close() } catch (_: Exception) {}
                return
            }

            flow.upstreamSocket = targetSocket
            val upstreamOut = targetSocket.getOutputStream()
            val upstreamIn = targetSocket.getInputStream()

            flow.readerJob = scope.launch { readUpstreamToTun(flow, upstreamIn) }

            for (chunk in flow.outboundQueue) {
                if (flow.closed.get()) break
                upstreamOut.write(chunk)
                upstreamOut.flush()
                flow.lastActiveAt = System.currentTimeMillis()
            }
            if (flow.clientFinReceived && !flow.closed.get()) {
                try { targetSocket.shutdownOutput() } catch (_: Exception) {}
            }
        } catch (_: Exception) {
            if (!flow.closed.get()) {
                sendTcpPacket(flow, FLAG_RST or FLAG_ACK, null, includeMss = false)
            }
            flow.closeQuietly()
        }
    }

    private fun inspectPlainHttpRequest(flow: TcpFlow, payload: ByteArray, resolvedDomain: String?) {
        val preview = try { String(payload, 0, minOf(payload.size, 4096), Charsets.ISO_8859_1) } catch (_: Exception) { return }
        val firstLine = preview.substringBefore("\r\n")
        val parts = firstLine.split(" ")
        if (parts.size >= 3 && parts[0] in setOf("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS") && parts[2].startsWith("HTTP/")) {
            val method = parts[0]
            val path = parts[1]
            val headerPart = preview.substringBefore("\r\n\r\n")
            val headers = LinkedHashMap<String, String>()
            headerPart.split("\r\n").drop(1).forEach { line ->
                val idx = line.indexOf(':')
                if (idx > 0) headers[line.substring(0, idx).trim()] = line.substring(idx + 1).trim()
            }
            val host = headers.entries.firstOrNull { it.key.equals("Host", true) }?.value ?: resolvedDomain ?: flow.dstIpStr
            val fullUrl = if (path.startsWith("http://", true) || path.startsWith("https://", true)) path else "http://$host$path"
            val reqBody = if (preview.contains("\r\n\r\n")) preview.substringAfter("\r\n\r\n") else ""

            flow.isPlainHttp = true
            flow.plainHttpMethod = method
            flow.plainHttpUrl = fullUrl
            flow.plainReqHeaders = headers
            flow.plainReqBody = reqBody

            ScopeRepository.addEntry(
                CaptureEntry(
                    id = 0L,
                    packageName = flow.pkgName,
                    appName = flow.appName,
                    kind = "proxy-http",
                    method = method,
                    url = fullUrl,
                    host = host.substringBefore(":"),
                    sourceFile = "LIVE-HTTP",
                    reqHeaders = headers,
                    reqBody = reqBody.take(4000),
                    tags = setOf("NET", "LIVE")
                ),
                deduplicate = false
            )
        }
    }

    private suspend fun readUpstreamToTun(flow: TcpFlow, input: InputStream) {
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
                val chunk = buf.copyOf(n)

                if (flow.isPlainHttp && !flow.plainRespCaptured && flow.plainRespBuf.size() < 16384) {
                    flow.plainRespBuf.write(chunk, 0, minOf(chunk.size, 16384 - flow.plainRespBuf.size()))
                }

                sendTcpPacket(flow, FLAG_PSH or FLAG_ACK, chunk, includeMss = false)
                flow.serverSeq = (flow.serverSeq + n.toLong()) and 0xFFFFFFFFL
            }

            if (flow.isPlainHttp && flow.plainRespBuf.size() > 0 && !flow.plainRespCaptured) {
                flow.plainRespCaptured = true
                recordPlainHttpResponse(flow)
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
            flow.closeQuietly()
        }
    }

    private fun recordPlainHttpResponse(flow: TcpFlow) {
        try {
            val raw = String(flow.plainRespBuf.toByteArray(), Charsets.ISO_8859_1)
            val headerBlock = raw.substringBefore("\r\n\r\n")
            val bodyPart = if (raw.contains("\r\n\r\n")) raw.substringAfter("\r\n\r\n") else ""
            val lines = headerBlock.split("\r\n")
            val status = lines.firstOrNull()?.split(" ")?.getOrNull(1)?.toIntOrNull() ?: 0
            val respH = LinkedHashMap<String, String>()
            for (i in 1 until lines.size) {
                val idx = lines[i].indexOf(':')
                if (idx > 0) respH[lines[i].substring(0, idx).trim()] = lines[i].substring(idx + 1).trim()
            }
            val ct = respH.entries.firstOrNull { it.key.equals("Content-Type", true) }?.value ?: ""
            ScopeRepository.addEntry(
                CaptureEntry(
                    id = 0L,
                    packageName = flow.pkgName,
                    appName = flow.appName,
                    kind = "proxy-http",
                    method = flow.plainHttpMethod,
                    url = flow.plainHttpUrl,
                    status = status,
                    sourceFile = "LIVE-HTTP",
                    reqHeaders = flow.plainReqHeaders,
                    reqBody = flow.plainReqBody.take(4000),
                    respHeaders = respH,
                    respBody = bodyPart.take(8000),
                    respContentType = ct,
                    tags = setOf("NET", "LIVE")
                ),
                deduplicate = false
            )
        } catch (_: Exception) {}
    }

    private fun resolveOwnerApp(protocol: Int, srcIp: ByteArray, srcPort: Int, dstIp: ByteArray, dstPort: Int): Pair<String, String> {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            try {
                val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                val local = InetSocketAddress(InetAddress.getByAddress(srcIp), srcPort)
                val remote = InetSocketAddress(InetAddress.getByAddress(dstIp), dstPort)
                val uid = cm.getConnectionOwnerUid(protocol, local, remote)
                if (uid > 0) {
                    val pkg = context.packageManager.getPackagesForUid(uid)?.firstOrNull()
                    if (!pkg.isNullOrBlank() && pkg != context.packageName) {
                        val ai = context.packageManager.getApplicationInfo(pkg, 0)
                        val label = context.packageManager.getApplicationLabel(ai)?.toString()?.ifBlank { pkg } ?: pkg
                        if (!DeviceFilter.isDeviceOrSystemPackage(pkg, ai)) {
                            onAppActivityDetected(pkg, label)
                        }
                        return pkg to label
                    }
                }
            } catch (_: Exception) {}
        }
        val activePkg = ScopeRepository.activeForegroundPackage.value.ifBlank { "live.apk" }
        val activeLabel = ScopeRepository.activeForegroundLabel.value.ifBlank { "APK En Vivo" }
        return activePkg to activeLabel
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
        buf.putShort(10, computeIpChecksum(out, 0, 20).toShort())
        buf.putShort(20, dstPort.toShort())
        buf.putShort(22, srcPort.toShort())
        buf.putInt(24, 0)
        buf.putInt(28, ackNum.toInt())
        out[32] = 0x50.toByte()
        out[33] = (FLAG_RST or FLAG_ACK).toByte()
        buf.putShort(36, computeTcpChecksum(out, 12, 16, 20, 20).toShort())
        writeTunPacket(out)
    }

    private fun sendTcpPacket(flow: TcpFlow, flags: Int, payload: ByteArray?, includeMss: Boolean) {
        val ipHeaderLen = 20
        val tcpHeaderLen = if (includeMss) 24 else 20
        val payloadLen = payload?.size ?: 0
        val totalLen = ipHeaderLen + tcpHeaderLen + payloadLen
        val out = ByteArray(totalLen)
        val buf = ByteBuffer.wrap(out)

        out[0] = 0x45.toByte()
        out[1] = 0x00.toByte()
        buf.putShort(2, totalLen.toShort())
        buf.putShort(4, (System.nanoTime().toInt() and 0xFFFF).toShort())
        buf.putShort(6, 0x4000.toShort())
        out[8] = 64.toByte()
        out[9] = 6.toByte()
        buf.putShort(10, 0.toShort())

        System.arraycopy(flow.dstIpBytes, 0, out, 12, 4)
        System.arraycopy(flow.srcIpBytes, 0, out, 16, 4)
        buf.putShort(10, computeIpChecksum(out, 0, ipHeaderLen).toShort())

        buf.putShort(20, flow.key.dstPort.toShort())
        buf.putShort(22, flow.key.srcPort.toShort())
        buf.putInt(24, flow.serverSeq.toInt())
        buf.putInt(28, flow.expectedClientSeq.toInt())
        out[32] = ((tcpHeaderLen / 4) shl 4).toByte()
        out[33] = flags.toByte()
        buf.putShort(34, 65535.toShort())
        buf.putShort(36, 0.toShort())
        buf.putShort(38, 0.toShort())

        if (includeMss) {
            out[40] = 0x02.toByte()
            out[41] = 0x04.toByte()
            buf.putShort(42, 1360.toShort())
        }

        if (payload != null && payloadLen > 0) {
            System.arraycopy(payload, 0, out, ipHeaderLen + tcpHeaderLen, payloadLen)
        }

        val tcpChecksum = computeTcpChecksum(out, 12, 16, 20, tcpHeaderLen + payloadLen)
        buf.putShort(36, tcpChecksum.toShort())
        writeTunPacket(out)
    }

    private fun writeTunPacket(packet: ByteArray) {
        synchronized(tunWriteLock) {
            try { tunOutput.write(packet) } catch (_: Exception) {}
        }
    }

    private fun computeIpChecksum(data: ByteArray, offset: Int, length: Int): Int {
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

    private fun computeTcpChecksum(packet: ByteArray, srcOff: Int, dstOff: Int, tcpOff: Int, tcpLen: Int): Int {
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
