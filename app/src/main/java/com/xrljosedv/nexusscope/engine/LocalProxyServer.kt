package com.xrljosedv.nexusscope.engine

import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.model.CaptureEntry
import android.graphics.BitmapFactory
import com.xrljosedv.nexusscope.model.CookieItem
import com.xrljosedv.nexusscope.model.MediaAssetItem
import java.security.MessageDigest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import org.brotli.dec.BrotliInputStream
import java.util.zip.GZIPInputStream
import java.util.zip.InflaterInputStream
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

class LocalProxyServer(
    private val context: Context,
    private val port: Int = DEFAULT_PORT,
    private val socketProtector: ((Socket) -> Boolean)? = null
) {
    private var serverSocket: ServerSocket? = null
    @Volatile var boundPort: Int = port
        private set
    private var scope: CoroutineScope? = null
    private var acceptJob: Job? = null

    private val pinnedHostsBypass get() = globalPinnedHostsBypass

    fun start(): Int {
        stop()
        scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val ss = ServerSocket()
            ss.reuseAddress = true
            try {
                ss.bind(InetSocketAddress("127.0.0.1", port), 128)
            } catch (_: Exception) {
                ss.bind(InetSocketAddress("127.0.0.1", 0), 128)
            }
            boundPort = ss.localPort
            serverSocket = ss
            ScopeRepository.wifiProxyRunning.set(true)
            acceptJob = scope?.launch {
                try { CertAuthorityManager.ensureCaReady(context) } catch (_: Exception) {}
                try {
                    while (isActive && !ss.isClosed) {
                        val client = try { ss.accept() } catch (_: Exception) { break }
                        launch { handleClient(client) }
                    }
                } finally {
                    ScopeRepository.wifiProxyRunning.set(false)
                }
            }
        } catch (_: Exception) {
            ScopeRepository.wifiProxyRunning.set(false)
            boundPort = 0
        }
        return boundPort
    }

    fun stop() {
        ScopeRepository.wifiProxyRunning.set(false)
        try { serverSocket?.close() } catch (_: Exception) {}
        serverSocket = null
        acceptJob?.cancel()
        scope?.cancel()
        scope = null
    }

    fun clearPinnedBypass() {
        pinnedHostsBypass.clear()
    }

    private fun resolveClientApp(client: Socket): Pair<String, String> {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            try {
                val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                val local = InetSocketAddress(client.inetAddress, client.port)
                val remote = InetSocketAddress(client.localAddress, client.localPort)
                val uid = cm.getConnectionOwnerUid(6, local, remote)
                if (uid > 0) {
                    val pkg = context.packageManager.getPackagesForUid(uid)?.firstOrNull()
                    if (!pkg.isNullOrBlank()) {
                        val appInfo = context.packageManager.getApplicationInfo(pkg, 0)
                        val label = context.packageManager.getApplicationLabel(appInfo)?.toString() ?: pkg
                        return pkg to label
                    }
                }
            } catch (_: Exception) {}
        }
        val activePkg = ScopeRepository.activeForegroundPackage.value.ifBlank { "live.apk" }
        val activeLabel = ScopeRepository.activeForegroundLabel.value.ifBlank { "APK En Vivo" }
        return activePkg to activeLabel
    }

    private fun shouldAttemptMitm(host: String): Boolean = shouldMitmHost(host)

    private fun handleClient(client: Socket) {
        client.use { cSocket ->
            try {
                cSocket.soTimeout = 15000
                val rawIn = cSocket.getInputStream()
                val clientOut = cSocket.getOutputStream()

                val firstLine = readLineCrlf(rawIn) ?: return
                if (firstLine.startsWith("NEXUSMITM ")) {
                    val p = firstLine.split(" ", limit = 6)
                    if (p.size >= 5) {
                        val sniHost = p[1]
                        val targetPort = p[3].toIntOrNull() ?: 443
                        val pkgName = p[4]
                        val appName = if (p.size >= 6) p[5] else pkgName
                        handleHttpsMitm(cSocket, sniHost, targetPort, pkgName, appName)
                    }
                    return
                }

                val restHeaders = readHttpHeaderBlock(rawIn) ?: return
                val headerBlock = if (restHeaders.isEmpty()) firstLine else "$firstLine\r\n$restHeaders"
                val clientIn = BufferedInputStream(rawIn)
                val lines = headerBlock.split("\r\n")
                if (lines.isEmpty()) return
                val parts = lines[0].split(" ")
                if (parts.size < 2) return

                val method = parts[0].uppercase()
                val target = parts[1]
                val reqHeaders = parseHeaders(lines)
                val (pkgName, appName) = resolveClientApp(cSocket)

                if (method == "CONNECT") {
                    val hostPort = target.split(":")
                    val host = hostPort[0].trim()
                    val targetPort = hostPort.getOrNull(1)?.toIntOrNull() ?: 443

                    clientOut.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(Charsets.US_ASCII))
                    clientOut.flush()

                    if (shouldAttemptMitm(host)) {
                        handleHttpsMitm(cSocket, host, targetPort, pkgName, appName)
                    } else {
                        ScopeRepository.addEntry(
                            CaptureEntry(
                                id = 0L,
                                packageName = pkgName,
                                appName = appName,
                                kind = "proxy-https",
                                method = "TLS",
                                url = "https://$host${if (targetPort != 443) ":$targetPort" else ""}",
                                host = host,
                                sourceFile = if (pinnedHostsBypass.contains(host.lowercase())) "TLS-Passthrough" else "VPN-TLS",
                                reqHeaders = reqHeaders,
                                tags = setOf("NET", "LIVE")
                            ),
                            deduplicate = false
                        )
                        cSocket.soTimeout = 0
                        val upstream = Socket()
                        socketProtector?.invoke(upstream)
                        upstream.connect(InetSocketAddress(host, targetPort), 12000)
                        upstream.soTimeout = 0
                        upstream.use { uSocket ->
                            pipeBidirectional(clientIn, clientOut, uSocket.getInputStream(), uSocket.getOutputStream())
                        }
                    }
                } else {
                    val fullUrl = if (target.startsWith("http://", true) || target.startsWith("https://", true)) target else {
                        val hostHdr = reqHeaders.entries.firstOrNull { it.key.equals("Host", true) }?.value ?: return
                        "http://$hostHdr$target"
                    }
                    val hostWithPort = reqHeaders.entries.firstOrNull { it.key.equals("Host", true) }?.value ?: PatternEngine.extractHost(fullUrl)
                    val host = hostWithPort.substringBefore(":")
                    val targetPort = hostWithPort.substringAfter(":", "80").toIntOrNull() ?: 80

                    val reqBodyBytes = readHttpBodyBytes(clientIn, reqHeaders, maxBytes = 128 * 1024)
                    val reqBodyStr = if (reqBodyBytes.isNotEmpty()) String(reqBodyBytes, Charsets.UTF_8) else ""
                    val t0 = System.currentTimeMillis()

                    val upstream = Socket()
                    socketProtector?.invoke(upstream)
                    upstream.connect(InetSocketAddress(host, targetPort), 12000)
                    upstream.soTimeout = 20000

                    upstream.use { uSocket ->
                        val pathOnly = if (target.startsWith("http://", true)) {
                            val idx = target.indexOf('/', 7)
                            if (idx >= 0) target.substring(idx) else "/"
                        } else target

                        forwardAndRecordHttpExchange(
                            scheme = "http",
                            host = host,
                            port = targetPort,
                            method = method,
                            pathOnly = pathOnly,
                            reqHeaders = reqHeaders,
                            reqBodyBytes = reqBodyBytes,
                            reqBodyStr = reqBodyStr,
                            upstreamIn = BufferedInputStream(uSocket.getInputStream()),
                            upstreamOut = uSocket.getOutputStream(),
                            clientOut = clientOut,
                            pkgName = pkgName,
                            appName = appName,
                            kind = "proxy-http",
                            sourceFile = "LIVE-HTTP",
                            startedAt = t0
                        )
                    }
                }
            } catch (_: Exception) {
            }
        }
    }

    private fun handleHttpsMitm(
        rawClientSocket: Socket,
        host: String,
        targetPort: Int,
        pkgName: String,
        appName: String
    ) {
        val sslClient: SSLSocket = try {
            val sslCtx = CertAuthorityManager.getServerSslContextForHost(context, host)
            val s = sslCtx.socketFactory.createSocket(rawClientSocket, host, targetPort, true) as SSLSocket
            s.useClientMode = false
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                try {
                    val sp = s.sslParameters
                    sp.applicationProtocols = arrayOf("http/1.1")
                    s.sslParameters = sp
                } catch (_: Exception) {}
            }
            s.soTimeout = 3500
            s.startHandshake()
            s
        } catch (ex: Exception) {
            val firstTime = pinnedHostsBypass.add(host.lowercase())
            if (firstTime) {
                ScopeRepository.recordPinnedHost(host)
                ScopeRepository.addEntry(
                    CaptureEntry(
                        id = 0L,
                        packageName = pkgName,
                        appName = appName,
                        kind = "vpn-pinned",
                        method = "PINNED",
                        url = "https://$host",
                        host = host,
                        sourceFile = "SSL-Pinning/CA",
                        respBody = "La app rechazó el certificado CA de NexusScope en $host (${ex.javaClass.simpleName}). " +
                            "Se activó passthrough automático y se extrajo el certificado SSL real + SANs del servidor.",
                        tags = setOf("NET", "LIVE", "ANTIBOT")
                    ),
                    deduplicate = true
                )
                scope?.launch {
                    try { CryptoSslAnalyzer.inspectUpstreamTlsHost(pkgName, appName, host, targetPort, socketProtector) } catch (_: Throwable) {}
                }
                ContinuousLiveCollector.onLiveHostObserved(
                    context = context,
                    packageName = pkgName,
                    appName = appName,
                    host = host
                )
            }
            try { rawClientSocket.close() } catch (_: Exception) {}
            return
        }

        sslClient.use { cSsl ->
            cSsl.soTimeout = 25000
            val cIn = BufferedInputStream(cSsl.getInputStream())
            val cOut = cSsl.getOutputStream()

            val plainUpstream = Socket()
            socketProtector?.invoke(plainUpstream)
            plainUpstream.connect(InetSocketAddress(host, targetPort), 12000)

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val uSsl = factory.createSocket(plainUpstream, host, targetPort, true) as SSLSocket
            try {
                val params = uSsl.sslParameters
                if (!Regex("""^\d{1,3}(\.\d{1,3}){3}$""").matches(host)) {
                    params.serverNames = listOf(SNIHostName(host))
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    params.applicationProtocols = arrayOf("http/1.1")
                }
                uSsl.sslParameters = params
            } catch (_: Exception) {}
            uSsl.soTimeout = 25000
            uSsl.startHandshake()
            CryptoSslAnalyzer.recordLiveServerCertificate(pkgName, appName, host, uSsl)

            uSsl.use { upstreamSsl ->
                val uIn = BufferedInputStream(upstreamSsl.getInputStream())
                val uOut = upstreamSsl.getOutputStream()

                var requestsCount = 0
                while (requestsCount < 30) {
                    val reqHeaderBlock = readHttpHeaderBlock(cIn) ?: break
                    val lines = reqHeaderBlock.split("\r\n")
                    if (lines.isEmpty()) break
                    val parts = lines[0].split(" ")
                    if (parts.size < 2) break

                    val method = parts[0].uppercase()
                    val pathOnly = parts[1]
                    val reqHeaders = parseHeaders(lines)
                    val reqBodyBytes = readHttpBodyBytes(cIn, reqHeaders, maxBytes = 256 * 1024)
                    val reqBodyStr = decodeBodyPreview(reqBodyBytes, reqHeaders)
                    val t0 = System.currentTimeMillis()
                    requestsCount++

                    val keepGoing = forwardAndRecordHttpExchange(
                        scheme = "https",
                        host = host,
                        port = targetPort,
                        method = method,
                        pathOnly = pathOnly,
                        reqHeaders = reqHeaders,
                        reqBodyBytes = reqBodyBytes,
                        reqBodyStr = reqBodyStr,
                        upstreamIn = uIn,
                        upstreamOut = uOut,
                        clientOut = cOut,
                        pkgName = pkgName,
                        appName = appName,
                        kind = "mitm-https",
                        sourceFile = "LIVE-HTTPS",
                        startedAt = t0
                    )
                    ScopeRepository.incrementMitmDecrypted()
                    if (!keepGoing) break
                }
            }
        }
    }

    private fun forwardAndRecordHttpExchange(
        scheme: String,
        host: String,
        port: Int,
        method: String,
        pathOnly: String,
        reqHeaders: Map<String, String>,
        reqBodyBytes: ByteArray,
        reqBodyStr: String,
        upstreamIn: BufferedInputStream,
        upstreamOut: OutputStream,
        clientOut: OutputStream,
        pkgName: String,
        appName: String,
        kind: String,
        sourceFile: String,
        startedAt: Long
    ): Boolean {
        val portSuffix = if ((scheme == "https" && port == 443) || (scheme == "http" && port == 80)) "" else ":$port"
        val fullUrl = if (pathOnly.startsWith("http://", true) || pathOnly.startsWith("https://", true)) {
            pathOnly
        } else {
            val cleanPath = if (pathOnly.startsWith("/")) pathOnly else "/$pathOnly"
            "$scheme://$host$portSuffix$cleanPath"
        }

        val rebuilt = buildString {
            append(method).append(' ').append(pathOnly).append(" HTTP/1.1\r\n")
            var hasHost = false
            reqHeaders.forEach { (k, v) ->
                if (k.equals("Host", true)) hasHost = true
                if (!k.equals("Proxy-Connection", true)) {
                    append(k).append(": ").append(v).append("\r\n")
                }
            }
            if (!hasHost) append("Host: ").append(host).append(portSuffix).append("\r\n")
            append("\r\n")
        }
        upstreamOut.write(rebuilt.toByteArray(Charsets.ISO_8859_1))
        if (reqBodyBytes.isNotEmpty()) upstreamOut.write(reqBodyBytes)
        upstreamOut.flush()

        val respHeaderBlock = readHttpHeaderBlock(upstreamIn) ?: return false
        clientOut.write((respHeaderBlock + "\r\n\r\n").toByteArray(Charsets.ISO_8859_1))

        val respLines = respHeaderBlock.split("\r\n")
        val statusCode = respLines.firstOrNull()?.split(" ")?.getOrNull(1)?.toIntOrNull() ?: 0
        val respHeaders = parseHeaders(respLines)
        val respCt = respHeaders.entries.firstOrNull { it.key.equals("Content-Type", true) }?.value ?: ""
        val transferEncoding = respHeaders.entries.firstOrNull { it.key.equals("Transfer-Encoding", true) }?.value ?: ""
        val contentLength = respHeaders.entries.firstOrNull { it.key.equals("Content-Length", true) }?.value?.toLongOrNull() ?: -1L
        val connectionHdr = respHeaders.entries.firstOrNull { it.key.equals("Connection", true) }?.value ?: ""

        val isMediaResp = MediaSniffer.classify(fullUrl, respCt) != null || respCt.contains("octet-stream", true)
        val maxCaptureBytes = if (isMediaResp) 3 * 1024 * 1024 else 320 * 1024
        val capturedBody = ByteArrayOutputStream(minOf(maxCaptureBytes, 32768))

        val noBody = method == "HEAD" || statusCode == 204 || statusCode == 304 || (statusCode in 100..199)
        var canReuse = !connectionHdr.equals("close", true)

        if (!noBody) {
            if (transferEncoding.contains("chunked", true)) {
                streamChunkedBody(upstreamIn, clientOut, capturedBody, maxCaptureBytes)
            } else if (contentLength >= 0L) {
                streamFixedBody(upstreamIn, clientOut, contentLength, capturedBody, maxCaptureBytes)
            } else {
                canReuse = false
                streamUntilEof(upstreamIn, clientOut, capturedBody, maxCaptureBytes)
            }
        }
        clientOut.flush()

        val rawRespBytes = capturedBody.toByteArray()
        val elapsed = System.currentTimeMillis() - startedAt
        val fullDecodedResp = if (isTextLike(respCt)) {
            decodeBodyPreview(rawRespBytes, respHeaders).take(300_000)
        } else ""
        val respBodyPreview = fullDecodedResp.take(18000)

        ScopeRepository.addEntry(
            CaptureEntry(
                id = 0L,
                packageName = pkgName,
                appName = appName,
                kind = kind,
                method = method,
                url = fullUrl,
                host = host,
                status = statusCode,
                durationMs = elapsed,
                sourceFile = sourceFile,
                reqHeaders = reqHeaders,
                reqBody = reqBodyStr.take(8000),
                respHeaders = respHeaders,
                respBody = respBodyPreview,
                respContentType = respCt,
                tags = setOf("NET", "LIVE")
            ),
            deduplicate = false
        )

        // Extract REAL live cookies (Request Cookie + Response Set-Cookie) & real tokens/API keys!
        extractLiveCookiesAndCreds(pkgName, appName, host, fullUrl, reqHeaders, reqBodyStr, respHeaders, fullDecodedResp)

        val sniffedMedia = if (rawRespBytes.size in 32..(3 * 1024 * 1024)) MediaSniffer.classify(fullUrl, respCt, rawRespBytes) else null
        if (sniffedMedia != null && rawRespBytes.size in 32..(3 * 1024 * 1024) && !DeepMediaEngine.isJunkOrAdMediaUrl(fullUrl)) {
            val mediaCls = sniffedMedia
            val id = "live|${fullUrl.take(180)}"
            RemoteAssetLoader.putLiveBinary(id, rawRespBytes)
            var w = 0
            var h = 0
            if (mediaCls.first == "IMAGE" || mediaCls.first == "GIF") {
                try {
                    val opts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                    BitmapFactory.decodeByteArray(rawRespBytes, 0, rawRespBytes.size, opts)
                    if (opts.outWidth > 0 && opts.outHeight > 0) { w = opts.outWidth; h = opts.outHeight }
                } catch (_: Throwable) {}
            }
            val isAnim = mediaCls.first == "GIF" || (rawRespBytes.size >= 32 && String(rawRespBytes, 0, minOf(rawRespBytes.size, 64), Charsets.ISO_8859_1).contains("ANIM"))
            val sha = try { MessageDigest.getInstance("SHA-256").digest(rawRespBytes).joinToString("") { "%02x".format(it) } } catch (_: Exception) { "" }
            val cdn = PatternEngine.detectCdn(fullUrl) ?: ""
            ScopeRepository.addMedia(
                listOf(
                    MediaAssetItem(
                        id = id,
                        packageName = pkgName,
                        appName = appName,
                        label = fullUrl.substringBefore("?").substringAfterLast('/').ifBlank { "live_${System.currentTimeMillis()}.${mediaCls.second}" },
                        mediaType = mediaCls.first,
                        formatExt = mediaCls.second,
                        sourceKind = "LIVE_BIN",
                        urlOrEntryPath = fullUrl,
                        sizeBytes = rawRespBytes.size.toLong(),
                        isLiveReal = true,
                        httpStatus = statusCode,
                        finalUrl = fullUrl,
                        mimeType = respCt.substringBefore(";").trim().ifBlank { MediaSniffer.mimeForExt(mediaCls.second) },
                        width = w,
                        height = h,
                        isAnimated = isAnim,
                        cdnProvider = cdn,
                        sha256 = sha,
                        serverHeader = respHeaders.entries.firstOrNull { it.key.equals("Server", true) }?.value.orEmpty(),
                        cacheControl = respHeaders.entries.firstOrNull { it.key.equals("Cache-Control", true) }?.value.orEmpty(),
                        analyzedDeep = true
                    )
                )
            )
        } else if (fullDecodedResp.length > 20) {
            val realMedia = DeepMediaEngine.harvestRealMediaFromPayload(pkgName, appName, fullDecodedResp, fullUrl, respCt, isLive = true, maxItems = 140)
            if (realMedia.isNotEmpty()) ScopeRepository.addMedia(realMedia)
        }

        return canReuse
    }

    private fun extractLiveCookiesAndCreds(
        pkgName: String,
        appName: String,
        host: String,
        fullUrl: String,
        reqHeaders: Map<String, String>,
        reqBody: String,
        respHeaders: Map<String, String>,
        respBody: String
    ) {
        try {
            val ckOut = ArrayList<CookieItem>()
            reqHeaders.entries.firstOrNull { it.key.equals("Cookie", true) }?.value?.split(";")?.forEach { pair ->
                val eq = pair.indexOf('=')
                if (eq > 0) {
                    val n = pair.substring(0, eq).trim()
                    val v = pair.substring(eq + 1).trim()
                    if (n.isNotBlank() && v.isNotBlank()) {
                        ckOut.add(CookieItem(n, v, host, PatternEngine.looksLikeAuthKey(n, v), PatternEngine.isJwt(v), false, appName))
                    }
                }
            }
            respHeaders.entries.filter { it.key.equals("Set-Cookie", true) }.forEach { (_, raw) ->
                val first = raw.substringBefore(";")
                val eq = first.indexOf('=')
                if (eq > 0) {
                    val n = first.substring(0, eq).trim()
                    val v = first.substring(eq + 1).trim()
                    if (n.isNotBlank() && v.isNotBlank()) {
                        ckOut.add(CookieItem(n, v, host, PatternEngine.looksLikeAuthKey(n, v), PatternEngine.isJwt(v), raw.contains("httponly", true), appName))
                    }
                }
            }
            if (ckOut.isNotEmpty()) ScopeRepository.addCookies(ckOut)

            if (reqBody.length >= 12) {
                val rcReq = RealTokenApiKeyEngine.scanText(reqBody, pkgName, appName, "LIVE_MITM_REQ", fullUrl)
                if (rcReq.isNotEmpty()) ScopeRepository.addRealCredentials(rcReq)
            }
            if (respBody.length >= 12) {
                val rcResp = RealTokenApiKeyEngine.scanText(respBody, pkgName, appName, "LIVE_MITM_RESP", fullUrl)
                if (rcResp.isNotEmpty()) ScopeRepository.addRealCredentials(rcResp)
            }
        } catch (_: Throwable) {}
    }

    private fun harvestLiveMediaFromJson(pkgName: String, appName: String, text: String) {
        val cleaned = text.replace("\\/", "/")
        val mediaFound = ArrayList<MediaAssetItem>()
        val seen = HashSet<String>()
        for ((u, mType, ext) in MediaSniffer.extractExtensionlessMediaUrlsFromJson(cleaned)) {
            if (!seen.add(u) || seen.size > 80) continue
            mediaFound.add(
                MediaAssetItem(
                    id = "url|$u",
                    packageName = pkgName,
                    appName = appName,
                    label = u.substringBefore("?").substringAfterLast('/').ifBlank { "live.$ext" },
                    mediaType = mType,
                    formatExt = ext,
                    sourceKind = "URL",
                    urlOrEntryPath = u
                )
            )
        }
        for (m in PatternEngine.ANY_URL_RE.findAll(cleaned)) {
            val u = m.value.trimEnd('.', ',', ';', ')', '"', '\'', '>', '\\', ']')
            if (!seen.add(u) || seen.size > 100) continue
            if (DeviceFilter.isDeviceOsNoiseUrl(u)) continue
            val cls = MediaSniffer.classify(u) ?: continue
            mediaFound.add(
                MediaAssetItem(
                    id = "url|$u",
                    packageName = pkgName,
                    appName = appName,
                    label = u.substringBefore("?").substringAfterLast('/').ifBlank { "live.${cls.second}" },
                    mediaType = cls.first,
                    formatExt = cls.second,
                    sourceKind = "URL",
                    urlOrEntryPath = u
                )
            )
        }
        if (mediaFound.isNotEmpty()) ScopeRepository.addMedia(mediaFound)
    }

    private fun isTextLike(ct: String): Boolean {
        val low = ct.lowercase()
        return low.isEmpty() || low.contains("json") || low.contains("text") || low.contains("xml") ||
            low.contains("javascript") || low.contains("x-www-form") || low.contains("graphql") || low.contains("svg")
    }

    private fun decodeBodyPreview(raw: ByteArray, headers: Map<String, String>): String {
        if (raw.isEmpty()) return ""
        val enc = headers.entries.firstOrNull { it.key.equals("Content-Encoding", true) }?.value ?: ""
        return try {
            val bytes = when {
                enc.contains("br", true) -> BrotliInputStream(ByteArrayInputStream(raw)).use { it.readBytes() }
                enc.contains("gzip", true) || (raw.size >= 2 && raw[0] == 0x1F.toByte() && raw[1] == 0x8B.toByte()) ->
                    GZIPInputStream(ByteArrayInputStream(raw)).use { it.readBytes() }
                enc.contains("deflate", true) -> InflaterInputStream(ByteArrayInputStream(raw)).use { it.readBytes() }
                else -> raw
            }
            String(bytes, Charsets.UTF_8)
        } catch (_: Exception) {
            String(raw, Charsets.UTF_8)
        }
    }

    private fun parseHeaders(lines: List<String>): LinkedHashMap<String, String> {
        val map = LinkedHashMap<String, String>()
        for (i in 1 until lines.size) {
            val idx = lines[i].indexOf(':')
            if (idx > 0) {
                val k = lines[i].substring(0, idx).trim()
                val v = lines[i].substring(idx + 1).trim()
                if (k.isNotEmpty()) {
                    val prev = map[k]
                    map[k] = if (prev == null) v else "$prev; $v"
                }
            }
        }
        return map
    }

    private fun readHttpHeaderBlock(input: InputStream): String? {
        val bos = ByteArrayOutputStream(512)
        var state = 0
        var count = 0
        while (count < 32768) {
            val b = input.read()
            if (b == -1) return null
            bos.write(b)
            count++
            if (count == 2 && bos.size() == 2) {
                val arr = bos.toByteArray()
                if (arr[0] == '\r'.code.toByte() && arr[1] == '\n'.code.toByte()) return ""
            }
            state = when {
                state == 0 && b == '\r'.code -> 1
                state == 1 && b == '\n'.code -> 2
                state == 2 && b == '\r'.code -> 3
                state == 3 && b == '\n'.code -> return String(bos.toByteArray(), 0, bos.size() - 4, Charsets.ISO_8859_1)
                else -> 0
            }
        }
        return null
    }

    private fun readHttpBodyBytes(input: InputStream, headers: Map<String, String>, maxBytes: Int): ByteArray {
        val te = headers.entries.firstOrNull { it.key.equals("Transfer-Encoding", true) }?.value ?: ""
        if (te.contains("chunked", true)) {
            val out = ByteArrayOutputStream()
            while (true) {
                val sizeLine = readLineCrlf(input) ?: break
                val chunkSize = sizeLine.substringBefore(';').trim().toIntOrNull(16) ?: break
                if (chunkSize == 0) {
                    readLineCrlf(input)
                    break
                }
                val chunk = readExact(input, chunkSize)
                if (out.size() < maxBytes) out.write(chunk, 0, minOf(chunk.size, maxBytes - out.size()))
                readLineCrlf(input)
            }
            return out.toByteArray()
        }
        val len = headers.entries.firstOrNull { it.key.equals("Content-Length", true) }?.value?.toIntOrNull() ?: 0
        if (len <= 0) return ByteArray(0)
        return readExact(input, minOf(len, maxBytes))
    }

    private fun streamChunkedBody(input: InputStream, clientOut: OutputStream, capture: ByteArrayOutputStream, maxCapture: Int) {
        while (true) {
            val sizeLine = readLineCrlf(input) ?: break
            clientOut.write((sizeLine + "\r\n").toByteArray(Charsets.ISO_8859_1))
            val chunkSize = sizeLine.substringBefore(';').trim().toIntOrNull(16) ?: break
            if (chunkSize == 0) {
                val trailer = readLineCrlf(input)
                clientOut.write(((trailer ?: "") + "\r\n").toByteArray(Charsets.ISO_8859_1))
                break
            }
            var remaining = chunkSize
            val buf = ByteArray(8192)
            while (remaining > 0) {
                val r = input.read(buf, 0, minOf(buf.size, remaining))
                if (r <= 0) return
                clientOut.write(buf, 0, r)
                if (capture.size() < maxCapture) capture.write(buf, 0, minOf(r, maxCapture - capture.size()))
                remaining -= r
            }
            readLineCrlf(input)
            clientOut.write("\r\n".toByteArray(Charsets.ISO_8859_1))
        }
    }

    private fun streamFixedBody(input: InputStream, clientOut: OutputStream, length: Long, capture: ByteArrayOutputStream, maxCapture: Int) {
        var remaining = length
        val buf = ByteArray(8192)
        while (remaining > 0L) {
            val r = input.read(buf, 0, minOf(buf.size.toLong(), remaining).toInt())
            if (r <= 0) break
            clientOut.write(buf, 0, r)
            if (capture.size() < maxCapture) capture.write(buf, 0, minOf(r, maxCapture - capture.size()))
            remaining -= r
        }
    }

    private fun streamUntilEof(input: InputStream, clientOut: OutputStream, capture: ByteArrayOutputStream, maxCapture: Int) {
        val buf = ByteArray(8192)
        while (true) {
            val r = input.read(buf)
            if (r <= 0) break
            clientOut.write(buf, 0, r)
            if (capture.size() < maxCapture) capture.write(buf, 0, minOf(r, maxCapture - capture.size()))
        }
    }

    private fun readLineCrlf(input: InputStream): String? {
        val bos = ByteArrayOutputStream(64)
        var prev = -1
        while (bos.size() < 4096) {
            val b = input.read()
            if (b == -1) return if (bos.size() == 0) null else String(bos.toByteArray(), Charsets.ISO_8859_1)
            if (b == '\n'.code) {
                val arr = bos.toByteArray()
                val end = if (prev == '\r'.code && arr.isNotEmpty()) arr.size - 1 else arr.size
                return String(arr, 0, end, Charsets.ISO_8859_1)
            }
            bos.write(b)
            prev = b
        }
        return String(bos.toByteArray(), Charsets.ISO_8859_1)
    }

    private fun readExact(input: InputStream, length: Int): ByteArray {
        val out = ByteArray(length)
        var offset = 0
        while (offset < length) {
            val r = input.read(out, offset, length - offset)
            if (r <= 0) break
            offset += r
        }
        return if (offset == length) out else out.copyOf(offset)
    }

    private fun pipeBidirectional(cIn: InputStream, cOut: OutputStream, uIn: InputStream, uOut: OutputStream) {
        val t1 = Thread {
            try {
                val buf = ByteArray(16384)
                while (true) {
                    val r = cIn.read(buf)
                    if (r <= 0) break
                    uOut.write(buf, 0, r)
                    uOut.flush()
                }
            } catch (_: Exception) {}
        }
        t1.start()
        try {
            val buf = ByteArray(16384)
            while (true) {
                val r = uIn.read(buf)
                if (r <= 0) break
                cOut.write(buf, 0, r)
                cOut.flush()
            }
        } catch (_: Exception) {}
        try { t1.join(3000) } catch (_: Exception) {}
    }

    companion object {
        const val DEFAULT_PORT = 8889

        private val globalPinnedHostsBypass = ConcurrentHashMap.newKeySet<String>()
        private val globalNeverMitmHosts = listOf(
            "googleapis.com",
            "google.com",
            "gstatic.com",
            "gvt1.com",
            "gvt2.com",
            "googleusercontent.com",
            "firebaseio.com",
            "crashlytics.com",
            "app-measurement.com",
            "appsflyersdk.com",
            "facebook.com",
            "fbcdn.net",
            "instagram.com",
            "whatsapp.net",
            "whatsapp.com",
            "tiktok.com",
            "tiktokv.com",
            "tiktokcdn.com",
            "byteoversea.com",
            "aliyuncs.com",
            "samsung.com",
            "samsungcloud.com",
            "samsungapps.com",
            "youtube.com",
            "ytimg.com",
            "googlevideo.com"
        )

        fun shouldMitmHost(host: String): Boolean {
            if (!ScopeRepository.mitmHttpsEnabled.get()) return false
            val low = host.lowercase().trim()
            if (low.isBlank() || !low.contains('.')) return false
            if (globalPinnedHostsBypass.contains(low)) return false
            if (globalNeverMitmHosts.any { low == it || low.endsWith(".$it") }) return false
            return true
        }

        fun clearPinnedBypassGlobal() {
            globalPinnedHostsBypass.clear()
        }
    }
}
