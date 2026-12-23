package com.xrljosedv.nexusscope.engine

import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.model.CaptureEntry
import com.xrljosedv.nexusscope.model.MediaAssetItem
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.brotli.BrotliInterceptor
import org.json.JSONObject
import org.jsoup.Jsoup
import java.net.URI
import java.net.URLEncoder
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

object LiveApiProber {

    data class TestAllSummary(
        val tested: Int,
        val ok2xx: Int,
        val auth4xx: Int,
        val mediaFound: Int,
        val keysFound: Int
    )

    private val client: OkHttpClient = OkHttpClient.Builder()
        .addInterceptor(BrotliInterceptor)
        .connectTimeout(6, TimeUnit.SECONDS)
        .readTimeout(9, TimeUnit.SECONDS)
        .writeTimeout(6, TimeUnit.SECONDS)
        .followRedirects(true)
        .build()

    private val recentProbedUrls = ConcurrentHashMap<String, Long>()
    private val PATH_PLACEHOLDER_RE = Regex("""\{([A-Za-z0-9_.\-]+)\}""")

    fun resolveSmartPlaceholders(rawUrl: String): String {
        var u = rawUrl.trim()
        if (u.contains("{")) {
            u = PATH_PLACEHOLDER_RE.replace(u) { m ->
                val p = m.groupValues[1].lowercase()
                when {
                    p.contains("lang") || p.contains("locale") -> "es"
                    p.contains("country") || p.contains("region") -> "PE"
                    p.contains("page") || p.contains("offset") -> "1"
                    p.contains("limit") || p.contains("size") || p.contains("count") -> "20"
                    p.contains("query") || p.contains("keyword") || p == "q" || p.contains("search") || p.contains("term") -> "anime"
                    p.contains("cat") || p.contains("tag") || p.contains("type") || p.contains("slug") -> "popular"
                    p.contains("pack") || p.contains("sticker") || p.contains("item") -> "1"
                    p.contains("ver") -> "1"
                    else -> "1"
                }
            }
        }
        if (u.contains("%s")) u = u.replace("%s", "anime")
        if (u.contains("%d")) u = u.replace("%d", "1")
        return u
    }

    suspend fun testAllEndpointsForApp(
        packageName: String,
        appName: String,
        forceRetest: Boolean = true
    ): TestAllSummary = withContext(Dispatchers.IO) {
        if (forceRetest) recentProbedUrls.clear()
        val creator = ScopeRepository.creators.value.firstOrNull { it.packageName.equals(packageName, true) }
        val appSlug = appName.lowercase().replace(Regex("[^a-z0-9]"), "").ifBlank { packageName.substringAfterLast('.') }

        val headers = LinkedHashMap<String, String>()
        headers["user-agent"] = creator?.userAgentTemplate?.ifBlank {
            DeviceTelemetry.buildAppUserAgent(appSlug, creator.versionName)
        } ?: DeviceTelemetry.buildAppUserAgent(appSlug, "1.0.0")
        headers["accept"] = "application/json, text/plain, */*"

        ScopeRepository.headers.value.filter { it.packageName.equals(packageName, true) }.forEach { h ->
            val k = h.name.lowercase()
            if (!h.value.startsWith("(") && h.value.isNotBlank() && k !in setOf("content-length", "accept-encoding", "host")) {
                headers[k] = h.value
            }
        }

        val candidates = ArrayList<Triple<String, String, String>>(160)
        // Gather from ALL entries of this APK
        ScopeRepository.entries.value
            .filter { it.packageName.equals(packageName, true) && (it.url.startsWith("http://", true) || it.url.startsWith("https://", true)) }
            .distinctBy { "${it.method}|${it.url}" }
            .forEach { e ->
                candidates.add(Triple(if (e.method in setOf("GET", "POST")) e.method else "GET", e.url, e.reqBody))
            }
        // Gather from hidden webs & subdomains of this APK
        ScopeRepository.hiddenWebFindings.value
            .filter { it.packageName.equals(packageName, true) }
            .forEach { hw ->
                candidates.add(Triple("GET", hw.url, ""))
            }

        ScopeRepository.pushEspEvent("TEST", "Probando todos los endpoints de $appName...")
        probeDiscoveredEndpointsInternal(
            packageName = packageName,
            appName = appName,
            candidates = candidates,
            headers = headers,
            maxTargets = 120,
            forceRetest = forceRetest
        )
    }

    suspend fun probeDiscoveredEndpoints(
        packageName: String,
        appName: String,
        candidates: List<Triple<String, String, String>>,
        headers: Map<String, String>
    ) = withContext(Dispatchers.IO) {
        if (!ScopeRepository.liveProbeEnabled.get()) return@withContext
        probeDiscoveredEndpointsInternal(
            packageName = packageName,
            appName = appName,
            candidates = candidates,
            headers = headers,
            maxTargets = 72,
            forceRetest = false
        )
    }

    private suspend fun probeDiscoveredEndpointsInternal(
        packageName: String,
        appName: String,
        candidates: List<Triple<String, String, String>>,
        headers: Map<String, String>,
        maxTargets: Int,
        forceRetest: Boolean
    ): TestAllSummary = withContext(Dispatchers.IO) {
        val enrichedHeaders = LinkedHashMap<String, String>(headers)
        val appCreds = ScopeRepository.realCredentials.value
            .filter { it.packageName.equals(packageName, true) }
            .sortedByDescending { it.confidence }
        val bestApiKey = appCreds.firstOrNull { it.category == "API_KEY" || it.category == "PUBLIC_KEY" }?.value
        val bestBearer = appCreds.firstOrNull { it.category == "TOKEN" }?.value
        if (!bestApiKey.isNullOrBlank()) {
            enrichedHeaders.putIfAbsent("x-api-key", bestApiKey)
            enrichedHeaders.putIfAbsent("apikey", bestApiKey)
        }
        if (!bestBearer.isNullOrBlank()) {
            val authVal = if (bestBearer.startsWith("Bearer ", true) || bestBearer.startsWith("Basic ", true)) bestBearer else "Bearer $bestBearer"
            enrichedHeaders.putIfAbsent("authorization", authVal)
        }

        val queue = ArrayList<Triple<String, String, String>>(maxTargets + 16)
        val seen = HashSet<String>(maxTargets * 2)

        fun enqueue(method: String, rawUrl: String, body: String = "") {
            val u = resolveSmartPlaceholders(rawUrl)
            if (!u.startsWith("http://", true) && !u.startsWith("https://", true)) return
            if (u.contains("localhost") || u.contains("127.0.0.1")) return
            if (DeviceFilter.isDeviceOsNoiseUrl(u) || SdkNoiseFilter.isAdOrSdkHost(u)) return
            val m = if (method in setOf("GET", "POST")) method else "GET"
            val finalBody = if (u.contains("/graphql", true) || u.endsWith("/gql", true)) {
                body.ifBlank { """{"query":"{ __typename }"}""" }
            } else body
            val finalMethod = if (u.contains("/graphql", true) || u.endsWith("/gql", true)) "POST" else m
            if (seen.add("$finalMethod|$u") && queue.size < maxTargets) {
                queue.add(Triple(finalMethod, u, finalBody))
            }
        }

        // Priority 1: First-Party DEX Blueprint endpoints
        ScopeRepository.firstPartyEndpoints.value
            .filter { it.packageName.equals(packageName, true) }
            .take(40)
            .forEach { fp ->
                val sampleBody = if (fp.method.equals("POST", true) && fp.bodyKeys.isNotEmpty()) {
                    val jo = JSONObject()
                    fp.bodyKeys.take(6).forEach { k ->
                        when {
                            k.contains("size", true) || k.contains("limit", true) -> jo.put(k, 20)
                            k.contains("page", true) || k.contains("cursor", true) -> jo.put(k, 0)
                            else -> jo.put(k, "anime")
                        }
                    }
                    jo.toString()
                } else ""
                enqueue(fp.method, fp.fullUrl, sampleBody)
            }

        // Priority 2: Firebase RTDB / Storage / Supabase / BaaS from ARSC & Manifest
        val arscEntries = ScopeRepository.arscResources.value.filter { it.packageName.equals(packageName, true) }
        val manifestEntries = ScopeRepository.manifestMetadata.value.filter { it.packageName.equals(packageName, true) }
        for ((rName, rVal) in (arscEntries.map { it.name to it.value } + manifestEntries.map { it.name to it.value })) {
            val nLow = rName.lowercase()
            val vTrim = rVal.trim()
            if (vTrim.contains(".firebaseio.com", true) || vTrim.contains(".firebasedatabase.app", true)) {
                val base = if (vTrim.startsWith("http", true)) vTrim.trimEnd('/') else "https://${vTrim.trimEnd('/')}"
                enqueue("GET", "$base/.json?shallow=true")
            } else if ((nLow.contains("storage_bucket") || vTrim.endsWith(".appspot.com") || vTrim.endsWith(".firebasestorage.app")) && !vTrim.contains(" ")) {
                val bucket = vTrim.removePrefix("gs://").removePrefix("https://").substringBefore("/")
                enqueue("GET", "https://firebasestorage.googleapis.com/v0/b/$bucket/o?maxResults=60")
            } else if (vTrim.contains(".supabase.co", true)) {
                val base = if (vTrim.startsWith("http", true)) vTrim.trimEnd('/') else "https://${vTrim.trimEnd('/')}"
                enqueue("GET", "$base/rest/v1/")
            } else if (vTrim.startsWith("http://", true) || vTrim.startsWith("https://", true)) {
                enqueue("GET", vTrim)
            }
        }

        // Priority 3: Passed candidates sorted by API & media richness
        val sortedCandidates = candidates.sortedByDescending { (_, u, _) ->
            val low = u.lowercase()
            var s = 0
            if (low.contains("://api.") || low.contains("/api/") || low.contains("/v1/") || low.contains("/v2/") || low.contains("/v3/") || low.contains("/v4/")) s += 30
            if (low.contains("sticker") || low.contains("pack") || low.contains("media") || low.contains("image") || low.contains("video") || low.contains("audio") || low.contains("feed") || low.contains("list") || low.contains("popular") || low.contains("search")) s += 20
            if (low.endsWith(".json") || low.contains("graphql")) s += 15
            s
        }
        for ((m, u, b) in sortedCandidates) enqueue(m, u, b)

        // Priority 4: Common first-party REST/CMS/GraphQL endpoints on primary host
        val primaryHost = queue.firstOrNull()?.second?.let { PatternEngine.extractHost(it) }.orEmpty()
        if (primaryHost.contains('.') && !SdkNoiseFilter.isAdOrSdkHost(primaryHost)) {
            enqueue("GET", "https://$primaryHost/wp-json/wp/v2/media?per_page=25")
            enqueue("GET", "https://$primaryHost/wp-json/wp/v2/posts?per_page=10")
            enqueue("GET", "https://$primaryHost/api/v1/packs")
            enqueue("GET", "https://$primaryHost/api/packs")
            enqueue("GET", "https://$primaryHost/api/stickers")
            enqueue("GET", "https://$primaryHost/openapi.json")
            enqueue("GET", "https://$primaryHost/swagger.json")
            enqueue("POST", "https://$primaryHost/graphql", """{"query":"{ __typename }"}""")
        }

        val depth2Urls = LinkedHashSet<String>()
        val jsBundleUrls = LinkedHashSet<String>()
        val allNewMedia = ArrayList<MediaAssetItem>(96)
        val testedCnt = AtomicInteger(0)
        val ok2xxCnt = AtomicInteger(0)
        val auth4xxCnt = AtomicInteger(0)
        val keysFoundCnt = AtomicInteger(0)

        for (chunk in queue.chunked(6)) {
            coroutineScope {
                chunk.map { (method, url, body) ->
                    async(Dispatchers.IO) {
                        executeSingleProbe(
                            packageName = packageName,
                            appName = appName,
                            method = method,
                            url = url,
                            body = body,
                            headers = enrichedHeaders,
                            sourceTag = "OkHttp-TestAll",
                            forceRetest = forceRetest,
                            allowMethodFallback = true,
                            depth2Out = depth2Urls,
                            jsBundlesOut = jsBundleUrls,
                            mediaOut = allNewMedia,
                            testedCnt = testedCnt,
                            ok2xxCnt = ok2xxCnt,
                            auth4xxCnt = auth4xxCnt,
                            keysFoundCnt = keysFoundCnt
                        )
                    }
                }.awaitAll()
            }
        }

        // Depth-2 Follow-up: crawl up to 14 real JSON/API sub-links & 8 WebApp JS bundles!
        val followUps = depth2Urls.take(14).map { Triple("GET", it, "") } + jsBundleUrls.take(8).map { Triple("GET", it, "") }
        for (chunk in followUps.chunked(4)) {
            coroutineScope {
                chunk.map { (method, url, body) ->
                    async(Dispatchers.IO) {
                        executeSingleProbe(
                            packageName = packageName,
                            appName = appName,
                            method = method,
                            url = url,
                            body = body,
                            headers = enrichedHeaders,
                            sourceTag = if (url.contains(".js", true)) "WebApp-JS-Mine" else "OkHttp-Depth2",
                            forceRetest = forceRetest,
                            allowMethodFallback = false,
                            depth2Out = null,
                            jsBundlesOut = null,
                            mediaOut = allNewMedia,
                            testedCnt = testedCnt,
                            ok2xxCnt = ok2xxCnt,
                            auth4xxCnt = auth4xxCnt,
                            keysFoundCnt = keysFoundCnt
                        )
                    }
                }.awaitAll()
            }
        }

        ScopeRepository.flushNow()
        if (allNewMedia.isNotEmpty()) {
            DeepMediaEngine.analyzeBatchDeep(allNewMedia, maxCount = 14)
        }
        val summary = TestAllSummary(
            tested = testedCnt.get(),
            ok2xx = ok2xxCnt.get(),
            auth4xx = auth4xxCnt.get(),
            mediaFound = allNewMedia.size,
            keysFound = keysFoundCnt.get()
        )
        if (summary.tested > 0) {
            ScopeRepository.pushEspEvent("DONE", "$appName: ${summary.tested} probados · ✓200:${summary.ok2xx} · Media:${summary.mediaFound}")
        }
        summary
    }

    private fun executeSingleProbe(
        packageName: String,
        appName: String,
        method: String,
        url: String,
        body: String,
        headers: Map<String, String>,
        sourceTag: String,
        forceRetest: Boolean,
        allowMethodFallback: Boolean,
        depth2Out: MutableSet<String>?,
        jsBundlesOut: MutableSet<String>?,
        mediaOut: MutableList<MediaAssetItem>,
        testedCnt: AtomicInteger,
        ok2xxCnt: AtomicInteger,
        auth4xxCnt: AtomicInteger,
        keysFoundCnt: AtomicInteger
    ) {
        val now = System.currentTimeMillis()
        val dedup = "$method|$url"
        val prev = recentProbedUrls[dedup] ?: 0L
        if (!forceRetest && now - prev < 45_000L) return
        recentProbedUrls[dedup] = now
        testedCnt.incrementAndGet()

        val t0 = System.currentTimeMillis()
        try {
            val rb = Request.Builder().url(url)
            headers.forEach { (k, v) ->
                if (!k.equals("content-length", true) && !k.equals("accept-encoding", true)) {
                    try { rb.header(k, v) } catch (_: Exception) {}
                }
            }
            if (method == "POST") {
                val reqBody = body.ifBlank { "{}" }.toRequestBody("application/json; charset=utf-8".toMediaTypeOrNull())
                rb.post(reqBody)
            } else {
                rb.get()
            }

            var retryWithAltMethod = false
            client.newCall(rb.build()).execute().use { resp ->
                val code = resp.code
                if (code == 405 && allowMethodFallback) {
                    retryWithAltMethod = true
                    return@use
                }
                if (code in 200..299) ok2xxCnt.incrementAndGet()
                else if (code == 401 || code == 403) auth4xxCnt.incrementAndGet()

                val elapsed = System.currentTimeMillis() - t0
                val respHeaders = LinkedHashMap<String, String>()
                for (i in 0 until resp.headers.size) respHeaders[resp.headers.name(i)] = resp.headers.value(i)
                val ct = resp.header("Content-Type").orEmpty()
                val textBody = try { resp.body?.string().orEmpty().take(300_000) } catch (_: Exception) { "" }

                ScopeRepository.addEntry(
                    CaptureEntry(
                        id = 0L,
                        packageName = packageName,
                        appName = appName,
                        kind = "live-probe",
                        method = method,
                        url = url,
                        status = code,
                        durationMs = elapsed,
                        sourceFile = sourceTag,
                        reqHeaders = HashMap(headers),
                        reqBody = body,
                        respHeaders = respHeaders,
                        respBody = textBody.take(18000),
                        respContentType = ct,
                        tags = setOf("API", "NET", "LIVE")
                    ),
                    deduplicate = false
                )

                if (code in 200..399 && textBody.length > 20) {
                    val realCreds = RealTokenApiKeyEngine.scanText(textBody, packageName, appName, "LIVE_PROBE", url)
                    if (realCreds.isNotEmpty()) {
                        ScopeRepository.addRealCredentials(realCreds)
                        keysFoundCnt.addAndGet(realCreds.size)
                    }

                    if (url.contains("firebasestorage.googleapis.com/v0/b/", true) && textBody.trimStart().startsWith("{")) {
                        extractFirebaseStorageMedia(packageName, appName, url, textBody, mediaOut)
                    }

                    val realMedia = DeepMediaEngine.harvestRealMediaFromPayload(packageName, appName, textBody, url, ct, isLive = true, maxItems = 100)
                    if (realMedia.isNotEmpty()) {
                        ScopeRepository.addMedia(realMedia)
                        synchronized(mediaOut) { if (mediaOut.size < 200) mediaOut.addAll(realMedia.take(25)) }
                    }

                    val baseHost = PatternEngine.extractHost(url)
                    if (ct.contains("html", true) || textBody.trimStart().startsWith("<!doctype", true) || textBody.trimStart().startsWith("<html", true)) {
                        try {
                            val doc = Jsoup.parse(textBody, url)
                            doc.select("script[src]").take(12).forEach { sc ->
                                val sUrl = sc.absUrl("src")
                                if (sUrl.startsWith("http", true) && !SdkNoiseFilter.isAdOrSdkHost(sUrl)) {
                                    if (PatternEngine.extractHost(sUrl).endsWith(baseHost.split('.').takeLast(2).joinToString("."))) {
                                        jsBundlesOut?.let { synchronized(it) { if (it.size < 14) it.add(sUrl) } }
                                    }
                                }
                            }
                        } catch (_: Throwable) {}
                    }

                    if (sourceTag == "WebApp-JS-Mine" || ct.contains("javascript", true)) {
                        val origin = try {
                            val uri = URI(url)
                            "${uri.scheme}://${uri.host}"
                        } catch (_: Exception) { "" }
                        val routeRe = Regex("""["'`](\/(?:api|v\d+|graphql|rest|rpc|auth|token|media|packs?|stickers?|search|download|stream|upload)[A-Za-z0-9_\-./]{1,120})["'`]""", RegexOption.IGNORE_CASE)
                        val extraEntries = ArrayList<CaptureEntry>()
                        for (m in routeRe.findAll(textBody).take(45)) {
                            val path = m.groupValues[1]
                            val abs = if (origin.isNotBlank()) "$origin$path" else path
                            extraEntries.add(
                                CaptureEntry(
                                    id = 0L,
                                    packageName = packageName,
                                    appName = appName,
                                    kind = "live-probe",
                                    method = "GET",
                                    url = abs,
                                    sourceFile = "WebApp-JS-Route",
                                    tags = setOf("API", "LIVE")
                                )
                            )
                        }
                        if (extraEntries.isNotEmpty()) ScopeRepository.addBatch(extraEntries)
                    }

                    if (depth2Out != null && (ct.contains("json", true) || textBody.trimStart().startsWith("{") || textBody.trimStart().startsWith("["))) {
                        val cleaned = textBody.replace("\\/", "/")
                        for (m in PatternEngine.ANY_URL_RE.findAll(cleaned)) {
                            val subU = m.value.trimEnd('.', ',', ';', ')', '"', '\'', '>', '\\', ']')
                            if (!subU.startsWith("http", true) || SdkNoiseFilter.isAdOrSdkHost(subU) || DeviceFilter.isDeviceOsNoiseUrl(subU)) continue
                            if (MediaSniffer.classify(subU) != null) continue
                            if (subU.endsWith(".json", true) || subU.contains("/api/", true) || subU.contains("/v1/", true) || subU.contains("/v2/", true) || subU.contains("pack", true) || subU.contains("sticker", true)) {
                                synchronized(depth2Out) { if (depth2Out.size < 20 && subU != url) depth2Out.add(subU) }
                            }
                        }
                    }
                }
            }

            if (retryWithAltMethod) {
                val altMethod = if (method == "GET") "POST" else "GET"
                val altBody = if (altMethod == "POST") body.ifBlank { """{"keyword":"anime","size":20,"page":1}""" } else ""
                executeSingleProbe(
                    packageName, appName, altMethod, url, altBody, headers, "$sourceTag-Retry$altMethod",
                    forceRetest = true, allowMethodFallback = false, depth2Out, jsBundlesOut, mediaOut,
                    testedCnt, ok2xxCnt, auth4xxCnt, keysFoundCnt
                )
            }
        } catch (_: Throwable) {
        }
    }

    private fun extractFirebaseStorageMedia(
        packageName: String,
        appName: String,
        listUrl: String,
        jsonBody: String,
        mediaOut: MutableList<MediaAssetItem>
    ) {
        try {
            val basePrefix = listUrl.substringBefore("?").trimEnd('/')
            val items = JSONObject(jsonBody).optJSONArray("items") ?: return
            val found = ArrayList<MediaAssetItem>()
            for (i in 0 until minOf(items.length(), 60)) {
                val obj = items.optJSONObject(i) ?: continue
                val objName = obj.optString("name").trim()
                if (objName.isBlank()) continue
                val cls = MediaSniffer.classify("https://storage/$objName") ?: continue
                val encName = URLEncoder.encode(objName, "UTF-8").replace("+", "%20")
                val dlUrl = "$basePrefix/$encName?alt=media"
                found.add(
                    MediaAssetItem(
                        id = "url|$dlUrl",
                        packageName = packageName,
                        appName = appName,
                        label = objName.substringAfterLast('/'),
                        mediaType = cls.first,
                        formatExt = cls.second,
                        sourceKind = "URL",
                        urlOrEntryPath = dlUrl,
                        isLiveReal = true,
                        cdnProvider = "Firebase Storage CDN",
                        contextTitle = objName.substringBeforeLast('/', appName),
                        authorOrSource = "Firebase Storage"
                    )
                )
            }
            if (found.isNotEmpty()) {
                ScopeRepository.addMedia(found)
                synchronized(mediaOut) { mediaOut.addAll(found.take(16)) }
            }
        } catch (_: Throwable) {}
    }
}
