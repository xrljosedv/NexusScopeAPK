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
import java.net.URLEncoder
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

object LiveAppDeepHarvester {

    private val client: OkHttpClient = OkHttpClient.Builder()
        .addInterceptor(BrotliInterceptor)
        .connectTimeout(6, TimeUnit.SECONDS)
        .readTimeout(9, TimeUnit.SECONDS)
        .writeTimeout(6, TimeUnit.SECONDS)
        .followRedirects(true)
        .build()

    private val recentContextKeys = ConcurrentHashMap<String, Long>()

    private val STOP_WORDS = setOf(
        "inicio", "buscar", "crear", "perfil", "seguir", "siguiendo", "paquetes", "stickers",
        "cuentas", "tendencias", "creador", "añadir", "añadir a whatsapp", "cancelar", "compartir",
        "guardar", "explorar", "descargar", "descargas", "publicado", "atrás", "atras", "volver",
        "detalles del sticker", "detalles", "ver más", "ver más >", "stickers relacionados",
        "search", "home", "profile", "follow", "popular", "trending", "cancel", "share", "save",
        "whatsapp", "instalar", "abrir", "actualizar", "desinstalar", "aceptar", "ok", "cerrar"
    )

    fun extractMeaningfulKeywords(visibleTexts: List<String>, clickedHint: String = ""): List<String> {
        val out = LinkedHashSet<String>()
        fun tryAdd(raw: String) {
            val clean = raw.trim().replace(Regex("""\s+"""), " ")
            if (clean.length !in 3..48) return
            val low = clean.lowercase()
            if (low in STOP_WORDS) return
            if (low.startsWith("hace ") || low.startsWith("por ") || low.contains("descargas") || low.contains("anuncios")) {
                if (low.startsWith("por ") && clean.length in 6..32) {
                    val author = clean.substring(4).trim()
                    if (author.length >= 3 && author.lowercase() !in STOP_WORDS) out.add(author)
                }
                return
            }
            if (Regex("""^[\d.,+\sKMGBkmgb:%-]+$""").matches(clean)) return
            out.add(clean)
            if (clean.contains(":")) {
                clean.split(":").map { it.trim() }.filter { it.length in 3..30 && it.lowercase() !in STOP_WORDS }.forEach { out.add(it) }
            }
        }
        if (clickedHint.isNotBlank()) tryAdd(clickedHint)
        for (t in visibleTexts) {
            tryAdd(t)
            if (out.size >= 5) break
        }
        return out.toList().take(4)
    }

    suspend fun onLiveScreenContext(
        packageName: String,
        appName: String,
        visibleTexts: List<String>,
        clickedHint: String = ""
    ) = withContext(Dispatchers.IO) {
        if (packageName.isBlank()) return@withContext
        val keywords = extractMeaningfulKeywords(visibleTexts, clickedHint)
        val primaryKw = keywords.firstOrNull().orEmpty()
        val dedupKey = "$packageName|${primaryKw.lowercase()}"
        val now = System.currentTimeMillis()
        if (now - (recentContextKeys[dedupKey] ?: 0L) < 12_000L) return@withContext
        recentContextKeys[dedupKey] = now

        // 1) Resolve known platforms (Google Play, Sticker.ly, Pinterest, Reddit) & any visible URLs
        RealContentResolver.resolveScreenContextReal(packageName, appName, visibleTexts, clickedHint)

        // 2) Dynamically query THIS APK's own real backend APIs using the visible screen keywords (pack title / author / query)!
        if (primaryKw.length >= 3) {
            queryAppOwnApisWithKeywords(packageName, appName, keywords)
        }

        // 3) Inspect SSL certificates & SAN hidden subdomains of any observed first-party hosts of this APK
        val appHosts = collectFirstPartyHostsForApp(packageName)
        for (h in appHosts.take(3)) {
            CryptoSslAnalyzer.inspectUpstreamTlsHost(packageName, appName, h, 443)
            HiddenWebDiscoveryEngine.discoverHiddenForDomain(h, packageName, appName, force = false)
        }
        ScopeRepository.flushNow()
    }

    suspend fun forceHarvestRealMediaAndApis(
        packageName: String,
        appName: String
    ): Pair<Int, Int> = withContext(Dispatchers.IO) {
        ScopeRepository.pushEspEvent("REAL", "Forzando extracción real de URLs/APIs/SSL en $appName...")
        val mediaBefore = ScopeRepository.media.value.count { it.packageName.equals(packageName, true) && DeepMediaEngine.isRealExternalMedia(it) }

        if (!ScopeRepository.isAlreadyScanned(packageName)) {
            ApkExtractor.scanInstalledPackage(
                context = com.xrljosedv.nexusscope.NexusScopeApp.instance,
                packageName = packageName,
                forceRescan = false
            )
        }

        // 1) Probe ALL real first-party endpoints + Firebase Storage + RTDB + Supabase + WebApp JS + Depth-2
        val testSummary = LiveApiProber.testAllEndpointsForApp(packageName, appName, forceRetest = true)

        // 2) Replay recent visible screen titles/searches against the APK's own real APIs
        val recentScreenTexts = ScopeRepository.screenCaptures.value
            .filter { it.packageName.equals(packageName, true) }
            .takeLast(25)
            .map { it.text }
        val kws = extractMeaningfulKeywords(recentScreenTexts)
        if (kws.isNotEmpty()) {
            queryAppOwnApisWithKeywords(packageName, appName, kws)
        }

        // 3) Inspect SSL Certs + SANs + Hidden Webs + Play Store OSINT
        val hosts = collectFirstPartyHostsForApp(packageName)
        for (h in hosts.take(4)) {
            CryptoSslAnalyzer.inspectUpstreamTlsHost(packageName, appName, h, 443)
            HiddenWebDiscoveryEngine.discoverHiddenForDomain(h, packageName, appName, force = true)
        }
        AppExternalOsintEngine.enrichAppFromPlayStoreAndWeb(packageName, appName, force = false)

        // 4) Deep-analyze discovered real URLs so every real image/video/gif has WxH, CDN, MIME & SHA-256
        val realItems = ScopeRepository.media.value.filter { it.packageName.equals(packageName, true) && DeepMediaEngine.isRealExternalMedia(it) }
        DeepMediaEngine.analyzeBatchDeep(realItems, maxCount = 20)
        ScopeRepository.flushNow()

        val mediaAfter = ScopeRepository.media.value.count { it.packageName.equals(packageName, true) && DeepMediaEngine.isRealExternalMedia(it) }
        val newMedia = maxOf(0, mediaAfter - mediaBefore)
        ScopeRepository.pushEspEvent("OK", "$appName: +$newMedia URLs reales · ${testSummary.ok2xx} APIs 200")
        newMedia to testSummary.ok2xx
    }

    private suspend fun queryAppOwnApisWithKeywords(
        packageName: String,
        appName: String,
        keywords: List<String>
    ) = withContext(Dispatchers.IO) {
        val headers = buildRealAppHeaders(packageName, appName)
        val targets = ArrayList<Triple<String, String, String>>(16)
        val seen = HashSet<String>()

        fun addTarget(method: String, url: String, body: String = "") {
            val u = LiveApiProber.resolveSmartPlaceholders(url)
            if (!u.startsWith("http://", true) && !u.startsWith("https://", true)) return
            if (DeviceFilter.isDeviceOsNoiseUrl(u) || SdkNoiseFilter.isAdOrSdkHost(u)) return
            if (seen.add("$method|$u") && targets.size < 12) {
                targets.add(Triple(method, u, body))
            }
        }

        val kw = keywords.firstOrNull() ?: return@withContext
        val encKw = try { URLEncoder.encode(kw, "UTF-8") } catch (_: Exception) { kw }

        // Collect ALL real first-party API endpoints of this APK (from DEX Blueprint + Entries + ARSC)
        val candidateUrls = LinkedHashSet<Pair<String, String>>()
        ScopeRepository.firstPartyEndpoints.value
            .filter { it.packageName.equals(packageName, true) && !SdkNoiseFilter.isAdOrSdkHost(it.fullUrl) }
            .forEach { candidateUrls.add(it.method to it.fullUrl) }
        ScopeRepository.entries.value
            .filter {
                it.packageName.equals(packageName, true) &&
                    (it.url.startsWith("http://", true) || it.url.startsWith("https://", true)) &&
                    "API" in it.tags &&
                    "NOISE" !in it.tags &&
                    !SdkNoiseFilter.isAdOrSdkHost(it.url)
            }
            .forEach { candidateUrls.add((if (it.method in setOf("GET", "POST")) it.method else "GET") to it.url) }

        val ranked = candidateUrls.sortedByDescending { (_, u) ->
            val low = u.lowercase()
            var s = 0
            if (low.contains("search") || low.contains("query") || low.contains("find") || low.contains("pack") || low.contains("sticker") || low.contains("detail") || low.contains("list") || low.contains("item")) s += 30
            if (low.contains("api") || low.contains("/v1/") || low.contains("/v2/") || low.contains("/v3/") || low.contains("/v4/")) s += 20
            if (low.contains("?") || low.contains("{")) s += 10
            s
        }

        for ((method, rawUrl) in ranked.take(10)) {
            val low = rawUrl.lowercase()
            val replacedQuery = rawUrl
                .replace(Regex("""([?&](?:q|query|keyword|search|term|text|name|title|tag|s)=)[^&]*""", RegexOption.IGNORE_CASE), "$1$encKw")
                .replace("sample", encKw)
            if (method == "POST") {
                val payload = JSONObject()
                    .put("keyword", kw)
                    .put("query", kw)
                    .put("search", kw)
                    .put("q", kw)
                    .put("size", 20)
                    .put("page", 1)
                    .toString()
                addTarget("POST", replacedQuery, payload)
            } else {
                val finalU = when {
                    replacedQuery != rawUrl -> replacedQuery
                    low.contains("search") || low.contains("query") || low.contains("find") ->
                        if (rawUrl.contains("?")) "$rawUrl&q=$encKw&keyword=$encKw" else "$rawUrl?q=$encKw&keyword=$encKw"
                    else -> rawUrl
                }
                addTarget("GET", finalU, "")
            }
        }

        val discoveredMedia = ArrayList<MediaAssetItem>(48)
        for (chunk in targets.chunked(4)) {
            coroutineScope {
                chunk.map { (method, url, body) ->
                    async(Dispatchers.IO) {
                        try {
                            val rb = Request.Builder().url(url)
                            headers.forEach { (k, v) ->
                                if (!k.equals("content-length", true) && !k.equals("accept-encoding", true)) {
                                    try { rb.header(k, v) } catch (_: Exception) {}
                                }
                            }
                            if (method == "POST") rb.post(body.toRequestBody("application/json; charset=utf-8".toMediaTypeOrNull())) else rb.get()
                            client.newCall(rb.build()).execute().use { resp ->
                                val code = resp.code
                                val ct = resp.header("Content-Type").orEmpty()
                                val rh = LinkedHashMap<String, String>()
                                for (i in 0 until resp.headers.size) rh[resp.headers.name(i)] = resp.headers.value(i)
                                val textBody = try { resp.body?.string().orEmpty().take(300_000) } catch (_: Exception) { "" }

                                if (code in 200..399 && textBody.length > 20) {
                                    ScopeRepository.addEntry(
                                        CaptureEntry(
                                            id = 0L,
                                            packageName = packageName,
                                            appName = appName,
                                            kind = "live-probe",
                                            method = method,
                                            url = url,
                                            status = code,
                                            sourceFile = "LIVE-REAL:$kw",
                                            reqHeaders = HashMap(headers),
                                            reqBody = body,
                                            respHeaders = rh,
                                            respBody = textBody.take(18000),
                                            respContentType = ct,
                                            tags = setOf("API", "NET", "LIVE")
                                        ),
                                        deduplicate = false
                                    )
                                    val creds = RealTokenApiKeyEngine.scanText(textBody, packageName, appName, "LIVE_CTX_API", url)
                                    if (creds.isNotEmpty()) ScopeRepository.addRealCredentials(creds)
                                    val media = DeepMediaEngine.harvestRealMediaFromPayload(packageName, appName, textBody, url, ct, isLive = true, maxItems = 100)
                                    if (media.isNotEmpty()) {
                                        ScopeRepository.addMedia(media)
                                        synchronized(discoveredMedia) { discoveredMedia.addAll(media.take(15)) }
                                    }
                                }
                            }
                        } catch (_: Throwable) {}
                    }
                }.awaitAll()
            }
        }
        if (discoveredMedia.isNotEmpty()) {
            DeepMediaEngine.analyzeBatchDeep(discoveredMedia, maxCount = 8)
        }
    }

    private fun buildRealAppHeaders(packageName: String, appName: String): Map<String, String> {
        val creator = ScopeRepository.creators.value.firstOrNull { it.packageName.equals(packageName, true) }
        val slug = appName.lowercase().replace(Regex("[^a-z0-9]"), "").ifBlank { packageName.substringAfterLast('.') }
        val out = LinkedHashMap<String, String>()
        out["user-agent"] = creator?.userAgentTemplate?.ifBlank {
            DeviceTelemetry.buildAppUserAgent(slug, creator.versionName)
        } ?: DeviceTelemetry.buildAppUserAgent(slug, "1.0.0")
        out["accept"] = "application/json, text/plain, */*"

        ScopeRepository.headers.value.filter { it.packageName.equals(packageName, true) }.forEach { h ->
            val k = h.name.lowercase()
            if (!h.value.startsWith("(") && h.value.isNotBlank() && k !in setOf("content-length", "accept-encoding", "host")) {
                out[k] = h.value
            }
        }
        val creds = ScopeRepository.realCredentials.value.filter { it.packageName.equals(packageName, true) }.sortedByDescending { it.confidence }
        creds.firstOrNull { it.category == "API_KEY" || it.category == "PUBLIC_KEY" }?.value?.let {
            out.putIfAbsent("x-api-key", it)
            out.putIfAbsent("apikey", it)
        }
        creds.firstOrNull { it.category == "TOKEN" }?.value?.let { tk ->
            out.putIfAbsent("authorization", if (tk.startsWith("Bearer ", true) || tk.startsWith("Basic ", true)) tk else "Bearer $tk")
        }
        return out
    }

    private fun collectFirstPartyHostsForApp(packageName: String): List<String> {
        val hosts = LinkedHashSet<String>()
        ScopeRepository.firstPartyEndpoints.value
            .filter { it.packageName.equals(packageName, true) && !SdkNoiseFilter.isAdOrSdkHost(it.host) }
            .forEach { if (it.host.contains('.')) hosts.add(it.host) }
        ScopeRepository.entries.value
            .filter { it.packageName.equals(packageName, true) && it.host.contains('.') && !SdkNoiseFilter.isAdOrSdkHost(it.host) }
            .forEach { hosts.add(it.host) }
        return hosts.toList()
    }
}
