package com.xrljosedv.nexusscope.engine

import android.os.Build
import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.model.CaptureEntry
import kotlinx.coroutines.Dispatchers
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

object LiveActionEngine {

    private val client: OkHttpClient = OkHttpClient.Builder()
        .addInterceptor(BrotliInterceptor)
        .connectTimeout(6, TimeUnit.SECONDS)
        .readTimeout(9, TimeUnit.SECONDS)
        .writeTimeout(5, TimeUnit.SECONDS)
        .followRedirects(true)
        .build()

    private val tapCooldownMap = ConcurrentHashMap<String, Long>()
    private val deepReconDonePkgs = ConcurrentHashMap.newKeySet<String>()

    private val KEYWORD_TO_ROUTE_HINTS = listOf(
        listOf("tendencia", "trending", "popular", "hot", "top") to listOf("trending", "popular", "rank", "top", "hot", "featured"),
        listOf("para ti", "for you", "inicio", "home", "feed", "descubrir", "discover") to listOf("recommend", "foryou", "home", "feed", "discover", "main"),
        listOf("creador", "creator", "autor", "perfil", "profile", "cuenta", "account", "usuario", "user") to listOf("creator", "author", "profile", "user", "account"),
        listOf("siguiendo", "following", "suscrip") to listOf("following", "follow", "subscribe"),
        listOf("categoria", "category", "memes", "amor", "anime", "bebes", "navidad", "juegos", "musica", "besitos") to listOf("category", "tag", "smartsearch", "search", "keyword"),
        listOf("añadir", "agregar", "descargar", "download", "compartir", "share", "pack", "paquete", "guardar", "pin") to listOf("pack", "detail", "stickerpack", "download", "item", "pin"),
        listOf("buscar", "search", "explorar", "explore") to listOf("search", "smartsearch", "suggest", "autocomplete")
    )

    suspend fun onUserTappedButton(
        packageName: String,
        appName: String,
        tappedText: String,
        viewId: String
    ) = withContext(Dispatchers.IO) {
        val cleanText = tappedText.trim()
        val cleanId = viewId.trim().substringAfterLast('/')
        if (cleanText.length < 2 && cleanId.length < 2) return@withContext

        val cooldownKey = "$packageName|${cleanText.lowercase().take(30)}|${cleanId.lowercase()}"
        val now = System.currentTimeMillis()
        val prev = tapCooldownMap[cooldownKey] ?: 0L
        if (now - prev < 5000L) return@withContext
        tapCooldownMap[cooldownKey] = now

        maybeRunFirstPartyReconOnce(packageName, appName)

        val labelTag = cleanText.ifBlank { cleanId }.take(40)
        val combinedSignal = "${cleanText.lowercase()} ${cleanId.lowercase()}"
        val desiredRouteWords = LinkedHashSet<String>()
        for ((triggers, hints) in KEYWORD_TO_ROUTE_HINTS) {
            if (triggers.any { combinedSignal.contains(it) }) desiredRouteWords.addAll(hints)
        }

        val creator = ScopeRepository.creators.value.firstOrNull { it.packageName == packageName }
        val appSlug = appName.lowercase().replace(Regex("[^a-z0-9]"), "").ifBlank { packageName.substringAfterLast('.') }
        val headers = linkedMapOf(
            "user-agent" to (creator?.userAgentTemplate?.ifBlank { DeviceTelemetry.buildAppUserAgent(appSlug, creator.versionName) }
                ?: DeviceTelemetry.buildAppUserAgent(appSlug, "1.0.0")),
            "accept" to "application/json, text/plain, */*"
        )
        ScopeRepository.headers.value.filter { it.packageName == packageName }.forEach { h ->
            val k = h.name.lowercase()
            if (!h.value.startsWith("(") && h.value.isNotBlank() && k !in setOf("content-length", "accept-encoding", "host")) {
                headers[k] = h.value
            }
        }

        val candidates = ArrayList<Triple<String, String, String>>()
        val seenUrls = HashSet<String>()
        fun addCand(method: String, url: String, body: String) {
            if (!url.startsWith("http://", true) && !url.startsWith("https://", true)) return
            if (url.contains("{") || url.contains("%s") || DeviceFilter.isDeviceOsNoiseUrl(url) || SdkNoiseFilter.isAdOrSdkHost(url)) return
            if (seenUrls.add("$method|$url")) candidates.add(Triple(method, url, body))
        }

        val encodedText = try { URLEncoder.encode(cleanText.take(40), "UTF-8") } catch (_: Exception) { cleanText }
        val pkgLow = packageName.lowercase()
        val appLow = appName.lowercase()

        if (pkgLow.contains("stickerly") || pkgLow.contains("snowcorp.sticker") || appLow.contains("sticker.ly")) {
            headers["user-agent"] = "androidapp.stickerly/${creator?.versionName ?: "3.17.0"} (${Build.MODEL}; U; Android ${Build.VERSION.SDK_INT}; es-PE; es;)"
            headers["content-type"] = "application/json; charset=UTF-8"
            if (cleanText.length in 2..40 && cleanText.lowercase() !in setOf("inicio", "buscar", "crear", "perfil", "añadir", "compartir", "cancelar", "paquetes", "stickers", "cuentas")) {
                val payload = JSONObject().put("keyword", cleanText).put("size", 20).put("cursor", 0).toString()
                addCand("POST", "https://api.sticker.ly/v4/stickerPack/smartSearch", payload)
            }
            if (desiredRouteWords.any { it in setOf("trending", "popular", "recommend", "home", "feed") } || candidates.isEmpty()) {
                addCand("GET", "https://api.sticker.ly/v4/stickerPack/recommend", "")
            }
        } else if (pkgLow.contains("pinterest") || appLow.contains("pinterest")) {
            val kw = if (cleanText.length in 2..40 && cleanText.lowercase() !in setOf("inicio", "buscar", "crear", "perfil", "guardar", "compartir", "cancelar", "explorar", "hoy")) cleanText else "aesthetic wallpaper"
            LiveSearchReplayer.replaySearchForApp(packageName, appName, kw)
            return@withContext
        }

        val apkEndpoints = ScopeRepository.entries.value.filter {
            it.packageName == packageName &&
                (it.url.startsWith("http://", true) || it.url.startsWith("https://", true)) &&
                "API" in it.tags &&
                "NOISE" !in it.tags &&
                !DeviceFilter.isDeviceOsNoiseUrl(it.url) &&
                !SdkNoiseFilter.isAdOrSdkHost(it.url)
        }.distinctBy { it.url }

        if (desiredRouteWords.isNotEmpty()) {
            for (ep in apkEndpoints) {
                val uLow = ep.url.lowercase()
                if (desiredRouteWords.any { uLow.contains(it) }) {
                    val finalUrl = if (cleanText.length in 2..40 && uLow.contains("search")) {
                        ep.url.replace(Regex("""([?&](?:q|query|keyword|search|term)=)[^&]*""", RegexOption.IGNORE_CASE), "$1$encodedText")
                            .replace("sample", encodedText)
                    } else ep.url
                    val body = if (ep.method.equals("POST", true)) {
                        ep.reqBody.ifBlank { JSONObject().put("keyword", cleanText.ifBlank { "popular" }).put("size", 15).toString() }
                    } else ""
                    addCand(if (ep.method in setOf("GET", "POST")) ep.method else "GET", finalUrl, body)
                    if (candidates.size >= 4) break
                }
            }
        }

        executeCandidates(packageName, appName, "TAP:$labelTag", headers, candidates.take(3))
    }

    suspend fun onUserScrolledFeed(
        packageName: String,
        appName: String,
        visibleLabels: List<String>
    ) = withContext(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        val key = "scroll|$packageName"
        val prev = tapCooldownMap[key] ?: 0L
        if (now - prev < 8000L) return@withContext
        tapCooldownMap[key] = now

        maybeRunFirstPartyReconOnce(packageName, appName)

        val pkgLow = packageName.lowercase()
        val appLow = appName.lowercase()
        val bestVisibleTopic = visibleLabels.firstOrNull {
            it.length in 3..32 &&
                it.lowercase() !in setOf("inicio", "buscar", "para ti", "creador", "tendencias", "siguiendo", "paquetes", "stickers", "cuentas", "añadir", "cancelar", "explorar", "guardar")
        }

        if (pkgLow.contains("pinterest") || appLow.contains("pinterest")) {
            LiveSearchReplayer.replaySearchForApp(packageName, appName, bestVisibleTopic ?: "anime aesthetic")
            return@withContext
        }

        val creator = ScopeRepository.creators.value.firstOrNull { it.packageName == packageName }
        val appSlug = appName.lowercase().replace(Regex("[^a-z0-9]"), "").ifBlank { packageName.substringAfterLast('.') }
        val headers = linkedMapOf(
            "user-agent" to (creator?.userAgentTemplate?.ifBlank { DeviceTelemetry.buildAppUserAgent(appSlug, creator.versionName) }
                ?: DeviceTelemetry.buildAppUserAgent(appSlug, "1.0.0")),
            "accept" to "application/json, text/plain, */*"
        )
        ScopeRepository.headers.value.filter { it.packageName == packageName }.forEach { h ->
            val k = h.name.lowercase()
            if (!h.value.startsWith("(") && h.value.isNotBlank() && k !in setOf("content-length", "accept-encoding", "host")) {
                headers[k] = h.value
            }
        }

        val feedHints = listOf("feed", "recommend", "popular", "trending", "list", "home", "discover", "packs", "items", "page", "cursor")
        val candidates = ArrayList<Triple<String, String, String>>()
        val seenUrls = HashSet<String>()

        if (pkgLow.contains("stickerly") || pkgLow.contains("snowcorp.sticker") || appLow.contains("sticker.ly")) {
            headers["user-agent"] = "androidapp.stickerly/${creator?.versionName ?: "3.17.0"} (${Build.MODEL}; U; Android ${Build.VERSION.SDK_INT}; es-PE; es;)"
            headers["content-type"] = "application/json; charset=UTF-8"
            val kw = bestVisibleTopic ?: "memes"
            val payload = JSONObject().put("keyword", kw).put("size", 20).put("cursor", 0).toString()
            candidates.add(Triple("POST", "https://api.sticker.ly/v4/stickerPack/smartSearch", payload))
            candidates.add(Triple("GET", "https://api.sticker.ly/v4/stickerPack/recommend", ""))
            seenUrls.add("POST|https://api.sticker.ly/v4/stickerPack/smartSearch")
        }

        ScopeRepository.entries.value.filter {
            it.packageName == packageName &&
                (it.url.startsWith("http://", true) || it.url.startsWith("https://", true)) &&
                "API" in it.tags &&
                "NOISE" !in it.tags &&
                !SdkNoiseFilter.isAdOrSdkHost(it.url) &&
                !it.url.contains("{") && !it.url.contains("%s") &&
                feedHints.any { fh -> it.url.lowercase().contains(fh) }
        }.distinctBy { it.url }.take(2).forEach { ep ->
            val m = if (ep.method in setOf("GET", "POST")) ep.method else "GET"
            if (seenUrls.add("$m|${ep.url}")) candidates.add(Triple(m, ep.url, ep.reqBody))
        }

        executeCandidates(packageName, appName, "SCROLL-FEED", headers, candidates.take(2))
    }

    private suspend fun maybeRunFirstPartyReconOnce(packageName: String, appName: String) {
        if (!deepReconDonePkgs.add(packageName)) return
        val firstHost = ScopeRepository.firstPartyEndpoints.value
            .firstOrNull { it.packageName == packageName && !SdkNoiseFilter.isAdOrSdkHost(it.host) }?.host
            ?: ScopeRepository.entries.value
                .firstOrNull { it.packageName == packageName && it.host.contains('.') && !SdkNoiseFilter.isAdOrSdkHost(it.host) }?.host
        if (!firstHost.isNullOrBlank()) {
            DeepMediaEngine.probeFirstPartyDomainDeep(packageName, appName, firstHost)
        }
    }

    private suspend fun executeCandidates(
        packageName: String,
        appName: String,
        sourceTag: String,
        headers: Map<String, String>,
        candidates: List<Triple<String, String, String>>
    ) {
        for ((method, url, body) in candidates) {
            val t0 = System.currentTimeMillis()
            try {
                val rb = Request.Builder().url(url)
                headers.forEach { (k, v) ->
                    if (!k.equals("content-length", true) && !k.equals("accept-encoding", true)) {
                        try { rb.header(k, v) } catch (_: Exception) {}
                    }
                }
                if (method == "POST") {
                    rb.post(body.ifBlank { "{}" }.toRequestBody("application/json; charset=utf-8".toMediaTypeOrNull()))
                } else {
                    rb.get()
                }
                client.newCall(rb.build()).execute().use { resp ->
                    val code = resp.code
                    val elapsed = System.currentTimeMillis() - t0
                    val respHeaders = LinkedHashMap<String, String>()
                    for (i in 0 until resp.headers.size) respHeaders[resp.headers.name(i)] = resp.headers.value(i)
                    val ct = resp.header("Content-Type").orEmpty()
                    val fullBody = try { resp.body?.string().orEmpty().take(300_000) } catch (_: Exception) { "" }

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
                            respBody = fullBody.take(16000),
                            respContentType = ct,
                            tags = setOf("API", "NET", "LIVE")
                        ),
                        deduplicate = false
                    )
                    if (fullBody.length > 20) {
                        val media = DeepMediaEngine.harvestRealMediaFromPayload(
                            packageName = packageName,
                            appName = appName,
                            payload = fullBody,
                            sourceUrl = url,
                            contentType = ct,
                            isLive = true,
                            maxItems = 100
                        )
                        if (media.isNotEmpty()) ScopeRepository.addMedia(media)
                    }
                    ScopeRepository.flushNow()
                }
            } catch (_: Exception) {}
        }
        ScopeRepository.flushNow()
    }
}
