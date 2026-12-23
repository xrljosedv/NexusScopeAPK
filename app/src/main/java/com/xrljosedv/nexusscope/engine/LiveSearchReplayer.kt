package com.xrljosedv.nexusscope.engine

import android.os.Build
import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.model.CaptureEntry
import com.xrljosedv.nexusscope.model.SearchQueryFinding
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

object LiveSearchReplayer {

    private val client: OkHttpClient = OkHttpClient.Builder()
        .addInterceptor(BrotliInterceptor)
        .connectTimeout(7, TimeUnit.SECONDS)
        .readTimeout(10, TimeUnit.SECONDS)
        .writeTimeout(6, TimeUnit.SECONDS)
        .followRedirects(true)
        .build()

    private val lastReplayMap = ConcurrentHashMap<String, Long>()

    private data class ProbeTarget(
        val method: String,
        val url: String,
        val body: String,
        val headers: Map<String, String>
    )

    suspend fun replaySearchForApp(
        packageName: String,
        appName: String,
        rawQuery: String
    ) = withContext(Dispatchers.IO) {
        val keyword = rawQuery.trim()
        if (keyword.length < 2 || keyword.length > 80) return@withContext
        val dedupKey = "$packageName|${keyword.lowercase()}"
        val now = System.currentTimeMillis()
        val prev = lastReplayMap[dedupKey] ?: 0L
        if (now - prev < 8_000L) return@withContext
        lastReplayMap[dedupKey] = now

        val encodedKw = try { URLEncoder.encode(keyword, "UTF-8") } catch (_: Exception) { keyword }
        val creator = ScopeRepository.creators.value.firstOrNull { it.packageName == packageName }
        val appSlug = appName.lowercase().replace(Regex("[^a-z0-9]"), "").ifBlank { packageName.substringAfterLast('.') }

        val defaultHeaders = LinkedHashMap<String, String>()
        defaultHeaders["user-agent"] = creator?.userAgentTemplate?.ifBlank {
            DeviceTelemetry.buildAppUserAgent(appSlug, creator.versionName)
        } ?: DeviceTelemetry.buildAppUserAgent(appSlug, "1.0.0")
        defaultHeaders["accept"] = "application/json, text/plain, */*"

        ScopeRepository.headers.value.filter { it.packageName == packageName }.forEach { h ->
            val k = h.name.lowercase()
            if (!h.value.startsWith("(") && h.value.isNotBlank() && k !in setOf("content-length", "accept-encoding", "host")) {
                defaultHeaders[k] = h.value
            }
        }

        val targets = ArrayList<ProbeTarget>()
        val seenTargets = HashSet<String>()
        fun addTarget(method: String, url: String, body: String = "", customHeaders: Map<String, String> = defaultHeaders) {
            if (!url.startsWith("http://", true) && !url.startsWith("https://", true)) return
            if (DeviceFilter.isDeviceOsNoiseUrl(url) || SdkNoiseFilter.isAdOrSdkHost(url)) return
            if (seenTargets.add("$method|$url")) targets.add(ProbeTarget(method, url, body, HashMap(customHeaders)))
        }

        val pkgLow = packageName.lowercase()
        val appLow = appName.lowercase()

        // 1) Sticker.ly real API search (packs + individual stickers + keyword suggest)
        if (pkgLow.contains("stickerly") || pkgLow.contains("snowcorp.sticker") || appLow.contains("sticker.ly")) {
            val sHeaders = linkedMapOf(
                "user-agent" to "androidapp.stickerly/${creator?.versionName ?: "3.17.0"} (${Build.MODEL}; U; Android ${Build.VERSION.SDK_INT}; es-PE; es;)",
                "content-type" to "application/json; charset=UTF-8",
                "accept" to "application/json"
            )
            val packPayload = JSONObject().put("keyword", keyword).put("size", 20).put("cursor", 0).toString()
            addTarget("POST", "https://api.sticker.ly/v4/stickerPack/smartSearch", packPayload, sHeaders)
            addTarget("POST", "https://api.sticker.ly/v4/sticker/smartSearch", packPayload, sHeaders)
            addTarget("GET", "https://api.sticker.ly/v4/keyword/suggest?keyword=$encodedKw", "", sHeaders)
        }

        // 2) Pinterest real API + Web Search (BaseSearchResource JSON + __PWS_DATA__ HTML -> real i.pinimg.com originals & videos!)
        if (pkgLow.contains("pinterest") || appLow.contains("pinterest")) {
            val pWebHeaders = linkedMapOf(
                "user-agent" to "Mozilla/5.0 (Linux; Android 14; ${Build.MODEL}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Mobile Safari/537.36",
                "accept" to "application/json, text/javascript, */*, q=0.01",
                "x-requested-with" to "XMLHttpRequest",
                "x-app-version" to "c056fb7",
                "x-pinterest-pws-handler" to "www/search/[scope].js",
                "referer" to "https://www.pinterest.com/search/pins/?q=$encodedKw"
            )
            val dataObj = JSONObject().put(
                "options",
                JSONObject()
                    .put("query", keyword)
                    .put("scope", "pins")
                    .put("page_size", 25)
                    .put("rs", "typed")
            ).toString()
            val encData = try { URLEncoder.encode(dataObj, "UTF-8") } catch (_: Exception) { "" }
            val encSrc = try { URLEncoder.encode("/search/pins/?q=$encodedKw", "UTF-8") } catch (_: Exception) { "" }
            addTarget("GET", "https://www.pinterest.com/resource/BaseSearchResource/get/?source_url=$encSrc&data=$encData", "", pWebHeaders)
            addTarget("GET", "https://www.pinterest.com/search/pins/?q=$encodedKw", "", linkedMapOf(
                "user-agent" to "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
                "accept" to "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "accept-language" to "es-ES,es;q=0.9,en;q=0.8"
            ))
        }

        // 3) Reddit real JSON search
        if (pkgLow.contains("reddit") || appLow.contains("reddit")) {
            val rHeaders = linkedMapOf(
                "user-agent" to "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/128.0.0.0 Mobile Safari/537.36",
                "accept" to "application/json"
            )
            addTarget("GET", "https://www.reddit.com/search.json?q=$encodedKw&limit=25&include_over_18=1", "", rHeaders)
        }

        // 4) Generic APK first-party search endpoints (discovered via Retrofit/DEX/Blueprint!)
        val fpSearchEps = ScopeRepository.firstPartyEndpoints.value.filter {
            it.packageName == packageName &&
                !SdkNoiseFilter.isAdOrSdkHost(it.fullUrl) &&
                (it.fullUrl.contains("search", true) || it.fullUrl.contains("query", true) || it.fullUrl.contains("suggest", true) || it.fullUrl.contains("find", true))
        }.take(4)

        for (fp in fpSearchEps) {
            val replaced = fp.fullUrl
                .replace(Regex("""([?&](?:q|query|keyword|search|term|text|s)=)[^&]*""", RegexOption.IGNORE_CASE), "$1$encodedKw")
                .replace("sample", encodedKw)
            if (fp.method.equals("POST", true)) {
                val payload = JSONObject().put("keyword", keyword).put("query", keyword).put("q", keyword).put("size", 20).toString()
                addTarget("POST", replaced, payload)
            } else {
                val finalU = if (replaced.contains("?")) {
                    if (replaced.contains(encodedKw)) replaced else "$replaced&q=$encodedKw"
                } else "$replaced?q=$encodedKw"
                addTarget("GET", finalU)
            }
        }

        val appEntries = ScopeRepository.entries.value.filter {
            it.packageName == packageName &&
                (it.url.startsWith("http://", true) || it.url.startsWith("https://", true)) &&
                !DeviceFilter.isDeviceOsNoiseUrl(it.url) &&
                !SdkNoiseFilter.isAdOrSdkHost(it.url) &&
                (it.url.contains("search", true) || it.url.contains("query", true) || it.url.contains("suggest", true) || it.url.contains("autocomplete", true) || it.url.contains("find", true))
        }.distinctBy { it.url }.take(5)

        for (e in appEntries) {
            val replacedUrl = e.url
                .replace(Regex("""([?&](?:q|query|keyword|search|term|text|s)=)[^&]*""", RegexOption.IGNORE_CASE), "$1$encodedKw")
                .replace("sample", encodedKw)
            if (e.method.equals("POST", true)) {
                val payload = JSONObject().put("keyword", keyword).put("query", keyword).put("q", keyword).put("size", 20).toString()
                addTarget("POST", replacedUrl, payload)
            } else {
                val finalUrl = if (replacedUrl.contains("?")) {
                    if (replacedUrl.contains(encodedKw)) replacedUrl else "$replacedUrl&q=$encodedKw"
                } else "$replacedUrl?q=$encodedKw"
                addTarget("GET", finalUrl)
            }
        }

        ScopeRepository.addSearchQueries(
            listOf(
                SearchQueryFinding(
                    packageName = packageName,
                    appName = appName,
                    paramName = "live_search",
                    value = keyword,
                    url = targets.firstOrNull()?.url ?: "screen://$packageName/search?q=$encodedKw",
                    method = targets.firstOrNull()?.method ?: "SCREEN"
                )
            )
        )

        val newlyFoundMedia = ArrayList<com.xrljosedv.nexusscope.model.MediaAssetItem>()
        for (target in targets.take(5)) {
            val t0 = System.currentTimeMillis()
            try {
                val rb = Request.Builder().url(target.url)
                target.headers.forEach { (k, v) ->
                    if (!k.equals("content-length", true) && !k.equals("accept-encoding", true)) {
                        try { rb.header(k, v) } catch (_: Exception) {}
                    }
                }
                if (target.method == "POST") {
                    rb.post(target.body.toRequestBody("application/json; charset=utf-8".toMediaTypeOrNull()))
                } else {
                    rb.get()
                }
                client.newCall(rb.build()).execute().use { resp ->
                    val code = resp.code
                    val elapsed = System.currentTimeMillis() - t0
                    val respHeaders = LinkedHashMap<String, String>()
                    for (i in 0 until resp.headers.size) respHeaders[resp.headers.name(i)] = resp.headers.value(i)
                    val ct = resp.header("Content-Type").orEmpty()
                    // Read full up to 350 KB so ALL sticker packs & Pinterest pins are harvested!
                    val fullBody = try { resp.body?.string().orEmpty().take(350_000) } catch (_: Exception) { "" }

                    ScopeRepository.addEntry(
                        CaptureEntry(
                            id = 0L,
                            packageName = packageName,
                            appName = appName,
                            kind = "live-probe",
                            method = target.method,
                            url = target.url,
                            status = code,
                            durationMs = elapsed,
                            sourceFile = "LIVE-SEARCH:$keyword",
                            reqHeaders = target.headers,
                            reqBody = target.body,
                            respHeaders = respHeaders,
                            respBody = fullBody.take(18000),
                            respContentType = ct,
                            tags = setOf("API", "NET", "LIVE", "SEARCH")
                        ),
                        deduplicate = false
                    )

                    if (fullBody.length > 20) {
                        val harvested = DeepMediaEngine.harvestRealMediaFromPayload(
                            packageName = packageName,
                            appName = appName,
                            payload = fullBody,
                            sourceUrl = target.url,
                            contentType = ct,
                            isLive = true,
                            maxItems = 120
                        )
                        if (harvested.isNotEmpty()) {
                            ScopeRepository.addMedia(harvested)
                            newlyFoundMedia.addAll(harvested)
                            val mediaEntries = harvested.take(45).map { m ->
                                CaptureEntry(
                                    id = 0L,
                                    packageName = packageName,
                                    appName = appName,
                                    kind = "live-probe",
                                    method = "GET",
                                    url = m.urlOrEntryPath,
                                    sourceFile = "LIVE-MEDIA:$keyword",
                                    respBody = buildString {
                                        if (m.contextTitle.isNotBlank()) append("Title: ${m.contextTitle}\n")
                                        if (m.authorOrSource.isNotBlank()) append("Author: ${m.authorOrSource}\n")
                                        if (m.shareUrl.isNotBlank()) append("Share: ${m.shareUrl}")
                                    },
                                    tags = setOf("MEDIA", m.mediaType, "LIVE")
                                )
                            }
                            ScopeRepository.addBatch(mediaEntries)
                        }
                    }
                }
            } catch (_: Exception) {
            }
        }
        ScopeRepository.flushNow()
        // Automatically deep-analyze first 8 real media items so dimensions/CDN/size/SHA256 are immediately available!
        if (newlyFoundMedia.isNotEmpty()) {
            DeepMediaEngine.analyzeBatchDeep(newlyFoundMedia, maxCount = 8)
        }
    }
}
