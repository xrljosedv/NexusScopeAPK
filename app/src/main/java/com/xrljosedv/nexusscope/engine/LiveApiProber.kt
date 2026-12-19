package com.xrljosedv.nexusscope.engine

import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.model.CaptureEntry
import com.xrljosedv.nexusscope.model.MediaAssetItem
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.brotli.BrotliInterceptor
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.jsoup.Jsoup
import java.util.concurrent.TimeUnit

object LiveApiProber {

    private val client: OkHttpClient = OkHttpClient.Builder()
        .addInterceptor(BrotliInterceptor)
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(6, TimeUnit.SECONDS)
        .writeTimeout(5, TimeUnit.SECONDS)
        .followRedirects(true)
        .build()

    suspend fun probeDiscoveredEndpoints(
        packageName: String,
        appName: String,
        candidates: List<Triple<String, String, String>>,
        headers: Map<String, String>
    ) = withContext(Dispatchers.IO) {
        if (!ScopeRepository.liveProbeEnabled.get() || candidates.isEmpty()) return@withContext
        val seenUrls = HashSet<String>()
        var probed = 0

        for ((method, url, body) in candidates) {
            if (probed >= 14) break
            if (!url.startsWith("http://", true) && !url.startsWith("https://", true)) continue
            if (url.contains("{") || url.contains("%s") || url.contains("localhost")) continue
            if (DeviceFilter.isDeviceOsNoiseUrl(url)) continue
            if (!seenUrls.add("$method|$url")) continue
            probed++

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

                client.newCall(rb.build()).execute().use { resp ->
                    val code = resp.code
                    val elapsed = System.currentTimeMillis() - t0
                    val respHeaders = LinkedHashMap<String, String>()
                    for (i in 0 until resp.headers.size) {
                        respHeaders[resp.headers.name(i)] = resp.headers.value(i)
                    }
                    val ct = resp.header("Content-Type").orEmpty()
                    val textBody = try { resp.body?.string().orEmpty().take(24000) } catch (_: Exception) { "" }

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
                            sourceFile = "OkHttp-Live",
                            reqHeaders = headers,
                            reqBody = body,
                            respHeaders = respHeaders,
                            respBody = textBody.take(12000),
                            respContentType = ct,
                            tags = setOf("API", "NET", "LIVE")
                        ),
                        deduplicate = false
                    )

                    if (textBody.length > 20) {
                        val realMedia = DeepMediaEngine.harvestRealMediaFromPayload(packageName, appName, textBody, url, ct, isLive = true, maxItems = 80)
                        if (realMedia.isNotEmpty()) ScopeRepository.addMedia(realMedia)
                        harvestFromResponse(packageName, appName, url, ct, textBody)
                    }
                }
            } catch (_: Exception) {
            }
        }
    }

    private fun harvestFromResponse(packageName: String, appName: String, baseUrl: String, ct: String, body: String) {
        val cleaned = body.replace("\\/", "/")
        val mediaFound = ArrayList<MediaAssetItem>()
        val extraEntries = ArrayList<CaptureEntry>()
        val seen = HashSet<String>()

        fun pushUrl(uRaw: String) {
            val u = uRaw.trim().trimEnd('.', ',', ';', ')', '"', '\'', '>', '\\', ']')
            if (!u.startsWith("http://", true) && !u.startsWith("https://", true)) return
            if (DeviceFilter.isDeviceOsNoiseUrl(u) || !seen.add(u) || seen.size > 90) return
            val mediaCls = PatternEngine.classifyMediaUrl(u)
            if (mediaCls != null) {
                mediaFound.add(
                    MediaAssetItem(
                        id = "url|$u",
                        packageName = packageName,
                        appName = appName,
                        label = u.substringBefore("?").substringAfterLast('/').ifBlank { "live.${mediaCls.second}" },
                        mediaType = mediaCls.first,
                        formatExt = mediaCls.second,
                        sourceKind = "URL",
                        urlOrEntryPath = u
                    )
                )
            }
            if (PatternEngine.isApi(u, "GET") || mediaCls != null) {
                extraEntries.add(
                    CaptureEntry(
                        id = 0L,
                        packageName = packageName,
                        appName = appName,
                        kind = "live-probe",
                        method = "GET",
                        url = u,
                        sourceFile = "LiveJSON",
                        tags = if (mediaCls != null) setOf("MEDIA", mediaCls.first, "LIVE") else setOf("API", "LIVE")
                    )
                )
            }
        }

        if (ct.contains("html", true) || cleaned.trimStart().startsWith("<!doctype", true) || cleaned.trimStart().startsWith("<html", true)) {
            try {
                val doc = Jsoup.parse(cleaned, baseUrl)
                doc.select("img[src], video[src], source[src], script[src], link[href], a[href]").forEach { el ->
                    val abs = el.absUrl("src").ifBlank { el.absUrl("href") }
                    if (abs.isNotBlank()) pushUrl(abs)
                }
                doc.select("svg").take(15).forEachIndexed { idx, svg ->
                    val html = svg.outerHtml()
                    if (html.length in 40..40000) {
                        mediaFound.add(
                            MediaAssetItem("svg|probe|${html.hashCode()}", packageName, appName, "probe_svg_$idx.svg", "SVG", "svg", "SVG_INLINE", baseUrl, "", html, html.length.toLong())
                        )
                    }
                }
            } catch (_: Exception) {}
        }

        for (m in PatternEngine.ANY_URL_RE.findAll(cleaned)) pushUrl(m.value)
        if (mediaFound.isNotEmpty()) ScopeRepository.addMedia(mediaFound)
        if (extraEntries.isNotEmpty()) ScopeRepository.addBatch(extraEntries)
    }
}
