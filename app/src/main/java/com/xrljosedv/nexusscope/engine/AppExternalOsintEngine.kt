package com.xrljosedv.nexusscope.engine

import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.model.CaptureEntry
import com.xrljosedv.nexusscope.model.ExternalOsintInfo
import com.xrljosedv.nexusscope.model.MediaAssetItem
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.brotli.BrotliInterceptor
import org.jsoup.Jsoup
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

object AppExternalOsintEngine {

    private val client: OkHttpClient = OkHttpClient.Builder()
        .addInterceptor(BrotliInterceptor)
        .connectTimeout(7, TimeUnit.SECONDS)
        .readTimeout(10, TimeUnit.SECONDS)
        .followRedirects(true)
        .build()

    private val fetchedPkgs = ConcurrentHashMap<String, Long>()

    private val SOCIAL_HOST_RE = Regex(
        """(?:instagram\.com|twitter\.com|x\.com|tiktok\.com|youtube\.com|youtu\.be|facebook\.com|t\.me|discord\.gg|discord\.com/invite|github\.com|linkedin\.com|pinterest\.com|reddit\.com|sticker\.ly)""",
        RegexOption.IGNORE_CASE
    )
    private val EMAIL_RE = Regex("""\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,15}\b""")
    private val PLAY_IMG_RE = Regex("""https://play-lh\.googleusercontent\.com/[A-Za-z0-9_\-=]{24,220}""")
    private val YT_VIDEO_RE = Regex("""https?://(?:www\.)?(?:youtube\.com/watch\?v=|youtu\.be/)[A-Za-z0-9_\-]{8,20}""")

    suspend fun enrichAppFromPlayStoreAndWeb(
        packageName: String,
        appName: String,
        force: Boolean = false
    ): ExternalOsintInfo? = withContext(Dispatchers.IO) {
        if (packageName.isBlank() || packageName == "playground" || packageName.startsWith("web.")) return@withContext null
        val now = System.currentTimeMillis()
        val prev = fetchedPkgs[packageName] ?: 0L
        if (!force && now - prev < 180_000L) return@withContext null
        fetchedPkgs[packageName] = now

        val playUrl = "https://play.google.com/store/apps/details?id=$packageName&hl=es&gl=US"
        var storeTitle = appName
        var devName = ""
        var devEmail = ""
        var devWebsite = ""
        var privacyUrl = ""
        var category = ""
        var ratingText = ""
        var downloadsText = ""
        var shortDesc = ""
        var iconUrl = ""
        val screenshots = LinkedHashSet<String>()
        val promoVideos = LinkedHashSet<String>()
        val socialUrls = LinkedHashSet<String>()
        val externalUrls = LinkedHashSet<String>()

        try {
            val req = Request.Builder()
                .url(playUrl)
                .header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36")
                .header("Accept-Language", "es-ES,es;q=0.9,en;q=0.8")
                .get()
                .build()

            client.newCall(req).execute().use { resp ->
                if (resp.isSuccessful) {
                    val html = try { resp.body?.string().orEmpty().take(480_000) } catch (_: Exception) { "" }
                    if (html.length > 500) {
                        val doc = Jsoup.parse(html, playUrl)
                        storeTitle = doc.selectFirst("h1")?.text()?.trim().orEmpty().ifBlank {
                            doc.selectFirst("meta[property=og:title]")?.attr("content")?.substringBefore(" - Apps")?.trim().orEmpty().ifBlank { appName }
                        }
                        shortDesc = doc.selectFirst("meta[name=description]")?.attr("content")?.trim().orEmpty()
                        iconUrl = doc.selectFirst("meta[property=og:image]")?.attr("content")?.trim().orEmpty()

                        // Extract developer links, email, website & privacy policy
                        doc.select("a[href]").forEach { a ->
                            val href = a.absUrl("href").trim()
                            val txt = a.text().trim()
                            when {
                                href.startsWith("mailto:", true) -> {
                                    val em = href.removePrefix("mailto:").substringBefore("?").trim()
                                    if (em.contains("@") && devEmail.isBlank()) devEmail = em
                                }
                                href.contains("/store/apps/dev", true) || href.contains("/store/apps/developer", true) -> {
                                    if (txt.isNotBlank() && devName.isBlank()) devName = txt
                                    externalUrls.add(href)
                                }
                                href.contains("/store/apps/category/", true) -> {
                                    if (txt.isNotBlank() && category.isBlank()) category = txt
                                }
                                href.startsWith("http", true) && !href.contains("play.google.com") && !href.contains("support.google.com") && !href.contains("policies.google.com") -> {
                                    if (txt.contains("privacidad", true) || txt.contains("privacy", true) || href.contains("privacy", true)) {
                                        if (privacyUrl.isBlank()) privacyUrl = href
                                    } else if (devWebsite.isBlank() && !href.contains("youtube.com")) {
                                        devWebsite = href
                                    }
                                    externalUrls.add(href)
                                    if (SOCIAL_HOST_RE.containsMatchIn(href)) socialUrls.add(href)
                                }
                            }
                        }

                        if (devEmail.isBlank()) {
                            EMAIL_RE.findAll(html).firstOrNull { !it.value.contains("google.com", true) && !it.value.endsWith(".png") }?.let {
                                devEmail = it.value
                            }
                        }

                        // Rating & downloads heuristics from visible text
                        val bodyText = doc.body()?.text().orEmpty()
                        Regex("""(\d[.,]\d)\s*(?:estrellas|star|★)""", RegexOption.IGNORE_CASE).find(bodyText)?.let {
                            ratingText = it.groupValues[1]
                        }
                        Regex("""(\d+(?:[.,]\d+)?\s*[KMkmB+]+|\d+\s*(?:M|K|mil|millones)\+?)\s*(?:descargas|downloads)""", RegexOption.IGNORE_CASE).find(bodyText)?.let {
                            downloadsText = it.groupValues[1].trim()
                        }

                        // Real Play Store screenshots from img tags + regex fallback
                        doc.select("img[src], img[data-src]").forEach { img ->
                            val src = img.attr("src").ifBlank { img.attr("data-src") }.trim()
                            if (src.startsWith("https://play-lh.googleusercontent.com/") && src != iconUrl) {
                                val hiRes = src.substringBefore("=") + "=w1080-h1920-rw"
                                if (screenshots.size < 12) screenshots.add(hiRes)
                            }
                        }
                        if (screenshots.size < 4) {
                            for (m in PLAY_IMG_RE.findAll(html)) {
                                val u = m.value.substringBefore("=") + "=w1080-h1920-rw"
                                if (u != iconUrl && !u.contains("=s48") && screenshots.size < 10) screenshots.add(u)
                            }
                        }
                        for (m in YT_VIDEO_RE.findAll(html)) {
                            if (promoVideos.size < 4) promoVideos.add(m.value)
                        }

                        ScopeRepository.addEntry(
                            CaptureEntry(
                                id = 0L,
                                packageName = packageName,
                                appName = appName,
                                kind = "live-probe",
                                method = "GET",
                                url = playUrl,
                                status = resp.code,
                                sourceFile = "PLAYSTORE-OSINT",
                                respBody = buildString {
                                    append("Play Store: $playUrl\n")
                                    append("Título: $storeTitle\n")
                                    if (devName.isNotBlank()) append("Desarrollador: $devName\n")
                                    if (devEmail.isNotBlank()) append("Email: $devEmail\n")
                                    if (devWebsite.isNotBlank()) append("Web oficial: $devWebsite\n")
                                    if (privacyUrl.isNotBlank()) append("Privacidad: $privacyUrl\n")
                                    if (category.isNotBlank()) append("Categoría: $category\n")
                                    if (ratingText.isNotBlank()) append("Rating: $ratingText\n")
                                    if (downloadsText.isNotBlank()) append("Descargas: $downloadsText\n")
                                    if (shortDesc.isNotBlank()) append("Descripción: $shortDesc\n")
                                },
                                respContentType = "text/html",
                                tags = setOf("API", "NET", "LIVE")
                            ),
                            deduplicate = true
                        )
                    }
                }
            }
        } catch (_: Throwable) {
        }

        // Also crawl developer website (if found) for real media, social links, API URLs & OpenGraph!
        val siteMedia = ArrayList<MediaAssetItem>()
        if (devWebsite.startsWith("http", true) && !SdkNoiseFilter.isAdOrSdkHost(devWebsite)) {
            try {
                val wReq = Request.Builder()
                    .url(devWebsite)
                    .header("User-Agent", "Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 Chrome/128.0.0.0 Mobile Safari/537.36")
                    .get()
                    .build()
                client.newCall(wReq).execute().use { wResp ->
                    if (wResp.isSuccessful) {
                        val wHtml = try { wResp.body?.string().orEmpty().take(160_000) } catch (_: Exception) { "" }
                        if (wHtml.length > 100) {
                            val wDoc = Jsoup.parse(wHtml, devWebsite)
                            wDoc.select("a[href]").forEach { a ->
                                val h = a.absUrl("href")
                                if (h.startsWith("http", true)) {
                                    if (SOCIAL_HOST_RE.containsMatchIn(h) && socialUrls.size < 20) socialUrls.add(h)
                                    if (externalUrls.size < 40) externalUrls.add(h)
                                }
                            }
                            siteMedia.addAll(
                                DeepMediaEngine.harvestRealMediaFromPayload(
                                    packageName = packageName,
                                    appName = appName,
                                    payload = wHtml,
                                    sourceUrl = devWebsite,
                                    contentType = "text/html",
                                    isLive = true,
                                    maxItems = 20
                                )
                            )
                            ScopeRepository.addEntry(
                                CaptureEntry(
                                    id = 0L,
                                    packageName = packageName,
                                    appName = appName,
                                    kind = "live-probe",
                                    method = "GET",
                                    url = devWebsite,
                                    status = wResp.code,
                                    sourceFile = "DEV-WEB-OSINT",
                                    respBody = wHtml.take(6000),
                                    respContentType = "text/html",
                                    tags = setOf("API", "NET", "LIVE")
                                ),
                                deduplicate = true
                            )
                        }
                    }
                }
            } catch (_: Throwable) {}
        }

        // Add Play Store real screenshots & developer web media directly into Media tab!
        val allMedia = ArrayList<MediaAssetItem>(siteMedia)
        screenshots.forEachIndexed { idx, sUrl ->
            allMedia.add(
                MediaAssetItem(
                    id = "playshot|$packageName|$idx",
                    packageName = packageName,
                    appName = appName,
                    label = "PlayStore_shot_${idx + 1}.webp",
                    mediaType = "IMAGE",
                    formatExt = "webp",
                    sourceKind = "URL",
                    urlOrEntryPath = sUrl,
                    isLiveReal = true,
                    cdnProvider = "Google Play CDN",
                    contextTitle = "$storeTitle (Play Store)",
                    authorOrSource = devName.ifBlank { "Google Play" },
                    shareUrl = playUrl
                )
            )
        }
        if (allMedia.isNotEmpty()) ScopeRepository.addMedia(allMedia)

        val info = ExternalOsintInfo(
            packageName = packageName,
            appName = appName,
            playStoreUrl = playUrl,
            storeTitle = storeTitle,
            developerName = devName,
            developerEmail = devEmail,
            developerWebsite = devWebsite,
            privacyPolicyUrl = privacyUrl,
            category = category,
            ratingText = ratingText,
            downloadsText = downloadsText,
            shortDescription = shortDesc,
            iconUrl = iconUrl,
            screenshotUrls = screenshots.toList(),
            promoVideoUrls = promoVideos.toList(),
            discoveredSocialUrls = socialUrls.toList(),
            discoveredExternalUrls = externalUrls.toList().take(40)
        )
        ScopeRepository.putExternalOsint(info)
        ScopeRepository.flushNow()
        info
    }
}
