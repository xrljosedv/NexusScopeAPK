package com.xrljosedv.nexusscope.engine

import android.graphics.BitmapFactory
import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.model.CaptureEntry
import com.xrljosedv.nexusscope.model.MediaAssetItem
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.brotli.BrotliInterceptor
import org.json.JSONArray
import org.json.JSONObject
import org.jsoup.Jsoup
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

object DeepMediaEngine {

    private val client: OkHttpClient = OkHttpClient.Builder()
        .addInterceptor(BrotliInterceptor)
        .connectTimeout(6, TimeUnit.SECONDS)
        .readTimeout(10, TimeUnit.SECONDS)
        .followRedirects(true)
        .build()

    private val JUNK_MEDIA_PATTERNS = listOf(
        "adchoices", "favicon", "apple-touch-icon", "guest_profile", "/profile.png", "/cover.png",
        "placeholder", "blank.gif", "pixel.gif", "1x1.", "spacer.gif", "transparent.png",
        "doubleclick.net", "googlesyndication.com", "googleadservices.com", "vungle.com",
        "applovin.com", "applvn.com", "unityads", "ironsrc", "mbridge.com", "rayjump.com",
        "inmobi.com", "chartboost.com", "facebook.com/tr", "adnxs.com", "criteo.", "taboola.",
        "outbrain.", "pubmatic.", "rubiconproject.", "openx.net", "gstatic.com/images/branding",
        "fonts.gstatic.com", "schemas.android.com"
    )

    private val PREFIX_KEYS = listOf("resourceUrlPrefix", "resource_url_prefix", "cdnPrefix", "mediaPrefix", "imagePrefix", "urlPrefix", "baseUrl", "base_url")
    private val FILE_ARRAY_KEYS = listOf("resourceFiles", "resource_files", "stickers", "files", "images", "thumbnails", "urls", "url_list")
    private val SINGLE_FILE_KEYS = listOf("trayImageFile", "tray_image_file", "fileName", "file_name", "imageFile", "thumbnailFile", "iconFile", "stickerFile")

    fun isJunkOrAdMediaUrl(url: String, label: String = ""): Boolean {
        val low = url.lowercase()
        val lbl = label.lowercase()
        if (DeviceFilter.isDeviceOsNoiseUrl(url)) return true
        if (JUNK_MEDIA_PATTERNS.any { low.contains(it) || lbl.contains(it) }) return true
        if (lbl in setOf("cover.png", "profile.png", "guest_profile.png", "favicon.ico", "favicon.png", "icon.png", "logo.png", "default.png", "avatar.png", "no_image.png")) {
            if (!low.contains("pstatic.net/sticker_pack/") && !low.contains("pinimg.com") && !low.contains("redd.it")) {
                return true
            }
        }
        return false
    }

    fun isRealExternalMedia(item: MediaAssetItem): Boolean {
        if (item.sourceKind == "APK") return false
        if (item.sourceKind == "LIVE_CAPTURE") return true
        if (item.id.startsWith("playshot|")) return true
        if (item.sourceKind == "LIVE_BIN") return !isJunkOrAdMediaUrl(item.urlOrEntryPath, item.label)
        if (item.sourceKind == "URL") return !isJunkOrAdMediaUrl(item.urlOrEntryPath, item.label)
        return item.isLiveReal
    }

    fun buildRefererForUrl(url: String): String? {
        val low = url.lowercase()
        return when {
            low.contains("pinimg.com") -> "https://www.pinterest.com/"
            low.contains("pstatic.net") || low.contains("sticker.ly") -> "https://sticker.ly/"
            low.contains("tiktokcdn") || low.contains("byteoversea") -> "https://www.tiktok.com/"
            low.contains("cdninstagram.com") || low.contains("fbcdn.net") -> "https://www.instagram.com/"
            low.contains("pximg.net") -> "https://www.pixiv.net/"
            low.contains("redd.it") -> "https://www.reddit.com/"
            else -> null
        }
    }

    fun harvestRealMediaFromPayload(
        packageName: String,
        appName: String,
        payload: String,
        sourceUrl: String = "",
        contentType: String = "",
        isLive: Boolean = true,
        maxItems: Int = 140
    ): List<MediaAssetItem> {
        if (payload.length < 16) return emptyList()
        val cleaned = payload.replace("\\/", "/")
        val out = ArrayList<MediaAssetItem>(64)
        val seen = HashSet<String>(128)

        fun addMediaUrl(
            rawUrl: String,
            forcedType: String? = null,
            forcedExt: String? = null,
            contextTitle: String = "",
            author: String = "",
            shareUrl: String = "",
            width: Int = 0,
            height: Int = 0
        ) {
            if (out.size >= maxItems) return
            val u = rawUrl.trim().trimEnd('.', ',', ';', ')', '"', '\'', '>', '\\', ']')
            if (!u.startsWith("http://", true) && !u.startsWith("https://", true)) return
            val lbl = u.substringBefore("?").substringAfterLast('/').ifBlank { "media.${forcedExt ?: "webp"}" }
            if (isJunkOrAdMediaUrl(u, lbl)) return
            if (!seen.add(u)) return

            val cls = if (forcedType != null && forcedExt != null) forcedType to forcedExt else MediaSniffer.classify(u) ?: return
            val cdn = PatternEngine.detectCdn(u) ?: detectExtendedCdn(u)
            val animated = cls.first == "GIF" || u.contains("animated", true) || u.contains(".gif", true)
            out.add(
                MediaAssetItem(
                    id = "url|$u",
                    packageName = packageName,
                    appName = appName,
                    label = if (contextTitle.isNotBlank() && lbl.length > 26) "${contextTitle.take(18)}_${lbl.takeLast(12)}" else lbl,
                    mediaType = cls.first,
                    formatExt = cls.second,
                    sourceKind = "URL",
                    urlOrEntryPath = u,
                    isLiveReal = isLive,
                    width = width,
                    height = height,
                    isAnimated = animated,
                    cdnProvider = cdn,
                    contextTitle = contextTitle.take(120),
                    authorOrSource = author.ifBlank { sourceUrl.take(80) }.take(100),
                    shareUrl = shareUrl.take(220)
                )
            )
        }

        // 1) Recursive JSON walker: pairs EACH object's OWN resourceUrlPrefix with its own files/stickers + extracts Pinterest images.orig & videos!
        val trimmed = cleaned.trimStart()
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            try {
                val root: Any = if (trimmed.startsWith("{")) JSONObject(trimmed) else JSONArray(trimmed)
                walkJsonTree(root, 0, "", "", "") { u, ft, fe, title, author, share, w, h ->
                    addMediaUrl(u, ft, fe, title, author, share, w, h)
                }
            } catch (_: Throwable) {
            }
        }

        // 2) HTML / OpenGraph / Pinterest __PWS_DATA__ / srcset / video / audio extraction
        if (contentType.contains("html", true) || trimmed.startsWith("<!doctype", true) || trimmed.startsWith("<html", true) || cleaned.contains("<img", true)) {
            try {
                val doc = Jsoup.parse(cleaned, sourceUrl.ifBlank { "https://localhost/" })
                val pageTitle = doc.title().orEmpty()
                doc.select("meta[property=og:image], meta[property=og:video], meta[name=twitter:image]").forEach { el ->
                    val u = el.attr("content")
                    val isVid = el.attr("property").contains("video", true)
                    if (u.startsWith("http", true)) addMediaUrl(u, if (isVid) "VIDEO" else "IMAGE", if (isVid) "mp4" else "jpg", pageTitle, sourceUrl)
                }
                doc.select("img[src], img[data-src], video[src], video[poster], source[src], audio[src]").forEach { el ->
                    val src = el.absUrl("src").ifBlank { el.absUrl("data-src") }.ifBlank { el.absUrl("poster") }
                    val alt = el.attr("alt").ifBlank { pageTitle }
                    if (src.startsWith("http", true)) addMediaUrl(src, contextTitle = alt, author = sourceUrl)
                    val srcset = el.attr("srcset")
                    if (srcset.isNotBlank()) {
                        val best = srcset.split(",").map { it.trim().substringBefore(" ") }.lastOrNull { it.startsWith("http", true) }
                        if (!best.isNullOrBlank()) addMediaUrl(best, contextTitle = alt, author = sourceUrl)
                    }
                }
                // Extract embedded JSON scripts (Pinterest __PWS_DATA__, Next.js __NEXT_DATA__, JSON-LD)
                doc.select("script[type=application/json], script[type=application/ld+json], script#__PWS_DATA__, script#__NEXT_DATA__").take(8).forEach { sc ->
                    val rawJson = sc.data().trim()
                    if (rawJson.length in 30..450_000 && (rawJson.startsWith("{") || rawJson.startsWith("["))) {
                        try {
                            val obj: Any = if (rawJson.startsWith("{")) JSONObject(rawJson) else JSONArray(rawJson)
                            walkJsonTree(obj, 0, pageTitle, sourceUrl, "") { u, ft, fe, title, author, share, w, h ->
                                addMediaUrl(u, ft, fe, title, author, share, w, h)
                            }
                        } catch (_: Throwable) {}
                    }
                }
            } catch (_: Throwable) {
            }
        }

        // 3) HLS m3u8 playlist URLs
        if (cleaned.contains("#EXTM3U") && sourceUrl.startsWith("http", true)) {
            val baseDir = sourceUrl.substringBeforeLast('/')
            cleaned.lines().forEach { line ->
                val t = line.trim()
                if (t.isNotEmpty() && !t.startsWith("#")) {
                    val abs = if (t.startsWith("http", true)) t else "$baseDir/${t.trimStart('/')}"
                    addMediaUrl(abs, "VIDEO", if (abs.contains(".m3u8", true)) "m3u8" else "ts", "HLS Stream", sourceUrl)
                }
            }
        }

        // 4) Fallback extensionless JSON media keys & direct regex URLs
        for ((u, mt, ext) in MediaSniffer.extractExtensionlessMediaUrlsFromJson(cleaned)) {
            addMediaUrl(u, mt, ext, author = sourceUrl)
        }
        for (m in PatternEngine.ANY_URL_RE.findAll(cleaned)) {
            val u = m.value.trimEnd('.', ',', ';', ')', '"', '\'', '>', '\\', ']')
            if (u.contains("i.pinimg.com/", true) || u.contains("v1.pinimg.com/", true) || u.contains("pstatic.net/sticker_pack/", true) || MediaSniffer.classify(u) != null) {
                addMediaUrl(u, author = sourceUrl)
            }
        }

        return out
    }

    private fun walkJsonTree(
        node: Any?,
        depth: Int,
        inheritedTitle: String,
        inheritedAuthor: String,
        inheritedShare: String,
        emit: (String, String?, String?, String, String, String, Int, Int) -> Unit
    ) {
        if (node == null || depth > 12) return
        when (node) {
            is JSONArray -> {
                val lim = minOf(node.length(), 120)
                for (i in 0 until lim) {
                    walkJsonTree(node.opt(i), depth + 1, inheritedTitle, inheritedAuthor, inheritedShare, emit)
                }
            }
            is JSONObject -> {
                val title = firstNonBlank(node, "name", "title", "grid_title", "description", "seo_alt_text", "alt_text") ?: inheritedTitle
                val author = firstNonBlank(node, "authorName", "author_name", "username", "creator", "full_name") ?: inheritedAuthor
                val packId = firstNonBlank(node, "packId", "pack_id", "identifier", "id")
                val share = when {
                    node.has("resourceUrlPrefix") && !packId.isNullOrBlank() -> "https://sticker.ly/s/$packId"
                    node.has("pinner") && !packId.isNullOrBlank() -> "https://www.pinterest.com/pin/$packId/"
                    else -> firstNonBlank(node, "shareUrl", "share_url", "permalink", "canonical_url") ?: inheritedShare
                }

                // Sticker.ly / CDN prefix + relative filenames inside THIS exact JSON object!
                val localPrefix = PREFIX_KEYS.firstNotNullOfOrNull { k ->
                    node.optString(k, "").takeIf { it.startsWith("http://", true) || it.startsWith("https://", true) }
                }?.trimEnd('/')

                if (!localPrefix.isNullOrBlank()) {
                    for (sfk in SINGLE_FILE_KEYS) {
                        val fn = node.optString(sfk, "").trim()
                        if (fn.length in 3..160 && !fn.startsWith("http", true) && fn.contains('.')) {
                            emit("$localPrefix/${fn.trimStart('/')}", null, null, title, author, share, 0, 0)
                        }
                    }
                    for (fak in FILE_ARRAY_KEYS) {
                        val arr = node.optJSONArray(fak) ?: continue
                        val lim = minOf(arr.length(), 30)
                        for (i in 0 until lim) {
                            val elem = arr.opt(i)
                            if (elem is String && elem.length in 3..160 && elem.contains('.')) {
                                val full = if (elem.startsWith("http", true)) elem else "$localPrefix/${elem.trimStart('/')}"
                                emit(full, null, null, title, author, share, 0, 0)
                            } else if (elem is JSONObject) {
                                val fn = firstNonBlank(elem, "fileName", "file_name", "url", "image", "src")
                                if (!fn.isNullOrBlank()) {
                                    val full = if (fn.startsWith("http", true)) fn else "$localPrefix/${fn.trimStart('/')}"
                                    emit(full, null, null, title, author, share, elem.optInt("width", 0), elem.optInt("height", 0))
                                }
                            }
                        }
                    }
                }

                // Pinterest images.orig / 736x / videos.video_list structure
                val imagesObj = node.optJSONObject("images")
                if (imagesObj != null) {
                    val bestImg = imagesObj.optJSONObject("orig")
                        ?: imagesObj.optJSONObject("736x")
                        ?: imagesObj.optJSONObject("564x")
                        ?: imagesObj.optJSONObject("474x")
                    if (bestImg != null) {
                        val u = bestImg.optString("url", "")
                        if (u.startsWith("http", true)) {
                            emit(u, "IMAGE", u.substringBefore("?").substringAfterLast('.', "jpg"), title, author, share, bestImg.optInt("width", 0), bestImg.optInt("height", 0))
                        }
                    }
                }
                val videosObj = node.optJSONObject("videos")?.optJSONObject("video_list")
                if (videosObj != null) {
                    val keys = videosObj.keys()
                    while (keys.hasNext()) {
                        val vk = keys.next()
                        val vObj = videosObj.optJSONObject(vk) ?: continue
                        val vu = vObj.optString("url", "")
                        if (vu.startsWith("http", true)) {
                            val ext = if (vu.contains(".m3u8", true)) "m3u8" else "mp4"
                            emit(vu, "VIDEO", ext, title, author, share, vObj.optInt("width", 0), vObj.optInt("height", 0))
                        }
                    }
                }

                // Generic object fields
                val keys = node.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    val v = node.opt(k)
                    when (v) {
                        is String -> {
                            if (v.startsWith("http://", true) || v.startsWith("https://", true)) {
                                val cls = MediaSniffer.classify(v)
                                if (cls != null) {
                                    emit(v, cls.first, cls.second, title, author, share, node.optInt("width", 0), node.optInt("height", 0))
                                } else if (k.contains("image", true) || k.contains("video", true) || k.contains("audio", true) || k.contains("gif", true) || k.contains("thumb", true) || k.contains("sticker", true) || k.contains("poster", true) || k.contains("cover", true) || k.contains("avatar", true)) {
                                    val inf = when {
                                        k.contains("video", true) -> "VIDEO" to "mp4"
                                        k.contains("audio", true) -> "AUDIO" to "mp3"
                                        k.contains("gif", true) -> "GIF" to "gif"
                                        else -> "IMAGE" to "webp"
                                    }
                                    emit(v, inf.first, inf.second, title, author, share, node.optInt("width", 0), node.optInt("height", 0))
                                }
                            }
                        }
                        is JSONObject, is JSONArray -> {
                            if (k != "images" && k != "videos") {
                                walkJsonTree(v, depth + 1, title, author, share, emit)
                            }
                        }
                    }
                }
            }
        }
    }

    suspend fun analyzeMediaDeep(item: MediaAssetItem): MediaAssetItem = withContext(Dispatchers.IO) {
        if (item.sourceKind != "URL" && item.sourceKind != "LIVE_BIN") return@withContext item
        val url = item.urlOrEntryPath
        if (!url.startsWith("http://", true) && !url.startsWith("https://", true)) return@withContext item

        try {
            val rb = Request.Builder()
                .url(url)
                .header("User-Agent", "Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Mobile Safari/537.36")
                .header("Accept", "image/avif,image/webp,image/apng,image/*,video/*,audio/*,*/*;q=0.8")
            buildRefererForUrl(url)?.let { rb.header("Referer", it) }

            val isHeavyStream = item.mediaType == "VIDEO" || item.mediaType == "AUDIO"
            if (isHeavyStream) {
                rb.header("Range", "bytes=0-131071")
            }

            client.newCall(rb.build()).execute().use { resp ->
                val code = resp.code
                val finalU = resp.request.url.toString()
                val ct = resp.header("Content-Type").orEmpty().substringBefore(";").trim()
                val cl = resp.header("Content-Length")?.toLongOrNull() ?: 0L
                val contentRangeTotal = resp.header("Content-Range")?.substringAfter("/", "")?.toLongOrNull() ?: 0L
                val serverHdr = resp.header("Server").orEmpty()
                val cacheHdr = resp.header("Cache-Control").orEmpty()
                val cdn = detectExtendedCdn(finalU, resp.header("Via").orEmpty() + " " + serverHdr + " " + resp.header("X-Cache").orEmpty())

                val bytes = try {
                    val raw = resp.body?.bytes() ?: ByteArray(0)
                    if (raw.size > 3 * 1024 * 1024) raw.copyOf(3 * 1024 * 1024) else raw
                } catch (_: Throwable) { ByteArray(0) }

                if (bytes.isNotEmpty() && bytes.size <= 3 * 1024 * 1024 && !isHeavyStream) {
                    RemoteAssetLoader.putLiveBinary(item.id, bytes)
                }

                val sniffed = MediaSniffer.classify(finalU, ct, bytes)
                val realType = sniffed?.first ?: item.mediaType
                val realExt = sniffed?.second ?: item.formatExt

                var w = item.width
                var h = item.height
                if (bytes.size >= 16 && (realType == "IMAGE" || realType == "GIF")) {
                    try {
                        val opts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
                        if (opts.outWidth > 0 && opts.outHeight > 0) {
                            w = opts.outWidth
                            h = opts.outHeight
                        }
                    } catch (_: Throwable) {}
                }

                val isAnim = item.isAnimated || realType == "GIF" || (bytes.size >= 32 && String(bytes, 0, minOf(bytes.size, 64), Charsets.ISO_8859_1).contains("ANIM"))
                val realSize = maxOf(contentRangeTotal, cl, bytes.size.toLong(), item.sizeBytes)
                val hash = if (bytes.isNotEmpty()) sha256Hex(bytes) else item.sha256

                item.copy(
                    mediaType = realType,
                    formatExt = realExt,
                    sizeBytes = realSize,
                    isLiveReal = true,
                    httpStatus = code,
                    finalUrl = finalU,
                    mimeType = ct.ifBlank { MediaSniffer.mimeForExt(realExt) },
                    width = w,
                    height = h,
                    isAnimated = isAnim,
                    cdnProvider = cdn.ifBlank { item.cdnProvider },
                    sha256 = hash,
                    serverHeader = serverHdr,
                    cacheControl = cacheHdr,
                    analyzedDeep = true
                )
            }
        } catch (_: Throwable) {
            item
        }
    }

    suspend fun analyzeBatchDeep(items: List<MediaAssetItem>, maxCount: Int = 20): List<MediaAssetItem> =
        withContext(Dispatchers.IO) {
            val targets = items.filter { (it.sourceKind == "URL" || it.sourceKind == "LIVE_BIN") && !it.analyzedDeep }.take(maxCount)
            if (targets.isEmpty()) return@withContext emptyList()
            val updated = ArrayList<MediaAssetItem>(targets.size)
            for (chunk in targets.chunked(4)) {
                val batchRes = coroutineScope {
                    chunk.map { m -> async(Dispatchers.IO) { analyzeMediaDeep(m) } }.awaitAll()
                }
                updated.addAll(batchRes)
            }
            if (updated.isNotEmpty()) {
                ScopeRepository.upsertMediaAnalyzed(updated)
                ScopeRepository.flushNow()
            }
            updated
        }

    suspend fun probeFirstPartyDomainDeep(
        packageName: String,
        appName: String,
        firstPartyHost: String
    ) = withContext(Dispatchers.IO) {
        val host = firstPartyHost.lowercase().trim()
        if (host.isBlank() || SdkNoiseFilter.isAdOrSdkHost(host)) return@withContext
        val rootDomain = host.split('.').takeLast(2).joinToString(".")
        val urlsToProbe = linkedSetOf(
            "https://$host/",
            "https://$host/robots.txt",
            "https://$host/.well-known/assetlinks.json",
            "https://$host/.well-known/openid-configuration",
            "https://$host/openapi.json",
            "https://$host/swagger.json",
            "https://$rootDomain/"
        )

        for (u in urlsToProbe.take(5)) {
            try {
                val req = Request.Builder()
                    .url(u)
                    .header("User-Agent", "Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 Chrome/128.0.0.0 Mobile Safari/537.36")
                    .get()
                    .build()
                client.newCall(req).execute().use { resp ->
                    val code = resp.code
                    if (code !in 200..399) return@use
                    val ct = resp.header("Content-Type").orEmpty()
                    val body = try { resp.body?.string().orEmpty().take(80_000) } catch (_: Exception) { "" }
                    if (body.length < 15) return@use

                    val rh = LinkedHashMap<String, String>()
                    for (i in 0 until resp.headers.size) rh[resp.headers.name(i)] = resp.headers.value(i)

                    ScopeRepository.addEntry(
                        CaptureEntry(
                            id = 0L,
                            packageName = packageName,
                            appName = appName,
                            kind = "live-probe",
                            method = "GET",
                            url = u,
                            status = code,
                            sourceFile = "DEEP-RECON",
                            respHeaders = rh,
                            respBody = body.take(14000),
                            respContentType = ct,
                            tags = setOf("API", "NET", "LIVE")
                        ),
                        deduplicate = true
                    )

                    val media = harvestRealMediaFromPayload(packageName, appName, body, u, ct, isLive = true, maxItems = 40)
                    if (media.isNotEmpty()) ScopeRepository.addMedia(media)
                }
            } catch (_: Throwable) {
            }
        }
        ScopeRepository.flushNow()
    }

    private fun firstNonBlank(obj: JSONObject, vararg keys: String): String? {
        for (k in keys) {
            val v = obj.optString(k, "").trim()
            if (v.isNotBlank() && v != "null") return v
        }
        return null
    }

    private fun detectExtendedCdn(url: String, headersHint: String = ""): String {
        val low = "$url $headersHint".lowercase()
        return when {
            low.contains("pinimg.com") -> "Pinterest CDN"
            low.contains("pstatic.net") || low.contains("sticker.ly") -> "Sticker.ly / Naver CDN"
            low.contains("redd.it") -> "Reddit CDN"
            low.contains("ytimg.com") || low.contains("googlevideo.com") -> "YouTube / Google CDN"
            low.contains("tiktokcdn") || low.contains("byteoversea") -> "TikTok CDN"
            low.contains("cdninstagram.com") || low.contains("fbcdn.net") -> "Meta CDN"
            low.contains("cloudflare") || low.contains("r2.dev") -> "Cloudflare"
            low.contains("fastly") -> "Fastly"
            low.contains("cloudfront") || low.contains("amazonaws.com") -> "AWS CloudFront/S3"
            low.contains("akamai") -> "Akamai"
            low.contains("bunny") || low.contains("b-cdn.net") -> "BunnyCDN"
            else -> PatternEngine.detectCdn(url) ?: ""
        }
    }

    private fun sha256Hex(data: ByteArray): String {
        return try {
            MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            ""
        }
    }
}
