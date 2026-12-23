package com.xrljosedv.nexusscope.engine

import android.os.Build
import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.model.CaptureEntry
import com.xrljosedv.nexusscope.model.MediaAssetItem
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.brotli.BrotliInterceptor
import org.json.JSONObject
import org.jsoup.Jsoup
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

object RealContentResolver {

    private val client: OkHttpClient = OkHttpClient.Builder()
        .addInterceptor(BrotliInterceptor)
        .connectTimeout(7, TimeUnit.SECONDS)
        .readTimeout(10, TimeUnit.SECONDS)
        .followRedirects(true)
        .build()

    private val recentResolveAt = ConcurrentHashMap<String, Long>()

    private val HANDLE_RE = Regex("""^@?([a-zA-Z0-9_][a-zA-Z0-9_.]{2,31})$""")
    private val STICKER_PACK_LINK_RE = Regex("""https?://sticker\.ly/s/([A-Za-z0-9_-]{4,16})""", RegexOption.IGNORE_CASE)
    private val STICKER_PACK_REL_RE = Regex("""/s/([A-Za-z0-9_-]{5,12})""")

    private val NON_HANDLE_WORDS = setOf(
        "inicio", "buscar", "crear", "perfil", "seguir", "siguiendo", "paquetes", "stickers",
        "cuentas", "tendencias", "creador", "añadir", "cancelar", "compartir", "guardar",
        "explorar", "descargar", "comentarios", "relacionados", "search", "home", "profile",
        "follow", "following", "popular", "trending", "create", "cancel", "share", "save",
        "whatsapp", "sticker", "stickerly", "pinterest", "android", "google", "plus"
    )

    fun extractProbableHandles(texts: List<String>): List<String> {
        val out = LinkedHashSet<String>()
        for (raw in texts) {
            val t = raw.trim()
            if (t.length !in 3..34 || t.contains(" ")) continue
            val m = HANDLE_RE.matchEntire(t) ?: continue
            val h = m.groupValues[1]
            val low = h.lowercase()
            if (low in NON_HANDLE_WORDS) continue
            // Handles typically have underscore, dot, digits, or start with @ or _
            if (t.startsWith("@") || h.contains('_') || h.contains('.') || h.any { it.isDigit() }) {
                out.add(h)
            }
        }
        return out.toList().take(4)
    }

    suspend fun resolveScreenContextReal(
        packageName: String,
        appName: String,
        visibleTexts: List<String>,
        clickedHint: String = ""
    ) = withContext(Dispatchers.IO) {
        val pkgLow = packageName.lowercase()
        val appLow = appName.lowercase()

        // 1) Detect creator handles on screen (e.g. _kcheada_ofc, chris_stickers9)
        val handles = extractProbableHandles(listOf(clickedHint) + visibleTexts)

        if (pkgLow == "com.android.vending" || appLow.contains("play store") || appLow.contains("google play")) {
            val appCand = listOf(clickedHint).plus(visibleTexts).firstOrNull { t ->
                val clean = t.trim()
                clean.length in 3..45 &&
                    clean.lowercase() !in NON_HANDLE_WORDS &&
                    !clean.contains("instalar", true) &&
                    !clean.contains("actualizar", true) &&
                    !clean.contains("desinstalar", true) &&
                    !clean.contains("abrir", true) &&
                    !clean.contains("contiene anuncios", true) &&
                    !clean.contains("compras en", true) &&
                    !clean.contains("reseñas", true) &&
                    !clean.contains("buscar apps", true) &&
                    !clean.matches(Regex("""^[\d.,+\sKMGBkm]+$"""))
            }
            if (!appCand.isNullOrBlank()) {
                resolveGooglePlayInAppSearch(packageName, appName, appCand)
            }
            return@withContext
        }

        if (pkgLow.contains("stickerly") || pkgLow.contains("snowcorp.sticker") || appLow.contains("sticker.ly")) {
            for (handle in handles.take(2)) {
                resolveStickerLyCreator(packageName, appName, handle)
            }
            // Also search by the main visible pack title (e.g. "Besitos Peach") or clicked hint!
            val titleCand = listOf(clickedHint).plus(visibleTexts).firstOrNull { t ->
                val clean = t.trim()
                clean.length in 4..45 &&
                    clean.lowercase() !in NON_HANDLE_WORDS &&
                    !clean.startsWith("Disfruta sin", true) &&
                    !clean.contains("descargas", true) &&
                    !clean.contains("WhatsApp", true) &&
                    !clean.contains("Ver más", true) &&
                    !clean.contains("Stickers relacionados", true) &&
                    !clean.matches(Regex("^\\d+[\\s.,kKmM]*$")) &&
                    !clean.matches(Regex("^\\d+\\s*(años?|meses?|días?|horas?)$", RegexOption.IGNORE_CASE))
            }
            if (!titleCand.isNullOrBlank()) {
                LiveSearchReplayer.replaySearchForApp(packageName, appName, titleCand)
            }
            return@withContext
        }

        if (pkgLow.contains("pinterest") || appLow.contains("pinterest")) {
            for (handle in handles.take(1)) {
                resolveExternalUrlDeep(packageName, appName, "https://www.pinterest.com/$handle/", "PINTEREST-USER:$handle")
            }
            val titleCand = listOf(clickedHint).plus(visibleTexts).firstOrNull { t ->
                val clean = t.trim()
                clean.length in 3..42 && clean.lowercase() !in NON_HANDLE_WORDS && !clean.matches(Regex("^\\d+$"))
            }
            if (!titleCand.isNullOrBlank()) {
                LiveSearchReplayer.replaySearchForApp(packageName, appName, titleCand)
            }
            return@withContext
        }

        // Generic app: resolve any visible URLs directly!
        for (txt in visibleTexts.take(30)) {
            for (m in PatternEngine.ANY_URL_RE.findAll(txt)) {
                val u = m.value.trimEnd('.', ',', ';', ')', '"', '\'', '>', '\\')
                if (!SdkNoiseFilter.isAdOrSdkHost(u)) {
                    resolveExternalUrlDeep(packageName, appName, u, "SCREEN-URL")
                }
            }
        }
    }


    suspend fun resolveGooglePlayInAppSearch(
        ownerPkg: String,
        ownerAppName: String,
        queryTitle: String
    ) = withContext(Dispatchers.IO) {
        val clean = queryTitle.trim()
        if (clean.length < 3) return@withContext
        val key = "play_search|${clean.lowercase()}"
        val now = System.currentTimeMillis()
        if (now - (recentResolveAt[key] ?: 0L) < 35_000L) return@withContext
        recentResolveAt[key] = now

        try {
            val enc = java.net.URLEncoder.encode(clean, "UTF-8")
            val searchUrl = "https://play.google.com/store/search?q=$enc&c=apps&hl=es&gl=US"
            val req = Request.Builder()
                .url(searchUrl)
                .header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36")
                .get()
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use
                val html = resp.body?.string().orEmpty().take(320_000)
                val pkgMatches = Regex("""/store/apps/details\?id=([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+)""").findAll(html)
                    .map { it.groupValues[1] }
                    .distinct()
                    .take(4)
                    .toList()

                if (pkgMatches.isNotEmpty()) {
                    ScopeRepository.pushEspEvent("PLAY", "$clean -> ${pkgMatches.first()}")
                    ScopeRepository.addEntry(
                        CaptureEntry(
                            id = 0L,
                            packageName = ownerPkg,
                            appName = ownerAppName,
                            kind = "live-probe",
                            method = "GET",
                            url = searchUrl,
                            status = resp.code,
                            sourceFile = "PLAY-SEARCH:$clean",
                            respBody = "Paquetes encontrados en Google Play:\n" + pkgMatches.joinToString("\n") { "https://play.google.com/store/apps/details?id=$it" },
                            respContentType = "text/html",
                            tags = setOf("API", "NET", "LIVE", "SEARCH")
                        ),
                        deduplicate = true
                    )
                    // Enrich top 2 real apps found on Play Store with screenshots, developer web, email & privacy!
                    for (foundPkg in pkgMatches.take(2)) {
                        val info = AppExternalOsintEngine.enrichAppFromPlayStoreAndWeb(foundPkg, clean, force = false)
                        if (info != null) {
                            ScopeRepository.putExternalOsint(info.copy(packageName = ownerPkg, appName = ownerAppName))
                        }
                    }
                }
            }
        } catch (_: Throwable) {}
    }

    suspend fun resolveStickerLyCreator(
        packageName: String,
        appName: String,
        username: String
    ) = withContext(Dispatchers.IO) {
        val cleanUser = username.removePrefix("@").trim()
        if (cleanUser.length < 3) return@withContext
        val key = "sly_user|${cleanUser.lowercase()}"
        val now = System.currentTimeMillis()
        if (now - (recentResolveAt[key] ?: 0L) < 25_000L) return@withContext
        recentResolveAt[key] = now

        val profileUrl = "https://sticker.ly/user/$cleanUser"
        val discoveredPackCodes = LinkedHashSet<String>()

        // A) Fetch public web profile https://sticker.ly/user/<handle>
        try {
            val req = Request.Builder()
                .url(profileUrl)
                .header("User-Agent", "Mozilla/5.0 (Linux; Android 14; ${Build.MODEL}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Mobile Safari/537.36")
                .header("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
                .get()
                .build()
            client.newCall(req).execute().use { resp ->
                val html = try { resp.body?.string().orEmpty().take(280_000) } catch (_: Exception) { "" }
                if (resp.isSuccessful && html.length > 200) {
                    ScopeRepository.addEntry(
                        CaptureEntry(
                            id = 0L,
                            packageName = packageName,
                            appName = appName,
                            kind = "live-probe",
                            method = "GET",
                            url = profileUrl,
                            status = resp.code,
                            sourceFile = "CREATOR:$cleanUser",
                            respBody = html.take(12000),
                            respContentType = "text/html",
                            tags = setOf("API", "NET", "LIVE")
                        ),
                        deduplicate = true
                    )
                    ScopeRepository.appendOsintCreatorProfile(packageName, profileUrl)

                    val media = DeepMediaEngine.harvestRealMediaFromPayload(
                        packageName = packageName,
                        appName = appName,
                        payload = html,
                        sourceUrl = profileUrl,
                        contentType = "text/html",
                        isLive = true,
                        maxItems = 80
                    )
                    if (media.isNotEmpty()) ScopeRepository.addMedia(media)

                    for (m in STICKER_PACK_LINK_RE.findAll(html)) discoveredPackCodes.add(m.groupValues[1])
                    for (m in STICKER_PACK_REL_RE.findAll(html)) discoveredPackCodes.add(m.groupValues[1])
                }
            }
        } catch (_: Throwable) {}

        // B) Follow up to 2 real packs of that creator -> extracts EVERY real .webp/.gif sticker URL!
        for (code in discoveredPackCodes.take(2)) {
            resolveExternalUrlDeep(packageName, appName, "https://sticker.ly/s/$code", "PACK:$cleanUser/$code")
        }

        // C) Also query Sticker.ly smartSearch API with the creator handle!
        try {
            val payload = JSONObject().put("keyword", cleanUser).put("size", 20).put("cursor", 0).toString()
            val req = Request.Builder()
                .url("https://api.sticker.ly/v4/stickerPack/smartSearch")
                .header("user-agent", "androidapp.stickerly/3.17.0 (${Build.MODEL}; U; Android ${Build.VERSION.SDK_INT}; es-PE; es;)")
                .header("content-type", "application/json; charset=UTF-8")
                .post(payload.toRequestBody("application/json; charset=utf-8".toMediaTypeOrNull()))
                .build()
            client.newCall(req).execute().use { resp ->
                val body = try { resp.body?.string().orEmpty().take(300_000) } catch (_: Exception) { "" }
                if (body.length > 20) {
                    ScopeRepository.addEntry(
                        CaptureEntry(
                            id = 0L,
                            packageName = packageName,
                            appName = appName,
                            kind = "live-probe",
                            method = "POST",
                            url = "https://api.sticker.ly/v4/stickerPack/smartSearch",
                            status = resp.code,
                            sourceFile = "CREATOR-API:$cleanUser",
                            reqBody = payload,
                            respBody = body.take(14000),
                            respContentType = resp.header("Content-Type").orEmpty(),
                            tags = setOf("API", "NET", "LIVE", "SEARCH")
                        ),
                        deduplicate = false
                    )
                    val media = DeepMediaEngine.harvestRealMediaFromPayload(
                        packageName = packageName,
                        appName = appName,
                        payload = body,
                        sourceUrl = "https://api.sticker.ly/v4/stickerPack/smartSearch",
                        contentType = "application/json",
                        isLive = true,
                        maxItems = 100
                    )
                    if (media.isNotEmpty()) ScopeRepository.addMedia(media)
                }
            }
        } catch (_: Throwable) {}

        ScopeRepository.flushNow()
    }

    suspend fun resolveExternalUrlDeep(
        packageName: String,
        appName: String,
        url: String,
        sourceTag: String = "SHARE-LINK"
    ): Int = withContext(Dispatchers.IO) {
        val cleanUrl = url.trim()
        if (!cleanUrl.startsWith("http://", true) && !cleanUrl.startsWith("https://", true)) return@withContext 0
        if (SdkNoiseFilter.isAdOrSdkHost(cleanUrl)) return@withContext 0

        val key = "url|${cleanUrl.take(160)}"
        val now = System.currentTimeMillis()
        if (now - (recentResolveAt[key] ?: 0L) < 12_000L) return@withContext 0
        recentResolveAt[key] = now

        try {
            val req = Request.Builder()
                .url(cleanUrl)
                .header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36")
                .header("Accept", "text/html,application/xhtml+xml,application/json,*/*;q=0.8")
                .header("Accept-Language", "es-ES,es;q=0.9,en;q=0.8")
                .get()
                .build()

            client.newCall(req).execute().use { resp ->
                val finalUrl = resp.request.url.toString()
                val ct = resp.header("Content-Type").orEmpty()
                val rh = LinkedHashMap<String, String>()
                for (i in 0 until resp.headers.size) rh[resp.headers.name(i)] = resp.headers.value(i)

                // Direct media file link?
                val directCls = MediaSniffer.classify(finalUrl, ct)
                if (directCls != null && !ct.contains("html", true) && !ct.contains("json", true)) {
                    val mItem = DeepMediaEngine.analyzeMediaDeep(
                        MediaAssetItem(
                            id = "url|$finalUrl",
                            packageName = packageName,
                            appName = appName,
                            label = finalUrl.substringBefore("?").substringAfterLast('/').ifBlank { "shared.${directCls.second}" },
                            mediaType = directCls.first,
                            formatExt = directCls.second,
                            sourceKind = "URL",
                            urlOrEntryPath = finalUrl,
                            isLiveReal = true,
                            authorOrSource = sourceTag,
                            shareUrl = cleanUrl
                        )
                    )
                    ScopeRepository.addMedia(listOf(mItem))
                    ScopeRepository.flushNow()
                    return@withContext 1
                }

                val body = try { resp.body?.string().orEmpty().take(360_000) } catch (_: Exception) { "" }
                if (body.length < 20) return@withContext 0

                ScopeRepository.addEntry(
                    CaptureEntry(
                        id = 0L,
                        packageName = packageName,
                        appName = appName,
                        kind = "live-probe",
                        method = "GET",
                        url = finalUrl,
                        status = resp.code,
                        sourceFile = sourceTag,
                        respHeaders = rh,
                        respBody = body.take(16000),
                        respContentType = ct,
                        tags = setOf("API", "NET", "LIVE")
                    ),
                    deduplicate = false
                )

                val media = DeepMediaEngine.harvestRealMediaFromPayload(
                    packageName = packageName,
                    appName = appName,
                    payload = body,
                    sourceUrl = finalUrl,
                    contentType = ct,
                    isLive = true,
                    maxItems = 120
                )
                if (media.isNotEmpty()) {
                    ScopeRepository.addMedia(media)
                    ScopeRepository.flushNow()
                    DeepMediaEngine.analyzeBatchDeep(media, maxCount = 6)
                }
                media.size
            }
        } catch (_: Throwable) {
            0
        }
    }
}
