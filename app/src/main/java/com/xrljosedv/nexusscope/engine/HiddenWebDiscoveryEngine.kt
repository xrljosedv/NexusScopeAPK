package com.xrljosedv.nexusscope.engine

import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.model.CaptureEntry
import com.xrljosedv.nexusscope.model.HiddenWebFinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.brotli.BrotliInterceptor
import org.json.JSONArray
import org.jsoup.Jsoup
import java.net.URLEncoder
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

object HiddenWebDiscoveryEngine {

    private val client: OkHttpClient = OkHttpClient.Builder()
        .addInterceptor(BrotliInterceptor)
        .connectTimeout(7, TimeUnit.SECONDS)
        .readTimeout(10, TimeUnit.SECONDS)
        .followRedirects(true)
        .build()

    private val recentDomainDiscovery = ConcurrentHashMap<String, Long>()

    private val HIDDEN_PROBE_PATHS = listOf(
        "/robots.txt" to "ROBOTS",
        "/sitemap.xml" to "SITEMAP",
        "/sitemap_index.xml" to "SITEMAP",
        "/.well-known/security.txt" to "WELL-KNOWN",
        "/.well-known/assetlinks.json" to "ANDROID-LINKS",
        "/.well-known/apple-app-site-association" to "APP-LINKS",
        "/.well-known/openid-configuration" to "OIDC-AUTH",
        "/manifest.json" to "PWA-MANIFEST",
        "/openapi.json" to "OPENAPI",
        "/swagger.json" to "SWAGGER",
        "/v2/api-docs" to "API-DOCS",
        "/v3/api-docs" to "API-DOCS",
        "/graphql" to "GRAPHQL",
        "/wp-json/wp/v2/posts?per_page=5" to "WP-API",
        "/api" to "API-ROOT",
        "/api/v1" to "API-ROOT"
    )

    private val UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"

    suspend fun discoverHiddenForDomain(
        domainOrUrl: String,
        packageName: String = "web.discovery",
        appName: String = "Webs Ocultas",
        force: Boolean = false
    ): List<HiddenWebFinding> = withContext(Dispatchers.IO) {
        val rawHost = PatternEngine.extractHost(domainOrUrl).lowercase().trim().removePrefix("www.")
        if (rawHost.isBlank() || !rawHost.contains('.') || SdkNoiseFilter.isAdOrSdkHost(rawHost)) {
            return@withContext emptyList()
        }
        val rootDomain = rawHost.split('.').takeLast(2).joinToString(".")
        val now = System.currentTimeMillis()
        if (!force && now - (recentDomainDiscovery[rootDomain] ?: 0L) < 120_000L) {
            return@withContext emptyList()
        }
        recentDomainDiscovery[rootDomain] = now

        val results = ArrayList<HiddenWebFinding>(64)
        val seen = HashSet<String>(128)
        fun addFinding(source: String, cat: String, url: String, title: String = "", status: Int = 0, detail: String = "") {
            val clean = url.trim()
            if (!clean.startsWith("http://", true) && !clean.startsWith("https://", true)) return
            if (SdkNoiseFilter.isAdOrSdkHost(clean)) return
            if (!seen.add(clean)) return
            results.add(
                HiddenWebFinding(
                    id = "hw|$packageName|${clean.hashCode()}",
                    source = source,
                    category = cat,
                    url = clean,
                    title = title.take(120),
                    statusCode = status,
                    detail = detail.take(260),
                    packageName = packageName,
                    appName = appName
                )
            )
        }

        coroutineScope {
            // 1) Certificate Transparency (crt.sh) -> real hidden subdomains (dev, staging, api, admin, beta, cdn)!
            val crtJob = async(Dispatchers.IO) {
                try {
                    val enc = URLEncoder.encode("%.$rootDomain", "UTF-8")
                    val req = Request.Builder()
                        .url("https://crt.sh/?q=$enc&output=json")
                        .header("User-Agent", UA)
                        .header("Accept", "application/json")
                        .get()
                        .build()
                    client.newCall(req).execute().use { resp ->
                        if (!resp.isSuccessful) return@use
                        val body = resp.body?.string().orEmpty().take(240_000)
                        if (!body.trimStart().startsWith("[")) return@use
                        val arr = JSONArray(body)
                        val subs = LinkedHashSet<String>()
                        val lim = minOf(arr.length(), 400)
                        for (i in 0 until lim) {
                            val nameVal = arr.optJSONObject(i)?.optString("name_value").orEmpty()
                            nameVal.lines().forEach { line ->
                                val sub = line.trim().lowercase().removePrefix("*.")
                                if (sub.endsWith(".$rootDomain") && !sub.contains('*') && sub != "www.$rootDomain") {
                                    subs.add(sub)
                                }
                            }
                            if (subs.size >= 45) break
                        }
                        subs.sortedByDescending { s ->
                            when {
                                s.contains("api") || s.contains("graphql") || s.contains("gateway") -> 10
                                s.contains("admin") || s.contains("internal") || s.contains("dev") || s.contains("stag") || s.contains("beta") -> 8
                                s.contains("cdn") || s.contains("media") || s.contains("static") -> 6
                                else -> 2
                            }
                        }.take(35).forEach { sub ->
                            val cat = when {
                                sub.contains("api") || sub.contains("graphql") -> "SUBDOMINIO-API"
                                sub.contains("admin") || sub.contains("dev") || sub.contains("stag") || sub.contains("internal") -> "SUBDOMINIO-OCULTO"
                                sub.contains("cdn") || sub.contains("media") || sub.contains("img") -> "SUBDOMINIO-CDN"
                                else -> "SUBDOMINIO"
                            }
                            synchronized(results) {
                                addFinding("crt.sh", cat, "https://$sub", sub, 200, "Descubierto por Certificate Transparency (no indexado)")
                            }
                        }
                    }
                } catch (_: Throwable) {}
            }

            // 2) Wayback Machine CDX -> real archived/unindexed URLs, API routes, JSON, JS, media!
            val waybackJob = async(Dispatchers.IO) {
                try {
                    val enc = URLEncoder.encode("*.$rootDomain/*", "UTF-8")
                    val url = "https://web.archive.org/cdx/search/cdx?url=$enc&output=json&fl=original,mimetype,statuscode&filter=statuscode:200&collapse=urlkey&limit=65"
                    val req = Request.Builder().url(url).header("User-Agent", UA).get().build()
                    client.newCall(req).execute().use { resp ->
                        if (!resp.isSuccessful) return@use
                        val body = resp.body?.string().orEmpty().take(180_000)
                        if (!body.trimStart().startsWith("[")) return@use
                        val arr = JSONArray(body)
                        for (i in 1 until minOf(arr.length(), 65)) {
                            val row = arr.optJSONArray(i) ?: continue
                            val orig = row.optString(0).trim()
                            val mime = row.optString(1).trim()
                            val st = row.optString(2).toIntOrNull() ?: 200
                            if (!orig.startsWith("http", true)) continue
                            val cat = when {
                                orig.contains("/api/", true) || mime.contains("json", true) -> "WAYBACK-API"
                                orig.endsWith(".js", true) || mime.contains("javascript", true) -> "WAYBACK-JS"
                                MediaSniffer.classify(orig, mime) != null -> "WAYBACK-MEDIA"
                                else -> "WAYBACK-URL"
                            }
                            synchronized(results) {
                                addFinding("WaybackCDX", cat, orig, orig.substringAfter("://").take(80), st, "MIME: $mime")
                            }
                        }
                    }
                } catch (_: Throwable) {}
            }

            // 3) Live hidden paths probe (robots.txt Disallow, sitemap.xml, .well-known, openapi, graphql)
            val pathsJob = async(Dispatchers.IO) {
                for ((path, cat) in HIDDEN_PROBE_PATHS) {
                    val target = "https://$rawHost$path"
                    try {
                        val req = Request.Builder().url(target).header("User-Agent", UA).get().build()
                        client.newCall(req).execute().use { resp ->
                            val code = resp.code
                            if (code !in setOf(200, 201, 301, 302, 401, 403)) return@use
                            val ct = resp.header("Content-Type").orEmpty()
                            val body = if (code in 200..299) try { resp.body?.string().orEmpty().take(65_000) } catch (_: Exception) { "" } else ""
                            // Avoid soft-404 HTML pages for JSON/API paths
                            if (cat in setOf("OPENAPI", "SWAGGER", "API-DOCS", "PWA-MANIFEST", "ANDROID-LINKS", "OIDC-AUTH") && ct.contains("text/html", true)) {
                                return@use
                            }
                            synchronized(results) {
                                addFinding("LiveProbe", cat, target, "$cat ($code)", code, "Content-Type: ${ct.substringBefore(';')}")
                            }
                            if (body.length > 15) {
                                if (path == "/robots.txt") {
                                    Regex("""(?:Disallow|Allow|Sitemap):\s*(\S+)""", RegexOption.IGNORE_CASE).findAll(body).take(40).forEach { m ->
                                        val entry = m.groupValues[1].trim()
                                        if (entry.length >= 2 && entry != "/") {
                                            val abs = if (entry.startsWith("http", true)) entry else "https://$rawHost/${entry.trimStart('/')}"
                                            synchronized(results) {
                                                addFinding("robots.txt", "OCULTA-ROBOTS", abs, "Ruta en robots.txt: $entry", 200, m.value)
                                            }
                                        }
                                    }
                                } else if (path.contains("sitemap")) {
                                    Regex("""<loc>\s*(https?://[^<\s]+)\s*</loc>""", RegexOption.IGNORE_CASE).findAll(body).take(40).forEach { m ->
                                        synchronized(results) {
                                            addFinding("sitemap.xml", "SITEMAP-URL", m.groupValues[1], m.groupValues[1].substringAfter("://").take(80), 200, "En sitemap.xml")
                                        }
                                    }
                                } else {
                                    val creds = RealTokenApiKeyEngine.scanText(body, packageName, appName, "HIDDEN_WEB", target)
                                    if (creds.isNotEmpty()) ScopeRepository.addRealCredentials(creds)
                                    val media = DeepMediaEngine.harvestRealMediaFromPayload(packageName, appName, body, target, ct, isLive = true, maxItems = 30)
                                    if (media.isNotEmpty()) ScopeRepository.addMedia(media)
                                }
                            }
                        }
                    } catch (_: Throwable) {}
                }
            }

            awaitAll(crtJob, waybackJob, pathsJob)
        }

        if (results.isNotEmpty()) {
            ScopeRepository.addHiddenWebFindings(results)
            val entries = results.take(50).map { f ->
                CaptureEntry(
                    id = 0L,
                    packageName = packageName,
                    appName = appName,
                    kind = "live-probe",
                    method = "GET",
                    url = f.url,
                    status = f.statusCode,
                    sourceFile = "${f.source}:${f.category}",
                    respBody = "${f.title}\n${f.detail}",
                    tags = setOf("NET", "LIVE", if (f.category.contains("API") || f.category.contains("GRAPHQL") || f.category.contains("OPENAPI")) "API" else "NET")
                )
            }
            ScopeRepository.addBatch(entries)
            ScopeRepository.flushNow()
        }
        results
    }

    suspend fun searchHiddenWebsByKeyword(
        keyword: String,
        packageName: String = "web.search",
        appName: String = "Webs Ocultas"
    ): List<HiddenWebFinding> = withContext(Dispatchers.IO) {
        val q = keyword.trim()
        if (q.length < 2) return@withContext emptyList()
        val enc = try { URLEncoder.encode(q, "UTF-8") } catch (_: Exception) { q }
        val out = ArrayList<HiddenWebFinding>(64)
        val seen = HashSet<String>(128)

        fun push(src: String, cat: String, url: String, title: String, detail: String = "") {
            val u = url.trim()
            if (!u.startsWith("http://", true) && !u.startsWith("https://", true)) return
            if (SdkNoiseFilter.isAdOrSdkHost(u) || !seen.add(u)) return
            out.add(
                HiddenWebFinding(
                    id = "hws|${u.hashCode()}",
                    source = src,
                    category = cat,
                    url = u,
                    title = title.take(120),
                    statusCode = 200,
                    detail = detail.take(240),
                    packageName = packageName,
                    appName = appName
                )
            )
        }

        coroutineScope {
            // 1) DuckDuckGo HTML (alternative search index beyond Google!)
            val ddgJob = async(Dispatchers.IO) {
                try {
                    val req = Request.Builder()
                        .url("https://html.duckduckgo.com/html/?q=$enc")
                        .header("User-Agent", UA)
                        .header("Accept-Language", "es-ES,es;q=0.9,en;q=0.8")
                        .get()
                        .build()
                    client.newCall(req).execute().use { resp ->
                        if (!resp.isSuccessful) return@use
                        val html = resp.body?.string().orEmpty().take(180_000)
                        val doc = Jsoup.parse(html, "https://html.duckduckgo.com/")
                        doc.select("a.result__a").take(22).forEach { a ->
                            var href = a.attr("href")
                            if (href.contains("uddg=")) {
                                val rawU = href.substringAfter("uddg=").substringBefore("&")
                                href = try { java.net.URLDecoder.decode(rawU, "UTF-8") } catch (_: Exception) { href }
                            } else if (href.startsWith("//")) {
                                href = "https:$href"
                            }
                            val title = a.text().trim()
                            synchronized(out) { push("DuckDuckGo", "WEB-ALT", href, title, "Índice alternativo no filtrado") }
                        }
                    }
                } catch (_: Throwable) {}
            }

            // 2) GitHub Repositories API (uncovers real open-source APIs, endpoints, scrapers & mirror domains!)
            val ghJob = async(Dispatchers.IO) {
                try {
                    val req = Request.Builder()
                        .url("https://api.github.com/search/repositories?q=$enc&sort=stars&per_page=10")
                        .header("User-Agent", "NexusScopePro-Android")
                        .header("Accept", "application/vnd.github+json")
                        .get()
                        .build()
                    client.newCall(req).execute().use { resp ->
                        if (!resp.isSuccessful) return@use
                        val body = resp.body?.string().orEmpty().take(120_000)
                        val items = org.json.JSONObject(body).optJSONArray("items") ?: return@use
                        for (i in 0 until items.length()) {
                            val it = items.optJSONObject(i) ?: continue
                            val htmlUrl = it.optString("html_url")
                            val home = it.optString("homepage")
                            val fullName = it.optString("full_name")
                            val desc = it.optString("description")
                            synchronized(out) {
                                push("GitHub", "REPO/API", htmlUrl, fullName, desc)
                                if (home.startsWith("http", true)) push("GitHub-Home", "WEB-OCULTA", home, "$fullName (Web)", desc)
                            }
                        }
                    }
                } catch (_: Throwable) {}
            }

            // 3) Archive.org Search (uncovers archived/hidden documents, media, APKs & web snapshots)
            val archJob = async(Dispatchers.IO) {
                try {
                    val req = Request.Builder()
                        .url("https://archive.org/advancedsearch.php?q=$enc&fl[]=identifier,title,mediatype&rows=12&output=json")
                        .header("User-Agent", UA)
                        .get()
                        .build()
                    client.newCall(req).execute().use { resp ->
                        if (!resp.isSuccessful) return@use
                        val body = resp.body?.string().orEmpty().take(90_000)
                        val docs = org.json.JSONObject(body).optJSONObject("response")?.optJSONArray("docs") ?: return@use
                        for (i in 0 until docs.length()) {
                            val d = docs.optJSONObject(i) ?: continue
                            val id = d.optString("identifier")
                            val title = d.optString("title", id)
                            val mt = d.optString("mediatype", "archive")
                            if (id.isNotBlank()) {
                                synchronized(out) {
                                    push("Archive.org", "ARCHIVO-$mt", "https://archive.org/details/$id", title, "Tipo: $mt")
                                }
                            }
                        }
                    }
                } catch (_: Throwable) {}
            }

            awaitAll(ddgJob, ghJob, archJob)
        }

        if (out.isNotEmpty()) {
            ScopeRepository.addHiddenWebFindings(out)
            ScopeRepository.flushNow()
        }
        out
    }
}
