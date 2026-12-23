package com.xrljosedv.nexusscope.engine

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.util.Base64
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.value.ArrayEncodedValue
import com.android.tools.smali.dexlib2.iface.value.StringEncodedValue
import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.model.ArscResourceEntry
import com.xrljosedv.nexusscope.model.CaptureEntry
import com.xrljosedv.nexusscope.model.CryptoSslFinding
import com.xrljosedv.nexusscope.model.DecodedStringFinding
import com.xrljosedv.nexusscope.model.DexConstantFinding
import com.xrljosedv.nexusscope.model.FirstPartyApiEndpoint
import com.xrljosedv.nexusscope.model.HeaderFinding
import com.xrljosedv.nexusscope.model.ManifestMetaEntry
import com.xrljosedv.nexusscope.model.MtlsMethodTrace
import com.xrljosedv.nexusscope.model.RealCredentialFinding
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.brotli.BrotliInterceptor
import java.io.BufferedInputStream
import java.io.File
import java.io.InputStream
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.zip.ZipFile

data class AggressiveExtractSummary(
    val dexScanned: Int,
    val nativeScanned: Int,
    val secretsFound: Int,
    val endpointsFound: Int,
    val webOrigins: List<String>
)

object AggressiveDexAndNativeExtractor {

    private data class DiscoveredRoute(
        val method: String,
        val path: String,
        val headers: List<String>,
        val bodyKeys: List<String>,
        val queryKeys: List<String>,
        val className: String,
        val methodName: String,
        val sourceDex: String
    )

    private val probeClient: OkHttpClient = OkHttpClient.Builder()
        .addInterceptor(BrotliInterceptor)
        .connectTimeout(4, TimeUnit.SECONDS)
        .readTimeout(5, TimeUnit.SECONDS)
        .writeTimeout(4, TimeUnit.SECONDS)
        .followRedirects(true)
        .build()

    private val pkgRoutesCache = ConcurrentHashMap<String, MutableList<DiscoveredRoute>>()
    private val pkgCombinedHosts = ConcurrentHashMap<String, MutableSet<String>>()

    private val URL_RE = Regex("""https?://[a-zA-Z0-9._-]+(?::\d+)?(?:/[^\s"'<>\\`{}|\^]*)?""")
    private val WS_RE = Regex("""wss?://[a-zA-Z0-9._-]+(?::\d+)?(?:/[^\s"'<>\\`{}|\^]*)?""")
    private val API_ROUTE_RE = Regex(
        """^/?(?:api|v[0-9]+|graphql|gql|auth|oauth|chat|chatbot|ai|llm|search|smartsearch|suggest|completions|generate|upload|user|users|account|session|stream|config|mobile|app|bot|feed|home|discover|query|recommend|trending|media|video|image|tts|voice|translate|download|pack|sticker|ask|answer|message|messages|conversation|thread|threads|completion)[a-zA-Z0-9_./:{}-]{1,140}$""",
        RegexOption.IGNORE_CASE
    )
    private val ASSET_ROUTE_RE = Regex(
        """["'](/(?:api|v[0-9]+|graphql|auth|chat|chatbot|ai|search|stream|generate|config|mobile|bot|query|message|thread)[a-zA-Z0-9_./:{}-]{1,120})["']""",
        RegexOption.IGNORE_CASE
    )
    private val ASSET_KV_RE = Regex(
        """["']?([a-zA-Z0-9_.-]*(?:app[_-]?key|api[_-]?key|secret|hmac|client[_-]?secret|access[_-]?token|auth[_-]?token|base[_-]?url|api[_-]?url)[a-zA-Z0-9_.-]*)["']?\s*[:=]\s*["']([^"'\r\n]{8,220})["']""",
        RegexOption.IGNORE_CASE
    )
    private val PIN_RE = Regex("""sha(?:256|1)/[A-Za-z0-9+/=]{20,}""")
    private val HEADER_KEY_RE = Regex(
        """^(?:X-[A-Za-z0-9-]{2,40}|Authorization|Api-Key|App-Key|Client-Key|User-Agent|Sign|Signature|Timestamp|Nonce|Token)$""",
        RegexOption.IGNORE_CASE
    )
    private val SECRET_NAME_RE = Regex(
        """(?:app[_-]?key|api[_-]?key|secret|hmac|sign(?:ing)?[_-]?key|private[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|aes[_-]?key|master[_-]?key|prod[_-]?key|encrypt[_-]?key|salt)""",
        RegexOption.IGNORE_CASE
    )
    private val HEX_KEY_RE = Regex("""^[a-fA-F0-9]{32,128}(?:-[a-zA-Z0-9]{2,16})?$""")
    private val B64_RE = Regex("""^[A-Za-z0-9+/]{24,240}={0,2}$""")
    private val SEGMENT_WORD_RE = Regex("""^[a-zA-Z][a-zA-Z0-9_-]{1,28}$""")

    private val SKIP_PKGS = listOf(
        "Landroidx/", "Landroid/support/", "Lkotlin/", "Lkotlinx/",
        "Lcom/google/android/material/", "Lcom/google/protobuf/",
        "Lorg/bouncycastle/", "Lio/netty/", "Lcom/facebook/",
        "Lcom/google/android/gms/", "Lcom/google/firebase/",
        "Lcom/appsflyer/", "Lcom/bytedance/", "Lcom/applovin/",
        "Lcom/unity3d/", "Lorg/apache/", "Ljavax/"
    )

    private val NOISE_PREFIXES = listOf(
        "http://schemas.", "https://schemas.", "http://purl.", "http://openoffice.org",
        "http://docs.oasis-open.org", "http://www.w3.org", "https://www.w3.org",
        "http://www.gnu.org", "https://developer.mozilla.org", "https://searchfox.org",
        "http://sheetjs.openxmlformats.org", "http://scripts.sil.org", "https://github.com/googlefonts",
        "http://ns.adobe.com", "https://www.apache.org"
    )

    private val RETROFIT_ANN = mapOf(
        "Lretrofit2/http/GET;" to "GET",
        "Lretrofit2/http/POST;" to "POST",
        "Lretrofit2/http/PUT;" to "PUT",
        "Lretrofit2/http/DELETE;" to "DELETE",
        "Lretrofit2/http/PATCH;" to "PATCH",
        "Lretrofit2/http/HEAD;" to "HEAD",
        "Lretrofit2/http/HTTP;" to "HTTP"
    )

    private val TEXT_ASSET_EXTS = setOf("js", "mjs", "json", "html", "htm", "properties", "env", "cfg", "ini", "xml", "txt", "bundle")

    fun extractAndFeedRepository(context: Context, packageName: String, appName: String): AggressiveExtractSummary {
        val pm = context.packageManager
        val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(PackageManager.GET_META_DATA.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getApplicationInfo(packageName, PackageManager.GET_META_DATA)
        }
        val apkFiles = LinkedHashSet<File>().apply {
            info.publicSourceDir?.let { add(File(it)) }
            info.sourceDir?.let { add(File(it)) }
            info.splitPublicSourceDirs?.forEach { add(File(it)) }
            info.splitSourceDirs?.forEach { add(File(it)) }
        }.filter { it.exists() && it.canRead() }

        return extractFromApkFiles(packageName, appName, apkFiles)
    }

    fun combineLiveHostWithRelativeRoutes(packageName: String, appName: String, liveHost: String) {
        val routes = pkgRoutesCache[packageName] ?: return
        if (routes.isEmpty()) return
        val cleanHost = liveHost.trim().lowercase()
        if (!cleanHost.contains('.') || SdkNoiseFilter.isAdOrSdkHost(cleanHost)) return

        val hostSet = pkgCombinedHosts.computeIfAbsent(packageName) { ConcurrentHashMap.newKeySet() }
        if (!hostSet.add(cleanHost)) return

        val base = "https://$cleanHost"
        val entriesOut = ArrayList<CaptureEntry>()
        val fpOut = ArrayList<FirstPartyApiEndpoint>()
        val probeTargets = ArrayList<Triple<String, String, String>>()

        for (r in routes.take(60)) {
            val normPath = if (r.path.startsWith("/")) r.path else "/${r.path}"
            val qSuffix = if (r.queryKeys.isNotEmpty() && !normPath.contains("?")) {
                "?" + r.queryKeys.take(6).joinToString("&") { "$it=" }
            } else ""
            val fullUrl = "$base$normPath$qSuffix"
            val bodyHint = if (r.bodyKeys.isNotEmpty() && r.method in setOf("POST", "PUT", "PATCH")) {
                "{\n" + r.bodyKeys.take(10).joinToString(",\n") { "  \"$it\": \"\"" } + "\n}"
            } else ""

            fpOut.add(
                FirstPartyApiEndpoint(
                    packageName = packageName,
                    appName = appName,
                    host = cleanHost,
                    path = normPath,
                    fullUrl = fullUrl,
                    method = r.method,
                    className = r.className,
                    methodName = r.methodName,
                    headers = r.headers,
                    bodyKeys = r.bodyKeys,
                    sourceDex = r.sourceDex
                )
            )
            entriesOut.add(
                PatternEngine.classifyEntry(
                    CaptureEntry(
                        id = 0L,
                        packageName = packageName,
                        appName = appName,
                        kind = "dex-live-combined",
                        method = r.method,
                        url = fullUrl,
                        host = cleanHost,
                        sourceFile = "LIVE+DEX:${r.sourceDex}",
                        reqBody = bodyHint,
                        tags = setOf("API", "DEX", "LIVE")
                    )
                )
            )
            if (probeTargets.size < 10 && !fullUrl.contains("{") && !fullUrl.contains("%s")) {
                probeTargets.add(Triple(r.method, fullUrl, bodyHint))
            }
        }
        if (fpOut.isNotEmpty()) ScopeRepository.addFirstPartyEndpoints(fpOut)
        if (entriesOut.isNotEmpty()) ScopeRepository.addBatch(entriesOut)

        // Lightweight verification probe on top discovered routes for this live host (only records non-404 hits!)
        if (ScopeRepository.liveProbeEnabled.get() && probeTargets.isNotEmpty()) {
            verifyRoutesQuickly(packageName, appName, probeTargets)
        }
    }

    private fun verifyRoutesQuickly(
        packageName: String,
        appName: String,
        targets: List<Triple<String, String, String>>
    ) {
        val hdrs = linkedMapOf(
            "Accept" to "application/json, text/plain, */*",
            "Accept-Language" to "es-ES,es;q=0.9,en;q=0.8"
        )
        ScopeRepository.headers.value.filter { it.packageName == packageName }.forEach { h ->
            val k = h.name.trim()
            if (k.isNotBlank() && h.value.isNotBlank() && !h.value.startsWith("(") &&
                k.lowercase() !in setOf("host", "content-length", "accept-encoding")
            ) {
                hdrs[k] = h.value
            }
        }

        for ((method, url, bodyStr) in targets.take(8)) {
            runCatching {
                val rb = Request.Builder().url(url)
                hdrs.forEach { (k, v) -> rb.header(k, v) }
                if (method.equals("POST", true) || method.equals("PUT", true) || method.equals("PATCH", true)) {
                    val payload = bodyStr.ifBlank { "{}" }
                    rb.method(method.uppercase(), payload.toRequestBody("application/json; charset=utf-8".toMediaTypeOrNull()))
                } else {
                    rb.get()
                }
                probeClient.newCall(rb.build()).execute().use { resp ->
                    val code = resp.code
                    // Record real endpoints (200..299, 400, 401, 403, 405, 422) — skip 404/502 noise!
                    if (code in 200..299 || code in setOf(400, 401, 403, 405, 422)) {
                        val respBody = resp.body?.string().orEmpty().take(8000)
                        val respHdrs = LinkedHashMap<String, String>()
                        for (i in 0 until resp.headers.size) {
                            respHdrs[resp.headers.name(i)] = resp.headers.value(i)
                        }
                        val ct = resp.header("Content-Type").orEmpty()
                        ScopeRepository.addEntry(
                            PatternEngine.classifyEntry(
                                CaptureEntry(
                                    id = 0L,
                                    packageName = packageName,
                                    appName = appName,
                                    kind = "live-probe",
                                    method = method.uppercase(),
                                    url = url,
                                    host = PatternEngine.extractHost(url),
                                    status = code,
                                    sourceFile = "VERIFIED-API",
                                    reqHeaders = hdrs,
                                    reqBody = bodyStr,
                                    respHeaders = respHdrs,
                                    respBody = respBody,
                                    respContentType = ct,
                                    tags = setOf("API", "LIVE", "NET")
                                )
                            ),
                            deduplicate = false
                        )
                    }
                }
            }
        }
    }

    fun extractFromApkFiles(packageName: String, appName: String, apkFiles: List<File>): AggressiveExtractSummary {
        val entriesOut = ArrayList<CaptureEntry>()
        val credsOut = ArrayList<RealCredentialFinding>()
        val constantsOut = ArrayList<DexConstantFinding>()
        val headersOut = ArrayList<HeaderFinding>()
        val manifestOut = ArrayList<ManifestMetaEntry>()
        val arscOut = ArrayList<ArscResourceEntry>()
        val cryptoOut = ArrayList<CryptoSslFinding>()
        val decodedOut = ArrayList<DecodedStringFinding>()
        val firstPartyOut = ArrayList<FirstPartyApiEndpoint>()
        val cryptoTracesOut = ArrayList<MtlsMethodTrace>()
        val discoveredBaseOrigins = LinkedHashSet<String>()
        val discoveredRoutes = ArrayList<DiscoveredRoute>()
        val webOrigins = LinkedHashSet<String>()
        val seenUrls = HashSet<String>()
        val seenCreds = HashSet<String>()
        val seenRoutes = HashSet<String>()

        var dexScanned = 0
        var nativeScanned = 0
        var assetsScanned = 0

        // Seed base origins from any live VPN/DNS hosts already observed for this package
        ScopeRepository.entries.value
            .asSequence()
            .filter { it.packageName == packageName && it.host.contains('.') && !SdkNoiseFilter.isAdOrSdkHost(it.host) }
            .map { it.host.lowercase() }
            .distinct()
            .take(12)
            .forEach { h ->
                if (h.contains("api") || h.contains("chat") || h.contains("ai") || h.startsWith("m.") || h.contains("search")) {
                    discoveredBaseOrigins.add("https://$h")
                }
            }

        fun addRealCred(category: String, provider: String, name: String, value: String, whereFound: String, sourceFile: String, confidence: Int, contextSnippet: String = "") {
            val key = "$name:$value"
            if (!seenCreds.add(key)) return
            val ent = RealTokenApiKeyEngine.shannonEntropy(value)
            val env = RealTokenApiKeyEngine.classifyEnvironment(value, sourceFile, isPublic = false)
            credsOut.add(
                RealCredentialFinding(
                    id = "agg|$packageName|${key.hashCode()}",
                    packageName = packageName,
                    appName = appName,
                    category = category,
                    provider = provider,
                    name = name,
                    value = value,
                    confidence = confidence,
                    entropy = ent,
                    environment = env,
                    severity = if (confidence >= 90) "critical" else "high",
                    whereFound = whereFound,
                    sourceFile = sourceFile,
                    context = contextSnippet.take(240)
                )
            )
        }

        fun registerRoute(route: DiscoveredRoute) {
            if (discoveredRoutes.size >= 240) return
            val cleanPath = route.path.trim()
            if (cleanPath.length < 3 || cleanPath.contains(' ')) return
            val rKey = "${route.method}:${cleanPath.trimStart('/')}"
            if (seenRoutes.add(rKey)) {
                discoveredRoutes.add(route.copy(path = cleanPath))
            }
        }

        fun tryDecodeBase64Token(raw: String, source: String) {
            if (decodedOut.size >= 40 || !B64_RE.matches(raw)) return
            runCatching {
                val decoded = String(Base64.decode(raw, Base64.DEFAULT), Charsets.UTF_8).trim()
                if (decoded.length in 8..320 && decoded.all { it.code in 9..126 }) {
                    if (decoded.contains("http://", true) || decoded.contains("https://", true) ||
                        decoded.startsWith("/") || decoded.contains("api", true) ||
                        decoded.contains("key", true) || decoded.contains("secret", true)
                    ) {
                        decodedOut.add(DecodedStringFinding(packageName, appName, "base64-dex", raw.take(60), decoded.take(300), source))
                        collectUrls(decoded, packageName, appName, "B64:$source", entriesOut, discoveredBaseOrigins, webOrigins, seenUrls)
                        if (API_ROUTE_RE.matches(decoded)) {
                            registerRoute(DiscoveredRoute("POST", decoded, emptyList(), emptyList(), emptyList(), "Base64", "decoded", source))
                        } else if (isPlausibleAppKey(decoded)) {
                            addRealCred("DECODED_KEY", "Base64DEX", "b64_key", decoded, "DEX_B64", source, 86)
                        }
                    }
                }
            }
        }

        for (apk in apkFiles) {
            runCatching {
                ZipFile(apk).use { zip ->
                    // 1) Pure Kotlin binary resources.arsc + AndroidManifest.xml parsing (zero third-party conflicts!)
                    var arscMap: Map<Int, String> = emptyMap()
                    zip.getEntry("resources.arsc")?.let { arscZe ->
                        if (arscZe.size in 16..(20L * 1024 * 1024)) {
                            runCatching {
                                val bytes = zip.getInputStream(arscZe).use { it.readBytes() }
                                val res = BinaryResourceExtractor.parseResourcesArsc(bytes, packageName, appName)
                                arscMap = res.idToString
                                arscOut.addAll(res.entries)
                                credsOut.addAll(RealTokenApiKeyEngine.extractFromArscResources(res.entries, packageName, appName))
                                res.entries.forEach { re ->
                                    collectUrls(re.value, packageName, appName, "ARSC:${re.name}", entriesOut, discoveredBaseOrigins, webOrigins, seenUrls)
                                    if (SECRET_NAME_RE.containsMatchIn(re.name) && isPlausibleAppKey(re.value)) {
                                        addRealCred("ARSC_KEY", "resources.arsc", re.name, re.value, "ARSC", apk.name, 94)
                                    }
                                }
                            }
                        }
                    }

                    zip.getEntry("AndroidManifest.xml")?.let { mfZe ->
                        if (mfZe.size in 16..(4L * 1024 * 1024)) {
                            runCatching {
                                val bytes = zip.getInputStream(mfZe).use { it.readBytes() }
                                val mf = BinaryResourceExtractor.parseBinaryManifest(bytes, arscMap, packageName, appName)
                                manifestOut.addAll(mf.metaEntries)
                                credsOut.addAll(RealTokenApiKeyEngine.extractFromManifestMeta(mf.metaEntries, packageName, appName))
                                mf.metaEntries.forEach { me ->
                                    if (SECRET_NAME_RE.containsMatchIn(me.name) || me.value.startsWith("AIza")) {
                                        addRealCred("API_KEY", "Manifest", me.name, me.value, "ANDROID_MANIFEST", apk.name, 95)
                                    }
                                    collectUrls(me.value, packageName, appName, "MANIFEST:${me.name}", entriesOut, discoveredBaseOrigins, webOrigins, seenUrls)
                                }
                            }
                        }
                    }

                    // 2) Walk DEX, non-Lottie text assets, and native .so / Flutter libapp.so
                    val allEntries = zip.entries()
                    while (allEntries.hasMoreElements()) {
                        val ze = allEntries.nextElement()
                        if (ze.isDirectory) continue
                        val name = ze.name
                        val ext = name.substringAfterLast('.', "").lowercase()

                        if (name.endsWith(".dex") && dexScanned < 28) {
                            dexScanned++
                            runCatching {
                                val dex = zip.getInputStream(ze).use { raw ->
                                    DexBackedDexFile.fromInputStream(Opcodes.getDefault(), BufferedInputStream(raw, 32 * 1024))
                                }
                                for (cls in dex.classes) {
                                    if (SKIP_PKGS.any { cls.type.startsWith(it) }) continue
                                    if (SdkNoiseFilter.isThirdPartyClassDescriptor(cls.type)) continue

                                    val classBodyKeys = LinkedHashSet<String>()
                                    for (field in cls.fields) {
                                        for (fAnn in field.annotations) {
                                            if (fAnn.type.contains("SerializedName") || fAnn.type.contains("Json;")) {
                                                fAnn.elements.forEach { el ->
                                                    val v = (el.value as? StringEncodedValue)?.value?.trim()
                                                    if (!v.isNullOrBlank() && v.length in 2..40) classBodyKeys.add(v)
                                                }
                                            }
                                        }
                                        val sv = (field.initialValue as? StringEncodedValue)?.value?.trim() ?: continue
                                        if (sv.length !in 4..420) continue
                                        if (SECRET_NAME_RE.containsMatchIn(field.name) && isPlausibleAppKey(sv)) {
                                            constantsOut.add(DexConstantFinding(packageName, appName, cls.type, field.name, sv, name))
                                            addRealCred("APP_KEY", "DEX Field", field.name, sv, "DEX_FIELD", "$name:${cls.type}", 93)
                                        }
                                        collectUrls(sv, packageName, appName, "DEX-FIELD:$name", entriesOut, discoveredBaseOrigins, webOrigins, seenUrls)
                                        tryDecodeBase64Token(sv, "$name:${cls.type}")
                                        if (HEADER_KEY_RE.matches(sv)) {
                                            headersOut.add(HeaderFinding(packageName, appName, sv.lowercase(), "(DEX header)", name, cls.type))
                                        }
                                    }

                                    for (method in cls.methods) {
                                        var rMethod: String? = null
                                        var rPath: String? = null
                                        val mHeaders = LinkedHashMap<String, String>()
                                        val mQueryKeys = LinkedHashSet<String>()
                                        val mFieldKeys = LinkedHashSet<String>()

                                        for (ann in method.annotations) {
                                            val httpM = RETROFIT_ANN[ann.type]
                                            if (httpM != null) {
                                                rMethod = httpM
                                                ann.elements.forEach { el ->
                                                    if ((el.name == "value" || el.name == "path") && el.value is StringEncodedValue) {
                                                        rPath = (el.value as StringEncodedValue).value
                                                    }
                                                    if (el.name == "method" && el.value is StringEncodedValue) {
                                                        rMethod = (el.value as StringEncodedValue).value.uppercase()
                                                    }
                                                }
                                            } else if (ann.type == "Lretrofit2/http/Headers;") {
                                                ann.elements.forEach { el ->
                                                    (el.value as? ArrayEncodedValue)?.value?.forEach { item ->
                                                        val rawH = (item as? StringEncodedValue)?.value ?: return@forEach
                                                        val idx = rawH.indexOf(':')
                                                        if (idx > 0) {
                                                            val hk = rawH.substring(0, idx).trim()
                                                            val hv = rawH.substring(idx + 1).trim()
                                                            mHeaders[hk.lowercase()] = hv
                                                            headersOut.add(HeaderFinding(packageName, appName, hk.lowercase(), hv, "Retrofit:$name", rPath.orEmpty()))
                                                        }
                                                    }
                                                }
                                            }
                                        }

                                        for (param in method.parameters) {
                                            for (pAnn in param.annotations) {
                                                val pVal = pAnn.elements.firstOrNull { it.name == "value" }?.value as? StringEncodedValue
                                                val keyName = pVal?.value?.trim().orEmpty()
                                                if (keyName.isBlank()) continue
                                                when {
                                                    pAnn.type.endsWith("/Query;") -> mQueryKeys.add(keyName)
                                                    pAnn.type.endsWith("/Field;") || pAnn.type.endsWith("/Part;") -> mFieldKeys.add(keyName)
                                                    pAnn.type.endsWith("/Header;") -> {
                                                        mHeaders.putIfAbsent(keyName.lowercase(), "(param)")
                                                        headersOut.add(HeaderFinding(packageName, appName, keyName.lowercase(), "(Retrofit @Header)", "Retrofit:$name", rPath.orEmpty()))
                                                    }
                                                }
                                            }
                                        }

                                        if (rMethod != null && !rPath.isNullOrBlank()) {
                                            val p = rPath!!.trim()
                                            val bodyKeys = (mFieldKeys + classBodyKeys).toList().take(12)
                                            if (p.startsWith("http://", true) || p.startsWith("https://", true)) {
                                                val host = PatternEngine.extractHost(p)
                                                if (seenUrls.add("RETRO:$rMethod:$p")) {
                                                    entriesOut.add(
                                                        PatternEngine.classifyEntry(
                                                            CaptureEntry(
                                                                id = 0L,
                                                                packageName = packageName,
                                                                appName = appName,
                                                                kind = "dex-retrofit",
                                                                method = rMethod!!,
                                                                url = p,
                                                                host = host,
                                                                sourceFile = "DEXLIB2:$name:${cls.type}",
                                                                reqHeaders = mHeaders,
                                                                tags = setOf("API", "DEX")
                                                            )
                                                        )
                                                    )
                                                    firstPartyOut.add(
                                                        FirstPartyApiEndpoint(
                                                            packageName = packageName,
                                                            appName = appName,
                                                            host = host,
                                                            path = p,
                                                            fullUrl = p,
                                                            method = rMethod!!,
                                                            className = cls.type,
                                                            methodName = method.name,
                                                            headers = mHeaders.keys.toList(),
                                                            bodyKeys = bodyKeys,
                                                            sourceDex = name
                                                        )
                                                    )
                                                }
                                            } else {
                                                registerRoute(
                                                    DiscoveredRoute(
                                                        method = rMethod!!,
                                                        path = p,
                                                        headers = mHeaders.keys.toList(),
                                                        bodyKeys = bodyKeys,
                                                        queryKeys = mQueryKeys.toList(),
                                                        className = cls.type,
                                                        methodName = method.name,
                                                        sourceDex = name
                                                    )
                                                )
                                            }
                                        }

                                        val impl = method.implementation ?: continue
                                        var usesCrypto = false
                                        var usesJsonPut = false
                                        var usesUrlBuilder = false
                                        val calledCryptoApis = LinkedHashSet<String>()
                                        val methodStrings = LinkedHashSet<String>()
                                        val pathSegments = ArrayList<String>()

                                        for (insn in impl.instructions) {
                                            if (insn !is ReferenceInstruction) continue
                                            when (val ref = insn.reference) {
                                                is StringReference -> {
                                                    val s = ref.string.trim()
                                                    if (s.length in 2..420) {
                                                        methodStrings.add(s)
                                                        if (SEGMENT_WORD_RE.matches(s) && pathSegments.size < 8) {
                                                            pathSegments.add(s)
                                                        }
                                                        collectUrls(s, packageName, appName, "DEX:$name", entriesOut, discoveredBaseOrigins, webOrigins, seenUrls)
                                                        tryDecodeBase64Token(s, "$name:${cls.type}.${method.name}")
                                                        if (s.contains('/') && !s.contains(' ') && !s.startsWith("L") && API_ROUTE_RE.matches(s)) {
                                                            val guessed = if (s.contains("chat", true) || s.contains("search", true) || s.contains("gen", true) || s.contains("login", true) || s.contains("send", true) || s.contains("stream", true) || s.contains("upload", true) || s.contains("ask", true)) "POST" else "GET"
                                                            registerRoute(
                                                                DiscoveredRoute(
                                                                    method = guessed,
                                                                    path = s,
                                                                    headers = emptyList(),
                                                                    bodyKeys = classBodyKeys.toList().take(8),
                                                                    queryKeys = emptyList(),
                                                                    className = cls.type,
                                                                    methodName = method.name,
                                                                    sourceDex = name
                                                                )
                                                            )
                                                        }
                                                        if (HEADER_KEY_RE.matches(s)) {
                                                            headersOut.add(HeaderFinding(packageName, appName, s.lowercase(), "(DEX header)", name, cls.type))
                                                        }
                                                        if (PIN_RE.containsMatchIn(s)) {
                                                            cryptoOut.add(
                                                                CryptoSslFinding(
                                                                    packageName = packageName,
                                                                    appName = appName,
                                                                    category = "SSL-PIN",
                                                                    title = "DEX Pin",
                                                                    hostOrSource = cls.type,
                                                                    certSha256Pin = s,
                                                                    detail = "Pin encontrado en $name -> ${method.name}"
                                                                )
                                                            )
                                                        }
                                                    }
                                                }

                                                is MethodReference -> {
                                                    val sig = "${ref.definingClass}->${ref.name}"
                                                    when {
                                                        sig.contains("javax/crypto/Mac") ||
                                                            sig.contains("javax/crypto/spec/SecretKeySpec") ||
                                                            sig.contains("javax/crypto/Cipher") ||
                                                            sig.contains("java/security/MessageDigest") -> {
                                                            usesCrypto = true
                                                            calledCryptoApis.add(sig)
                                                        }
                                                        sig.contains("org/json/JSONObject->put") -> usesJsonPut = true
                                                        ref.name == "addPathSegment" || ref.name == "addPathSegments" ||
                                                            ref.name == "appendPath" || ref.name == "appendEncodedPath" -> {
                                                            usesUrlBuilder = true
                                                        }
                                                    }
                                                }
                                            }
                                        }

                                        // Reconstruct OkHttp HttpUrl.Builder / Uri.Builder path chains!
                                        if (usesUrlBuilder && pathSegments.size in 2..6) {
                                            val rebuilt = "/" + pathSegments.joinToString("/")
                                            if (API_ROUTE_RE.matches(rebuilt)) {
                                                registerRoute(
                                                    DiscoveredRoute("POST", rebuilt, emptyList(), classBodyKeys.toList().take(8), emptyList(), cls.type, method.name, name)
                                                )
                                            }
                                        }

                                        if (usesJsonPut) {
                                            val jsonKeys = methodStrings.filter { it.matches(Regex("^[a-zA-Z][a-zA-Z0-9_]{1,28}$")) }.take(12)
                                            if (jsonKeys.isNotEmpty()) {
                                                methodStrings.filter { it.contains('/') && API_ROUTE_RE.matches(it) }.take(2).forEach { rPathStr ->
                                                    registerRoute(
                                                        DiscoveredRoute("POST", rPathStr, emptyList(), jsonKeys, emptyList(), cls.type, method.name, name)
                                                    )
                                                }
                                            }
                                        }

                                        if (usesCrypto) {
                                            val keysInMethod = methodStrings.filter { isPlausibleAppKey(it) }
                                            keysInMethod.forEach { kVal ->
                                                addRealCred(
                                                    category = "HMAC_APP_KEY",
                                                    provider = "CryptoRoutine",
                                                    name = "${cls.type.substringAfterLast('/')}.${method.name}",
                                                    value = kVal,
                                                    whereFound = "DEX_CRYPTO",
                                                    sourceFile = "$name:${cls.type}",
                                                    confidence = 96,
                                                    contextSnippet = calledCryptoApis.joinToString(", ")
                                                )
                                                constantsOut.add(DexConstantFinding(packageName, appName, cls.type, method.name, kVal, name))
                                            }
                                            if (cryptoTracesOut.size < 40 && (keysInMethod.isNotEmpty() || methodStrings.any { it.contains("Hmac", true) || it.contains("AES", true) })) {
                                                cryptoTracesOut.add(
                                                    MtlsMethodTrace(
                                                        packageName = packageName,
                                                        appName = appName,
                                                        className = cls.type,
                                                        methodName = method.name,
                                                        sourceDex = name,
                                                        referencedStrings = methodStrings.take(20),
                                                        decodedPayloads = keysInMethod.take(10),
                                                        calledMethods = calledCryptoApis.toList()
                                                    )
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                        } else if (assetsScanned < 120 && (name.startsWith("assets/") || name.startsWith("res/raw/")) &&
                            ext in TEXT_ASSET_EXTS && ze.size in 16..(2L * 1024 * 1024)
                        ) {
                            assetsScanned++
                            runCatching {
                                val text = zip.getInputStream(ze).bufferedReader().use { it.readText() }
                                // Skip Lottie animations completely
                                if (ext == "json" && text.contains("\"fr\":") && text.contains("\"layers\":")) return@runCatching
                                collectUrls(text, packageName, appName, "ASSET:$name", entriesOut, discoveredBaseOrigins, webOrigins, seenUrls)
                                ASSET_ROUTE_RE.findAll(text).take(30).forEach { rm ->
                                    registerRoute(DiscoveredRoute("POST", rm.groupValues[1], emptyList(), emptyList(), emptyList(), "Asset", name.substringAfterLast('/'), name))
                                }
                                ASSET_KV_RE.findAll(text).take(20).forEach { km ->
                                    val k = km.groupValues[1]
                                    val v = km.groupValues[2].trim()
                                    if (v.startsWith("http", true)) {
                                        collectUrls(v, packageName, appName, "ASSET-CFG:$name", entriesOut, discoveredBaseOrigins, webOrigins, seenUrls)
                                    } else if (isPlausibleAppKey(v)) {
                                        addRealCred("ASSET_KEY", "AssetConfig", k, v, "ASSET", name, 90)
                                    }
                                }
                            }
                        } else if (nativeScanned < 4 && (
                                name.endsWith("libapp.so") ||
                                    name.endsWith("index.android.bundle") ||
                                    (name.startsWith("lib/") && name.endsWith(".so") && !SdkNoiseFilter.isThirdPartyNativeLib(name) && ze.size in 1024..(22L * 1024 * 1024))
                                )
                        ) {
                            nativeScanned++
                            runCatching {
                                scanSoStream(
                                    input = zip.getInputStream(ze),
                                    packageName = packageName,
                                    appName = appName,
                                    soName = name,
                                    entriesOut = entriesOut,
                                    addCred = { n, v -> addRealCred("NATIVE_KEY", "NativeSO", n, v, "NATIVE_SO", name, 88) },
                                    addRoute = { routeStr ->
                                        registerRoute(DiscoveredRoute("POST", routeStr, emptyList(), emptyList(), emptyList(), "NativeSO", name.substringAfterLast('/'), name))
                                    },
                                    baseOrigins = discoveredBaseOrigins,
                                    webOrigins = webOrigins,
                                    seenUrls = seenUrls
                                )
                            }
                        }
                    }
                }
            }
        }

        if (discoveredRoutes.isNotEmpty()) {
            pkgRoutesCache[packageName] = discoveredRoutes.toMutableList()
        }

        val bestBases = discoveredBaseOrigins
            .filterNot { SdkNoiseFilter.isAdOrSdkHost(it) }
            .sortedByDescending { u ->
                var s = 0
                if (u.contains("api", true)) s += 10
                if (u.contains("mobile", true) || u.contains("chat", true) || u.contains("ai", true)) s += 6
                if (u.startsWith("https://")) s += 3
                s
            }
            .take(3)

        val quickVerifyTargets = ArrayList<Triple<String, String, String>>()
        if (bestBases.isNotEmpty() && discoveredRoutes.isNotEmpty()) {
            for (base in bestBases) {
                val baseTrim = base.trimEnd('/')
                val host = PatternEngine.extractHost(baseTrim)
                for (r in discoveredRoutes.take(80)) {
                    val normPath = if (r.path.startsWith("/")) r.path else "/${r.path}"
                    val qSuffix = if (r.queryKeys.isNotEmpty() && !normPath.contains("?")) {
                        "?" + r.queryKeys.take(6).joinToString("&") { "$it=" }
                    } else ""
                    val fullUrl = "$baseTrim$normPath$qSuffix"
                    if (!seenUrls.add("COMB:${r.method}:$fullUrl")) continue

                    val bodyHint = if (r.bodyKeys.isNotEmpty() && r.method in setOf("POST", "PUT", "PATCH")) {
                        "{\n" + r.bodyKeys.take(10).joinToString(",\n") { "  \"$it\": \"\"" } + "\n}"
                    } else ""

                    firstPartyOut.add(
                        FirstPartyApiEndpoint(
                            packageName = packageName,
                            appName = appName,
                            host = host,
                            path = normPath,
                            fullUrl = fullUrl,
                            method = r.method,
                            className = r.className,
                            methodName = r.methodName,
                            headers = r.headers,
                            bodyKeys = r.bodyKeys,
                            sourceDex = r.sourceDex
                        )
                    )
                    entriesOut.add(
                        PatternEngine.classifyEntry(
                            CaptureEntry(
                                id = 0L,
                                packageName = packageName,
                                appName = appName,
                                kind = "dex-blueprint",
                                method = r.method,
                                url = fullUrl,
                                host = host,
                                sourceFile = "DEX-API:${r.sourceDex}",
                                reqBody = bodyHint,
                                tags = setOf("API", "DEX")
                            )
                        )
                    )
                    if (quickVerifyTargets.size < 8 && !fullUrl.contains("{") && !fullUrl.contains("%s")) {
                        quickVerifyTargets.add(Triple(r.method, fullUrl, bodyHint))
                    }
                }
            }
        } else {
            for (r in discoveredRoutes.take(80)) {
                val normPath = if (r.path.startsWith("/")) r.path else "/${r.path}"
                if (!seenUrls.add("REL:${r.method}:$normPath")) continue
                firstPartyOut.add(
                    FirstPartyApiEndpoint(
                        packageName = packageName,
                        appName = appName,
                        host = "",
                        path = normPath,
                        fullUrl = normPath,
                        method = r.method,
                        className = r.className,
                        methodName = r.methodName,
                        headers = r.headers,
                        bodyKeys = r.bodyKeys,
                        sourceDex = r.sourceDex
                    )
                )
            }
        }

        if (entriesOut.isNotEmpty()) ScopeRepository.addBatch(entriesOut)
        if (credsOut.isNotEmpty()) ScopeRepository.addRealCredentials(credsOut)
        if (constantsOut.isNotEmpty()) ScopeRepository.addDexConstants(constantsOut)
        if (headersOut.isNotEmpty()) ScopeRepository.addHeaders(headersOut)
        if (manifestOut.isNotEmpty()) ScopeRepository.addManifestMetadata(manifestOut)
        if (arscOut.isNotEmpty()) ScopeRepository.addArscResources(arscOut)
        if (cryptoOut.isNotEmpty()) ScopeRepository.addCryptoSslFindings(cryptoOut)
        if (decodedOut.isNotEmpty()) ScopeRepository.addDecodedStrings(decodedOut)
        if (firstPartyOut.isNotEmpty()) ScopeRepository.addFirstPartyEndpoints(firstPartyOut)
        if (cryptoTracesOut.isNotEmpty()) ScopeRepository.addMtlsMethodTraces(cryptoTracesOut)

        if (ScopeRepository.liveProbeEnabled.get() && quickVerifyTargets.isNotEmpty()) {
            verifyRoutesQuickly(packageName, appName, quickVerifyTargets)
        }

        return AggressiveExtractSummary(
            dexScanned = dexScanned,
            nativeScanned = nativeScanned,
            secretsFound = credsOut.size,
            endpointsFound = entriesOut.size + firstPartyOut.size,
            webOrigins = webOrigins.toList()
        )
    }

    private fun scanSoStream(
        input: InputStream,
        packageName: String,
        appName: String,
        soName: String,
        entriesOut: MutableList<CaptureEntry>,
        addCred: (String, String) -> Unit,
        addRoute: (String) -> Unit,
        baseOrigins: MutableSet<String>,
        webOrigins: MutableSet<String>,
        seenUrls: MutableSet<String>
    ) {
        val sb = StringBuilder(256)
        val buf = ByteArray(32 * 1024)
        var keysAdded = 0
        var routesAdded = 0

        fun flush() {
            if (sb.length < 8) {
                sb.setLength(0)
                return
            }
            val token = sb.toString()
            sb.setLength(0)
            if (token.contains("://")) {
                collectUrls(token, packageName, appName, "SO:${soName.substringAfterLast('/')}", entriesOut, baseOrigins, webOrigins, seenUrls)
            } else if (routesAdded < 60 && token.startsWith("/") && !token.contains(' ') && API_ROUTE_RE.matches(token)) {
                routesAdded++
                addRoute(token)
            } else if (keysAdded < 40 && isPlausibleAppKey(token) && (token.startsWith("AIza") || token.startsWith("sk-") || HEX_KEY_RE.matches(token))) {
                keysAdded++
                addCred(soName.substringAfterLast('/'), token)
            }
        }

        input.use { s ->
            while (true) {
                val n = s.read(buf)
                if (n <= 0) break
                for (i in 0 until n) {
                    val c = buf[i].toInt() and 0xFF
                    if (c in 32..126) {
                        if (sb.length < 280) sb.append(c.toChar())
                    } else {
                        flush()
                    }
                }
            }
            flush()
        }
    }

    private fun collectUrls(
        raw: String,
        packageName: String,
        appName: String,
        source: String,
        entriesOut: MutableList<CaptureEntry>,
        baseOrigins: MutableSet<String>,
        webOrigins: MutableSet<String>,
        seenUrls: MutableSet<String>
    ) {
        if (!raw.contains("://")) return
        val allMatches = URL_RE.findAll(raw) + WS_RE.findAll(raw)
        allMatches.forEach { m ->
            val u = m.value.trimEnd('.', ',', ';', ')', ']', '"', '\'')
            if (u.length !in 10..280) return@forEach
            if (NOISE_PREFIXES.any { u.startsWith(it, true) } || SdkNoiseFilter.isAdOrSdkHost(u)) return@forEach
            if (!seenUrls.add(u)) return@forEach

            val host = PatternEngine.extractHost(u)
            if (host.contains('.') && u.startsWith("http", true)) {
                val origin = "https://$host"
                webOrigins.add(origin)
                if (host.contains("api", true) || host.contains("mobile", true) || host.contains("chat", true) ||
                    host.contains("gateway", true) || host.contains("backend", true) || host.startsWith("m.", true) ||
                    u.contains("/v1", true) || u.contains("/v2", true) || u.contains("/api/", true)
                ) {
                    baseOrigins.add(origin)
                }
            }

            entriesOut.add(
                PatternEngine.classifyEntry(
                    CaptureEntry(
                        id = 0L,
                        packageName = packageName,
                        appName = appName,
                        kind = "aggressive-apk",
                        method = if (u.startsWith("ws", true)) "WS" else "URL",
                        url = u,
                        host = host,
                        sourceFile = source,
                        tags = setOf("API", "DEX")
                    )
                )
            )
        }
    }

    private fun isPlausibleAppKey(v: String): Boolean {
        if (v.length !in 18..180 || v.contains(' ')) return false
        if (v.startsWith("http", true) || v.startsWith("iVBORw0KGgo") || v.startsWith("UklGR")) return false
        if (SdkNoiseFilter.isOidOrNativeSymbolNoise(v)) return false
        val hexProd = HEX_KEY_RE.matches(v)
        val prefixed = v.startsWith("AIza") || v.startsWith("sk-") || v.startsWith("eyJ")
        val mixed = v.any { it.isDigit() } && v.any { it.isLetter() } && v.toSet().size >= 11
        return hexProd || prefixed || mixed
    }
}
