package com.xrljosedv.nexusscope.engine

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.util.Base64
import com.xrljosedv.nexusscope.data.SavedSessionsStore
import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.model.ApkCreatorInfo
import com.xrljosedv.nexusscope.model.ApkSourceFileItem
import com.xrljosedv.nexusscope.model.AppScanSummary
import com.xrljosedv.nexusscope.model.ArscResourceEntry
import com.xrljosedv.nexusscope.model.AtlasTechItem
import com.xrljosedv.nexusscope.model.CaptureEntry
import com.xrljosedv.nexusscope.model.ClientKeystoreFinding
import com.xrljosedv.nexusscope.model.CryptoSslFinding
import com.xrljosedv.nexusscope.model.DecodedStringFinding
import com.xrljosedv.nexusscope.model.DesignAssetItem
import com.xrljosedv.nexusscope.model.DexConstantFinding
import com.xrljosedv.nexusscope.model.FirstPartyApiEndpoint
import com.xrljosedv.nexusscope.model.HeaderFinding
import com.xrljosedv.nexusscope.model.ManifestMetaEntry
import com.xrljosedv.nexusscope.model.MediaAssetItem
import com.xrljosedv.nexusscope.model.MtlsMethodTrace
import com.xrljosedv.nexusscope.model.MultipartUploadFinding
import com.xrljosedv.nexusscope.model.RealCredentialFinding
import com.xrljosedv.nexusscope.model.SecurityAuditItem
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.jsoup.Jsoup
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.zip.ZipFile

object ApkExtractor {

    private val FULL_URL_RE = Regex("""(?:https?|wss?)://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{5,600}""", RegexOption.IGNORE_CASE)
    private val RETROFIT_API_PATH_RE = Regex(
        """^/?(?:(?:api|rest|rpc|graphql|gql|oauth|auth|v[0-9]{1,2}|app|client|mobile|web|h5|open|public|gateway|service|svc|ai|chat|bot|llm|drama|playlet|short|series|episode|episodes|chapter|chapters|video|videos|movie|movies|stream|media|play|search|query|suggest|recommend|feed|home|index|discover|rank|hot|trending|category|categories|detail|info|list|item|items|user|users|member|account|profile|device|session|token|login|logout|register|sign|pay|order|vip|config|setting|settings|init|check|update|version|upload|download|file|files|image|images|sticker|stickers|pack|packs|tts|asr|voice|audio|ask|completion|completions|conversation|message|messages)/[A-Za-z0-9_\-./{}:?=&%]{1,160}|[a-z][A-Za-z0-9_-]{2,28}/(?:smartSearch|search|recommend|popular|trending|detail|pack|packs|sticker|stickers|stickerPack|user|users|profile|login|logout|token|refresh|session|feed|items|list|download|upload|media|video|videos|gif|gifs|category|categories|home|config|settings|suggest|autocomplete|chat|ask|stream|completions|episodes|chapters|play|drama|playlet)(?:/[A-Za-z0-9_\-./{}:?=&%]*)?)$""",
        RegexOption.IGNORE_CASE
    )
    private val DEEPLINK_RE = Regex("""^[a-z][a-z0-9+\-.]{1,24}://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{2,260}$""", RegexOption.IGNORE_CASE)
    private val HEADER_PAIR_RE = Regex("""^([A-Za-z][A-Za-z0-9\-]{2,36})\s*:\s*([^\r\n]{1,240})$""")
    private val KNOWN_HEADER_NAME_RE = Regex(
        """^(?:user-agent|content-type|accept-encoding|accept|authorization|cookie|x-api-key|x-auth-token|x-access-token|x-csrf-token|x-device-id|x-app-version|x-client-version|x-platform|x-os-version|x-request-id|x-signature|x-sign|x-timestamp|x-nonce|x-session-id|x-user-id|x-country|x-language|x-region|x-android-package|x-android-cert|x-token|referer|origin)$""",
        RegexOption.IGNORE_CASE
    )
    private val UA_TEMPLATE_RE = Regex("""(?:androidapp\.[a-z0-9._-]+|Dalvik/\d|okhttp/\d|[A-Za-z0-9._-]+/\d+\.\d+[^\r\n]{0,90}Android[^\r\n]{0,60})""", RegexOption.IGNORE_CASE)
    private val HEX_COLOR_RE = Regex("""#[0-9A-Fa-f]{6}(?:[0-9A-Fa-f]{2})?\b""")
    private val B64_CANDIDATE_RE = Regex("""^[A-Za-z0-9+/]{24,220}={0,2}$""")
    private val TEXT_ASSET_EXT = setOf("json", "js", "mjs", "cjs", "xml", "css", "html", "htm", "properties", "env", "txt", "yaml", "yml", "ini", "cfg", "conf", "bundle", "plist", "graphql", "svg")
    private val MEDIA_FILE_EXT = mapOf(
        "png" to "IMAGE", "jpg" to "IMAGE", "jpeg" to "IMAGE", "jfif" to "IMAGE", "webp" to "IMAGE",
        "bmp" to "IMAGE", "ico" to "IMAGE", "avif" to "IMAGE", "heic" to "IMAGE", "heif" to "IMAGE",
        "tif" to "IMAGE", "tiff" to "IMAGE", "jxl" to "IMAGE", "apng" to "IMAGE",
        "gif" to "GIF", "gifv" to "GIF", "tgs" to "GIF", "lottie" to "GIF",
        "svg" to "SVG", "svgz" to "SVG",
        "mp4" to "VIDEO", "m4v" to "VIDEO", "webm" to "VIDEO", "mov" to "VIDEO", "mkv" to "VIDEO",
        "avi" to "VIDEO", "flv" to "VIDEO", "3gp" to "VIDEO", "ts" to "VIDEO", "m3u8" to "VIDEO", "mpd" to "VIDEO",
        "mp3" to "AUDIO", "m4a" to "AUDIO", "ogg" to "AUDIO", "oga" to "AUDIO", "opus" to "AUDIO",
        "wav" to "AUDIO", "aac" to "AUDIO", "flac" to "AUDIO", "amr" to "AUDIO", "mid" to "AUDIO", "weba" to "AUDIO"
    )
    private val EXCLUDED_SCHEMES = setOf("http", "https", "ws", "wss", "content", "file", "android.resource", "market", "mailto", "tel", "sms", "data", "javascript", "about")

    private val ATLAS_SIGNATURES = listOf(
        Triple("Frameworks Móviles", "Flutter", listOf("libflutter.so", "flutter_assets/")),
        Triple("Frameworks Móviles", "React Native", listOf("libreactnativejni.so", "index.android.bundle", "libhermes.so")),
        Triple("Frameworks Móviles", "Unity 3D", listOf("libunity.so", "libil2cpp.so")),
        Triple("Frameworks Móviles", "Capacitor / Cordova", listOf("assets/public/", "assets/www/", "cordova.js")),
        Triple("Frameworks Móviles", "Jetpack Compose", listOf("androidx/compose/", "compose.runtime")),
        Triple("Red & APIs", "OkHttp", listOf("okhttp3/", "okhttp3.OkHttpClient")),
        Triple("Red & APIs", "Retrofit", listOf("retrofit2/", "retrofit2.Retrofit")),
        Triple("Red & APIs", "Volley", listOf("com/android/volley")),
        Triple("Red & APIs", "Ktor Client", listOf("io/ktor/client")),
        Triple("Red & APIs", "GraphQL / Apollo", listOf("apollographql", "/graphql")),
        Triple("Red & APIs", "Socket.IO / WS", listOf("socket.io", "io/socket/client")),
        Triple("Red & APIs", "gRPC", listOf("io/grpc/")),
        Triple("Auth & Cloud", "Firebase", listOf("firebaseio.com", "com/google/firebase")),
        Triple("Auth & Cloud", "Supabase", listOf("supabase.co", "supabase")),
        Triple("Auth & Cloud", "AWS SDK / S3", listOf("amazonaws.com", "com/amazonaws")),
        Triple("Auth & Cloud", "Google OAuth", listOf("accounts.google.com", "googleusercontent.com")),
        Triple("Auth & Cloud", "Auth0", listOf("auth0.com")),
        Triple("Pagos", "Stripe", listOf("stripe.com", "com/stripe/android")),
        Triple("Pagos", "MercadoPago", listOf("mercadopago", "mercadolibre")),
        Triple("Pagos", "PayPal / Braintree", listOf("paypal.com", "braintreepayments")),
        Triple("Pagos", "Google Play Billing", listOf("com/android/billingclient")),
        Triple("Multimedia", "ExoPlayer / Media3", listOf("exoplayer", "androidx/media3")),
        Triple("Multimedia", "Glide / Coil / Fresco", listOf("com/bumptech/glide", "coil/", "com/facebook/fresco")),
        Triple("Multimedia", "Lottie Animations", listOf("com/airbnb/lottie", ".lottie")),
        Triple("Multimedia", "FFmpeg Native", listOf("libavcodec.so", "libffmpeg")),
        Triple("Seguridad & Anti-Bot", "SSL Pinning", listOf("CertificatePinner", "network_security_config")),
        Triple("Seguridad & Anti-Bot", "Play Integrity", listOf("playintegrity", "com/google/android/play/core/integrity")),
        Triple("Seguridad & Anti-Bot", "Root / Frida Check", listOf("rootbeer", "frida", "magisk")),
        Triple("Seguridad & Anti-Bot", "Cloudflare / WAF", listOf("challenges.cloudflare.com", "cf-mitigated", "datadome"))
    )

    private fun isLikelyFirstPartyBase(url: String): Boolean {
        if (!url.startsWith("http://", true) && !url.startsWith("https://", true)) return false
        val host = PatternEngine.extractHost(url).lowercase()
        if (host.length < 4 || !host.contains(".")) return false
        if (SdkNoiseFilter.isAdOrSdkHost(url)) return false
        return true
    }

    suspend fun scanInstalledPackage(
        context: Context,
        packageName: String,
        forceRescan: Boolean = false,
        includeNativeSo: Boolean = ScopeRepository.deepNativeScan.get()
    ): AppScanSummary? = withContext(Dispatchers.IO) {
        if (!forceRescan && ScopeRepository.onlyUserApps.get() && !DeviceFilter.isUserTargetApp(context, packageName, allowSystem = false)) {
            return@withContext null
        }
        if (!forceRescan && ScopeRepository.isAlreadyScanned(packageName)) return@withContext null
        if (!ScopeRepository.markScanningStart(packageName)) return@withContext null

        var summary: AppScanSummary? = null
        try {
            val pm = context.packageManager
            val appInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(packageName, 0)
            }
            val pkgInfo = getFullPackageInfo(pm, packageName)
            val appName = pm.getApplicationLabel(appInfo)?.toString()?.ifBlank { packageName } ?: packageName
            val versionName = pkgInfo.versionName ?: "1.0"
            val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) pkgInfo.longVersionCode else {
                @Suppress("DEPRECATION")
                pkgInfo.versionCode.toLong()
            }

            val apkAudits = ArrayList<SecurityAuditItem>()
            if ((appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
                apkAudits.add(SecurityAuditItem(appName, packageName, "critical", "APK Debuggable", "android:debuggable=true activo", packageName))
            }
            if ((appInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0) {
                apkAudits.add(SecurityAuditItem(appName, packageName, "medium", "AllowBackup Activo", "android:allowBackup=true permite extraer backup", packageName))
            }
            if (apkAudits.isNotEmpty()) ScopeRepository.addSecurityAudits(apkAudits)

            val apkPaths = LinkedHashSet<String>()
            appInfo.publicSourceDir?.let { apkPaths.add(it) }
            appInfo.sourceDir?.let { apkPaths.add(it) }
            appInfo.splitPublicSourceDirs?.forEach { apkPaths.add(it) }
            appInfo.splitSourceDirs?.forEach { apkPaths.add(it) }
            val existingFiles = apkPaths.map { File(it) }.filter { it.exists() && it.canRead() }
            val totalApkBytes = existingFiles.sumOf { it.length() }

            val certMeta = extractSigningCertMeta(pkgInfo)
            val permissions = pkgInfo.requestedPermissions?.toList() ?: emptyList()
            val activities = pkgInfo.activities?.map { it.name }?.take(60) ?: emptyList()
            val services = pkgInfo.services?.map { it.name }?.take(40) ?: emptyList()
            val receivers = pkgInfo.receivers?.map { it.name }?.take(40) ?: emptyList()
            val providers = pkgInfo.providers?.map { it.name }?.take(30) ?: emptyList()

            val resultPair = scanApkFiles(
                context = context,
                packageName = packageName,
                appName = appName,
                versionName = versionName,
                versionCode = versionCode,
                minSdk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) appInfo.minSdkVersion else 21,
                targetSdk = appInfo.targetSdkVersion,
                firstInstall = pkgInfo.firstInstallTime,
                lastUpdate = pkgInfo.lastUpdateTime,
                totalApkBytes = totalApkBytes,
                certMeta = certMeta,
                permissions = permissions,
                activities = activities,
                services = services,
                receivers = receivers,
                providers = providers,
                apkFiles = existingFiles,
                includeNativeSo = includeNativeSo
            )
            summary = resultPair.first
            val probeCandidates = resultPair.second
            val probeHeaders = resultPair.third

            val aggReport = runCatching {
                AggressiveDexAndNativeExtractor.extractFromApkFiles(packageName, appName, existingFiles)
            }.getOrNull()
            if (aggReport != null && summary != null) {
                summary = summary!!.copy(
                    apisCount = summary!!.apisCount + aggReport.endpointsFound,
                    secretsCount = summary!!.secretsCount + aggReport.secretsFound,
                    dexFilesScanned = maxOf(summary!!.dexFilesScanned, aggReport.dexScanned)
                )
            }
            if (ScopeRepository.liveProbeEnabled.get() && probeCandidates.isNotEmpty()) {
                runCatching {
                    LiveApiProber.probeDiscoveredEndpoints(packageName, appName, probeCandidates, probeHeaders)
                }
            }
        } catch (_: Throwable) {
            if (summary == null) {
                val fallbackAgg = runCatching {
                    AggressiveDexAndNativeExtractor.extractAndFeedRepository(context, packageName, packageName)
                }.getOrNull()
                if (fallbackAgg != null) {
                    summary = AppScanSummary(
                        packageName = packageName,
                        appName = packageName,
                        versionName = "1.0",
                        scannedAt = System.currentTimeMillis(),
                        totalFindings = fallbackAgg.endpointsFound + fallbackAgg.secretsFound,
                        apisCount = fallbackAgg.endpointsFound,
                        secretsCount = fallbackAgg.secretsFound,
                        tokensCount = 0,
                        mediaCount = 0,
                        headersCount = 0,
                        dexFilesScanned = fallbackAgg.dexScanned
                    )
                }
            }
        } finally {
            ScopeRepository.markScanningFinish(packageName, summary)
            if (summary != null) {
                SavedSessionsStore.savePackageSnapshot(context, packageName)
                ScopeRepository.refreshSavedApksIndex(context)
            }
        }
        summary
    }

    suspend fun scanExternalApkUri(
        context: Context,
        uri: Uri,
        includeNativeSo: Boolean = ScopeRepository.deepNativeScan.get()
    ): AppScanSummary? = withContext(Dispatchers.IO) {
        val cacheFolder = File(context.cacheDir, "external_apks").apply { mkdirs() }
        val tempFile = File(cacheFolder, "nexus_ext_${System.currentTimeMillis()}.apk")
        try {
            context.contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(tempFile).use { output -> input.copyTo(output, 32768) }
            } ?: return@withContext null

            val pm = context.packageManager
            val flags = (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) PackageManager.GET_SIGNING_CERTIFICATES else {
                @Suppress("DEPRECATION")
                PackageManager.GET_SIGNATURES
            }) or PackageManager.GET_PERMISSIONS or PackageManager.GET_ACTIVITIES
            val archiveInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(tempFile.absolutePath, PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(tempFile.absolutePath, flags)
            }
            val pkgName = archiveInfo?.packageName ?: "apk.external.${tempFile.nameWithoutExtension}"
            val version = archiveInfo?.versionName ?: "external"
            val label = archiveInfo?.applicationInfo?.let { info ->
                info.sourceDir = tempFile.absolutePath
                info.publicSourceDir = tempFile.absolutePath
                pm.getApplicationLabel(info)?.toString()
            } ?: tempFile.name
            val certMeta = if (archiveInfo != null) extractSigningCertMeta(archiveInfo) else CertMeta()

            val resultPair = scanApkFiles(
                context = context,
                packageName = pkgName,
                appName = label,
                versionName = version,
                versionCode = 1L,
                minSdk = 21,
                targetSdk = 34,
                firstInstall = System.currentTimeMillis(),
                lastUpdate = System.currentTimeMillis(),
                totalApkBytes = tempFile.length(),
                certMeta = certMeta,
                permissions = archiveInfo?.requestedPermissions?.toList() ?: emptyList(),
                activities = archiveInfo?.activities?.map { it.name }?.take(60) ?: emptyList(),
                services = emptyList(),
                receivers = emptyList(),
                providers = emptyList(),
                apkFiles = listOf(tempFile),
                includeNativeSo = includeNativeSo
            )
            ScopeRepository.markScanningFinish(pkgName, resultPair.first)
            runCatching {
                AggressiveDexAndNativeExtractor.extractFromApkFiles(pkgName, label, listOf(tempFile))
            }
            if (ScopeRepository.liveProbeEnabled.get() && resultPair.second.isNotEmpty()) {
                LiveApiProber.probeDiscoveredEndpoints(pkgName, label, resultPair.second, resultPair.third)
            }
            SavedSessionsStore.savePackageSnapshot(context, pkgName)
            ScopeRepository.refreshSavedApksIndex(context)
            resultPair.first
        } catch (_: Exception) {
            null
        }
    }

    private data class CertMeta(
        val subject: String = "No disponible",
        val organization: String = "Desconocido",
        val issuer: String = "No disponible",
        val sha256: String = "N/A",
        val sha1: String = "N/A"
    )

    private fun getFullPackageInfo(pm: PackageManager, packageName: String): PackageInfo {
        val baseFlags = PackageManager.GET_PERMISSIONS or PackageManager.GET_ACTIVITIES or
            PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or PackageManager.GET_PROVIDERS
        val sigFlag = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) PackageManager.GET_SIGNING_CERTIFICATES else {
            @Suppress("DEPRECATION")
            PackageManager.GET_SIGNATURES
        }
        val allFlags = baseFlags or sigFlag
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(allFlags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(packageName, allFlags)
        }
    }

    private fun extractSigningCertMeta(pkgInfo: PackageInfo): CertMeta {
        return try {
            val sigBytes: ByteArray? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val si = pkgInfo.signingInfo
                val sigs = if (si?.hasMultipleSigners() == true) si.apkContentsSigners else si?.signingCertificateHistory
                sigs?.firstOrNull()?.toByteArray()
            } else {
                @Suppress("DEPRECATION")
                pkgInfo.signatures?.firstOrNull()?.toByteArray()
            }
            if (sigBytes == null) return CertMeta()
            val cf = CertificateFactory.getInstance("X.509")
            val cert = cf.generateCertificate(ByteArrayInputStream(sigBytes)) as X509Certificate
            val subject = cert.subjectX500Principal?.name ?: "Desconocido"
            val issuer = cert.issuerX500Principal?.name ?: "Desconocido"
            val org = Regex("""(?:O|CN)=([^,]+)""").find(subject)?.groupValues?.getOrNull(1)?.trim() ?: subject.take(48)
            CertMeta(subject, org, issuer, digestHex(cert.encoded, "SHA-256"), digestHex(cert.encoded, "SHA-1"))
        } catch (_: Exception) { CertMeta() }
    }

    private fun digestHex(bytes: ByteArray, alg: String): String {
        return MessageDigest.getInstance(alg).digest(bytes).joinToString(":") { "%02X".format(it) }
    }

    fun readApkSourceEntryText(apkPath: String, entryPath: String, maxChars: Int = 65000): String {
        return try {
            ZipFile(apkPath).use { zip ->
                val ze = zip.getEntry(entryPath) ?: return "Archivo no encontrado dentro del APK."
                val ext = entryPath.substringAfterLast('.', "").lowercase()
                when {
                    entryPath.endsWith(".dex") -> {
                        val sb = StringBuilder()
                        var count = 0
                        zip.getInputStream(ze).use { input ->
                            DexStringParser.extractDexStrings(input) { s ->
                                if (sb.length < maxChars && (s.contains("://") || s.contains("api", true) || s.contains("v1/", true) || s.contains("v2/", true) || s.contains("token", true) || s.contains("header", true) || s.contains("user-agent", true))) {
                                    sb.append(s).append('\n')
                                    count++
                                }
                            }
                        }
                        if (sb.isEmpty()) "Sin strings relevantes en $entryPath." else "Strings clave ($count):\n\n$sb"
                    }
                    entryPath == "AndroidManifest.xml" || entryPath == "resources.arsc" -> {
                        val sb = StringBuilder()
                        val seen = HashSet<String>()
                        zip.getInputStream(ze).use { input ->
                            DexStringParser.extractBinaryXmlAndArscStrings(input) { s ->
                                if (sb.length < maxChars && seen.add(s)) sb.append(s).append('\n')
                            }
                        }
                        sb.toString()
                    }
                    ext in TEXT_ASSET_EXT || entryPath.startsWith("META-INF/") -> {
                        zip.getInputStream(ze).use { input ->
                            val bytes = input.readBytes()
                            String(bytes, 0, minOf(bytes.size, maxChars), Charsets.UTF_8)
                        }
                    }
                    else -> "Archivo binario (${ze.size} bytes): $entryPath"
                }
            }
        } catch (ex: Exception) { "Error leyendo $entryPath: ${ex.message}" }
    }

    fun readApkSourceRawBytes(apkPath: String, entryPath: String): ByteArray? {
        return try {
            ZipFile(apkPath).use { zip ->
                val ze = zip.getEntry(entryPath) ?: return null
                zip.getInputStream(ze).use { it.readBytes() }
            }
        } catch (_: Exception) { null }
    }

    private suspend fun scanApkFiles(
        context: Context,
        packageName: String,
        appName: String,
        versionName: String,
        versionCode: Long,
        minSdk: Int,
        targetSdk: Int,
        firstInstall: Long,
        lastUpdate: Long,
        totalApkBytes: Long,
        certMeta: CertMeta,
        permissions: List<String>,
        activities: List<String>,
        services: List<String>,
        receivers: List<String>,
        providers: List<String>,
        apkFiles: List<File>,
        includeNativeSo: Boolean
    ): Triple<AppScanSummary, List<Triple<String, String, String>>, Map<String, String>> {
        val batch = ArrayList<CaptureEntry>(256)
        val seenLocal = HashSet<String>(1024)
        val embeddedMedia = ArrayList<MediaAssetItem>(200)
        val sourceItems = ArrayList<ApkSourceFileItem>(240)
        val designItems = ArrayList<DesignAssetItem>(80)
        val discoveredHeaders = ArrayList<HeaderFinding>(64)
        val discoveredBaseUrls = LinkedHashSet<String>()
        val discoveredRelativeRoutes = LinkedHashSet<Triple<String, String, String>>()
        val discoveredEmails = LinkedHashSet<String>()
        val discoveredWebsites = LinkedHashSet<String>()
        val discoveredDeepLinks = LinkedHashSet<String>()
        val discoveredColors = LinkedHashSet<String>()
        val probeCandidates = ArrayList<Triple<String, String, String>>(64)
        val atlasSignals = HashSet<String>(512)
        val labeledPwdCandidates = ArrayList<Pair<String, String>>(1024)
        val rawKeystoreEntries = ArrayList<Triple<String, String, Pair<String, ByteArray>>>(20)
        val dexConstantsFound = ArrayList<DexConstantFinding>(400)
        val mtlsTracesFound = ArrayList<MtlsMethodTrace>(160)
        val firstPartyEpsFound = ArrayList<FirstPartyApiEndpoint>(450)
        val firstPartySeenKeys = HashSet<String>(512)
        val realCredsFound = ArrayList<RealCredentialFinding>(256)
        val manifestMetaFound = ArrayList<ManifestMetaEntry>(128)
        val arscResFound = ArrayList<ArscResourceEntry>(256)
        val nativeScanTargets = ArrayList<Pair<String, String>>(16)
        val pendingDexEntries = ArrayList<Pair<File, String>>(40)
        val deferredRetrofitRoutes = ArrayList<Pair<String, DexRetrofitParser.RetrofitEndpoint>>(500)

        var rawManifestBytes: ByteArray? = null
        var rawArscBytes: ByteArray? = null

        val appSlug = appName.lowercase().replace(Regex("[^a-z0-9]"), "").ifBlank { packageName.substringAfterLast('.') }
        val sha1Clean = certMeta.sha1.replace(":", "")
        val defaultHeaders = LinkedHashMap(DeviceTelemetry.buildSuggestedAndroidHeaders(packageName, appSlug, versionName, sha1Clean))
        var detectedUserAgent = defaultHeaders["user-agent"] ?: DeviceTelemetry.buildAppUserAgent(appSlug, versionName)

        var dexCount = 0
        var apisCount = 0
        var secretsCount = 0
        var tokensCount = 0
        var mediaCount = 0
        val mainApkPath = apkFiles.firstOrNull()?.absolutePath ?: ""

        fun addFirstPartyBlueprint(ep: FirstPartyApiEndpoint) {
            if (firstPartyEpsFound.size >= 450) return
            val key = "${ep.method}|${ep.fullUrl}"
            if (firstPartySeenKeys.add(key)) {
                firstPartyEpsFound.add(ep)
            }
        }

        fun emitFinding(
            method: String,
            url: String,
            sourceFile: String,
            extraTags: Set<String> = emptySet(),
            reqHeaders: Map<String, String> = emptyMap(),
            reqBody: String = "",
            respBody: String = ""
        ) {
            val cleanedUrl = url.trim().trimEnd('.', ',', ';', ')', '"', '\'', '>', '\\')
            if (cleanedUrl.length < 4) return
            if (ScopeRepository.onlyUserApps.get() && DeviceFilter.isDeviceOsNoiseUrl(cleanedUrl)) return
            val dedupKey = "$method|$cleanedUrl|$sourceFile"
            if (!seenLocal.add(dedupKey)) return

            val entry = CaptureEntry(
                id = 0L,
                packageName = packageName,
                appName = appName,
                kind = "apk-static",
                method = method,
                url = cleanedUrl,
                sourceFile = sourceFile,
                reqHeaders = reqHeaders,
                reqBody = reqBody,
                respBody = respBody,
                tags = extraTags
            )
            val classified = PatternEngine.classifyEntry(entry)
            if ("API" in classified.tags && "NOISE" !in classified.tags) apisCount++
            if ("MEDIA" in classified.tags) mediaCount++
            secretsCount += classified.secrets.size
            tokensCount += classified.tokens.size
            batch.add(classified)
            if (batch.size >= 80) {
                ScopeRepository.addBatch(batch.toList())
                batch.clear()
            }
        }

        fun registerBaseCandidate(foundUrl: String) {
            if (!isLikelyFirstPartyBase(foundUrl)) return
            val schemeIdx = foundUrl.indexOf("://")
            if (schemeIdx < 0) return
            val slashIdx = foundUrl.indexOf('/', schemeIdx + 3)
            val origin = if (slashIdx > 0) foundUrl.substring(0, slashIdx) else foundUrl
            if (origin.startsWith("http", true)) {
                discoveredBaseUrls.add(origin)
            }
        }

        fun checkAtlasKeyword(raw: String) {
            if (atlasSignals.size > 400) return
            val low = raw.lowercase()
            for ((_, _, needles) in ATLAS_SIGNATURES) {
                for (n in needles) if (low.contains(n.lowercase())) atlasSignals.add(n.lowercase())
            }
        }

        fun inspectHeaderCandidate(raw: String, sourceFile: String) {
            val t = raw.trim()
            if (t.length < 4 || t.length > 260) return
            if (UA_TEMPLATE_RE.containsMatchIn(t)) {
                val cleanUa = if (t.contains("%s")) {
                    t.replaceFirst("%s", versionName).replace("%s", Build.MODEL).replace("%d", Build.VERSION.SDK_INT.toString())
                } else t
                if (cleanUa.startsWith("androidapp.", true) || cleanUa.contains("Android", true)) {
                    detectedUserAgent = cleanUa
                    defaultHeaders["user-agent"] = cleanUa
                }
                discoveredHeaders.add(HeaderFinding(packageName, appName, "user-agent", cleanUa, sourceFile))
                return
            }
            val pairMatch = HEADER_PAIR_RE.matchEntire(t)
            if (pairMatch != null) {
                val hName = pairMatch.groupValues[1].trim()
                val hVal = pairMatch.groupValues[2].trim()
                if (KNOWN_HEADER_NAME_RE.matches(hName) || hName.startsWith("x-", true)) {
                    defaultHeaders[hName.lowercase()] = hVal
                    discoveredHeaders.add(HeaderFinding(packageName, appName, hName.lowercase(), hVal, sourceFile))
                }
            } else if (KNOWN_HEADER_NAME_RE.matches(t)) {
                val hLow = t.lowercase()
                val sample = defaultHeaders[hLow] ?: "(usado en requests del APK)"
                discoveredHeaders.add(HeaderFinding(packageName, appName, hLow, sample, sourceFile))
            }
        }

        fun inspectStringCandidate(raw: String, sourceFile: String, methodTag: String) {
            if (raw.length < 4 || raw.length > 6000) return
            checkAtlasKeyword(raw)
            inspectHeaderCandidate(raw, sourceFile)
            MtlsKeystoreExtractor.extractPasswordCandidatesFromText(raw, labeledPwdCandidates, "str:$sourceFile")
            if (sourceFile == "resources.arsc" && raw.length in 4..64 && MtlsKeystoreExtractor.isPlausiblePassword(raw)) {
                labeledPwdCandidates.add(raw to "resources.arsc")
            }
            for ((tokName, tokVal) in MtlsKeystoreExtractor.extractAuthTokenCandidatesFromText(raw)) {
                if (SdkNoiseFilter.isValidAuthTokenCandidate(tokVal)) {
                    emitFinding("TOK", "$tokName: $tokVal", sourceFile, setOf("TOKEN", "SECRET"), reqHeaders = mapOf("authorization" to tokVal), respBody = raw.take(600))
                }
            }
            if (raw.contains("TrustManager", true) || raw.contains("ALLOW_ALL_HOSTNAME", true) || raw.contains("addJavascriptInterface", true)) {
                val r = PatternEngine.scanAuditRisks(appName, packageName, raw, sourceFile)
                if (r.isNotEmpty()) ScopeRepository.addSecurityAudits(r)
            }
            if (raw.contains("AES", false) || raw.contains("RSA/", true) || raw.contains("HmacSHA", true) ||
                raw.contains("ChaCha20", true) || raw.contains("PBKDF2", true) || raw.contains("sha256/", false) ||
                raw.contains("CertificatePinner", false) || raw.contains("SecretKeySpec", false) ||
                raw.contains("network_security_config", true) || raw.contains("X509TrustManager", false)
            ) {
                val cf = CryptoSslAnalyzer.scanTextForCryptoAndSsl(packageName, appName, raw, sourceFile)
                if (cf.isNotEmpty()) ScopeRepository.addCryptoSslFindings(cf)
            }

            if (raw.startsWith("data:image/", true) || raw.startsWith("data:video/", true) || raw.startsWith("data:audio/", true)) {
                val cls = PatternEngine.classifyMediaUrl(raw)
                if (cls != null) {
                    embeddedMedia.add(
                        MediaAssetItem(
                            id = "b64|$packageName|${raw.hashCode()}",
                            packageName = packageName,
                            appName = appName,
                            label = "dex_${cls.first.lowercase()}.${cls.second}",
                            mediaType = cls.first,
                            formatExt = cls.second,
                            sourceKind = "BASE64",
                            urlOrEntryPath = raw.take(120),
                            inlineData = raw,
                            sizeBytes = raw.length.toLong()
                        )
                    )
                }
                return
            }

            if (raw.contains("<svg", true) && raw.contains("</svg>", true)) {
                embeddedMedia.add(
                    MediaAssetItem(
                        id = "svg|$packageName|${raw.hashCode()}",
                        packageName = packageName,
                        appName = appName,
                        label = "inline_vector_${embeddedMedia.size}.svg",
                        mediaType = "SVG",
                        formatExt = "svg",
                        sourceKind = "SVG_INLINE",
                        urlOrEntryPath = sourceFile,
                        inlineData = raw,
                        sizeBytes = raw.length.toLong()
                    )
                )
            }

            if (raw.contains("://")) {
                var matchedUrl = false
                for (m in FULL_URL_RE.findAll(raw)) {
                    matchedUrl = true
                    val foundUrl = m.value.trimEnd('.', ',', ';', ')', '"', '\'', '>', '\\')
                    if (ScopeRepository.onlyUserApps.get() && DeviceFilter.isDeviceOsNoiseUrl(foundUrl)) continue

                    registerBaseCandidate(foundUrl)
                    val host = PatternEngine.extractHost(foundUrl).lowercase()
                    if (discoveredWebsites.size < 12 && (foundUrl.contains("privacy", true) || foundUrl.contains("terms", true) || foundUrl.contains("support", true) || foundUrl.count { it == '/' } <= 3)) {
                        if (!SdkNoiseFilter.isAdOrSdkHost(foundUrl)) {
                            discoveredWebsites.add(foundUrl)
                        }
                    }

                    val guessedMethod = if (foundUrl.contains("search", true) || foundUrl.contains("login", true) || foundUrl.contains("auth", true) || foundUrl.contains("chat", true)) "POST" else methodTag
                    val isApiUrl = PatternEngine.isApi(foundUrl, guessedMethod)
                    val attachHeaders = if (isApiUrl) HashMap(defaultHeaders) else emptyMap()
                    emitFinding(guessedMethod, foundUrl, sourceFile, reqHeaders = attachHeaders)
                    if (isLikelyFirstPartyBase(foundUrl)) {
                        val pathOnly = foundUrl.substringAfter("://").substringAfter("/", "")
                        if (pathOnly.isNotBlank() && !pathOnly.endsWith(".html", true) && !pathOnly.endsWith(".png", true)) {
                            addFirstPartyBlueprint(
                                FirstPartyApiEndpoint(
                                    packageName = packageName,
                                    appName = appName,
                                    host = host,
                                    path = "/$pathOnly",
                                    fullUrl = foundUrl,
                                    method = if (guessedMethod in setOf("GET", "POST", "PUT", "DELETE", "PATCH")) guessedMethod else "GET",
                                    className = sourceFile,
                                    methodName = methodTag,
                                    headers = defaultHeaders.keys.take(6),
                                    sourceDex = sourceFile
                                )
                            )
                        }
                    }
                    if (isApiUrl && isLikelyFirstPartyBase(foundUrl) && probeCandidates.size < 32 && !foundUrl.contains("{") && !foundUrl.contains("%s")) {
                        val pMethod = if (guessedMethod == "POST") "POST" else "GET"
                        val pBody = if (pMethod == "POST" && foundUrl.contains("search", true)) "{\"keyword\":\"test\",\"size\":15}" else ""
                        probeCandidates.add(Triple(pMethod, foundUrl, pBody))
                    }
                }
                if (!matchedUrl && DEEPLINK_RE.matches(raw)) {
                    val scheme = raw.substringBefore("://").lowercase()
                    if (scheme !in EXCLUDED_SCHEMES) {
                        if (discoveredDeepLinks.size < 40) discoveredDeepLinks.add(raw)
                        emitFinding("LINK", raw, sourceFile, setOf("DEEPLINK"))
                    }
                }
            } else if (raw.length in 5..160 && !raw.contains(" ") && RETROFIT_API_PATH_RE.matches(raw)) {
                val normalized = if (raw.startsWith("/")) raw else "/$raw"
                val guessedMethod = if (normalized.contains("search", true) || normalized.contains("smartSearch", true) || normalized.contains("create", true) || normalized.contains("post", true) || normalized.contains("login", true) || normalized.contains("chat", true) || normalized.contains("ask", true)) "POST" else "GET"
                if (discoveredRelativeRoutes.size < 500) discoveredRelativeRoutes.add(Triple(normalized, guessedMethod, sourceFile))
                emitFinding(guessedMethod, normalized, sourceFile, setOf("API"), reqHeaders = HashMap(defaultHeaders))
            } else if (B64_CANDIDATE_RE.matches(raw)) {
                try {
                    val decoded = String(Base64.decode(raw, Base64.DEFAULT), Charsets.UTF_8)
                    if (decoded.contains("https://") || decoded.contains("http://") || decoded.contains("api", true) || decoded.contains("token", true)) {
                        ScopeRepository.addDecodedStrings(listOf(DecodedStringFinding(packageName, appName, "base64", raw.take(60), decoded.take(600), sourceFile)))
                        for (m in FULL_URL_RE.findAll(decoded)) {
                            registerBaseCandidate(m.value)
                            emitFinding("B64", m.value, "decoded:$sourceFile", setOf("API"), reqHeaders = HashMap(defaultHeaders))
                        }
                        for (s in PatternEngine.scanSecrets(decoded, "decoded:$sourceFile")) {
                            emitFinding("KEY", "${s.name}: ${s.value}", "decoded:$sourceFile", setOf("SECRET"), respBody = decoded.take(1000))
                        }
                    }
                } catch (_: Exception) {}
            }

            if (raw.length >= 10) {
                for (s in PatternEngine.scanSecrets(raw, sourceFile)) {
                    emitFinding("KEY", "${s.name}: ${s.value}", sourceFile, setOf("SECRET"), respBody = raw.take(1200))
                }
                if (raw.contains('@') && raw.length <= 180) {
                    for (p in PatternEngine.scanPii(raw, sourceFile)) {
                        if (p.name == "Email") {
                            if (discoveredEmails.size < 10) discoveredEmails.add(p.value)
                            emitFinding("PII", "${p.name}: ${p.value}", sourceFile, setOf("PII"))
                        }
                    }
                }
                if (raw.startsWith("#") && HEX_COLOR_RE.matches(raw) && discoveredColors.size < 40) discoveredColors.add(raw)
            }
        }

        for (apk in apkFiles) {
            try {
                ZipFile(apk).use { zip ->
                    val entries = zip.entries()
                    var assetTextCount = 0
                    var nativeSoCount = 0
                    val candidateMedia = ArrayList<Triple<String, Long, String>>()

                    while (entries.hasMoreElements()) {
                        val ze = entries.nextElement()
                        if (ze.isDirectory) continue
                        val name = ze.name
                        checkAtlasKeyword(name)
                        val ext = name.substringAfterLast('.', "").lowercase()

                        if (ze.size in 16..(2 * 1024 * 1024) && rawKeystoreEntries.size < 24) {
                            val checkPotentialCert = ext in setOf("pfx", "p12", "pkcs12", "bks", "jks", "keystore", "truststore", "uber", "pem", "crt", "cer", "der", "key", "p8", "pub", "jwk") ||
                                ((name.startsWith("res/") || name.startsWith("assets/") || name.contains("cert", true) || name.contains("pfx", true) || name.contains("mtls", true)) && ext !in MEDIA_FILE_EXT && ext !in setOf("xml", "js", "css", "html", "htm", "ttf", "otf", "woff", "woff2", "so", "dex", "9") && !name.endsWith(".9.png") && ze.size <= 768 * 1024)
                            if (checkPotentialCert) {
                                try {
                                    val cBytes = zip.getInputStream(ze).use { it.readBytes() }
                                    val fmt = MtlsKeystoreExtractor.detectKeystoreFormat(name, cBytes)
                                    if (fmt != null) {
                                        rawKeystoreEntries.add(Triple(apk.absolutePath, name, fmt to cBytes))
                                    }
                                } catch (_: Exception) {}
                            }
                        }

                        val isFlutterAppSo = name.endsWith("/libapp.so") || name == "libapp.so"
                        val isRnBundle = name.endsWith("index.android.bundle") || name.endsWith(".bundle")
                        val isInterestingSo = name.startsWith("lib/") && name.endsWith(".so") && !SdkNoiseFilter.isThirdPartyNativeLib(name) && ze.size in 1024..(16 * 1024 * 1024)
                        if ((isFlutterAppSo || isRnBundle || isInterestingSo) && nativeScanTargets.size < 14) {
                            nativeScanTargets.add(apk.absolutePath to name)
                        }

                        val mType = MEDIA_FILE_EXT[ext]
                        val shortFileName = name.substringAfterLast('/').lowercase()
                        val isFrameworkUiIcon = shortFileName.startsWith("abc_") ||
                            shortFileName.startsWith("common_") ||
                            shortFileName.startsWith("mtrl_") ||
                            shortFileName.startsWith("design_") ||
                            shortFileName.startsWith("googleg_") ||
                            shortFileName.startsWith("ic_m3_") ||
                            shortFileName.startsWith("notification_") ||
                            shortFileName.startsWith("tooltip_") ||
                            shortFileName.startsWith("avd_") ||
                            shortFileName.startsWith("ic_clock_") ||
                            shortFileName.startsWith("ic_keyboard_") ||
                            shortFileName.startsWith("ic_search_") ||
                            shortFileName.startsWith("ic_clear_") ||
                            shortFileName.startsWith("btn_checkbox_") ||
                            shortFileName.startsWith("btn_radio_") ||
                            name.startsWith("res/drawable-ldrtl")
                        if (mType != null && !isFrameworkUiIcon && !name.endsWith(".9.png") && ze.size in 1200..(18 * 1024 * 1024)) {
                            candidateMedia.add(Triple(name, ze.size, mType))
                        }

                        if (ext in setOf("ttf", "otf") && designItems.size < 70) {
                            designItems.add(DesignAssetItem(packageName, appName, "FONT", name.substringAfterLast('/'), name, name))
                        }
                        if (ext in setOf("html", "htm", "css") && ze.size < 2 * 1024 * 1024 && designItems.size < 70) {
                            val snippet = try { zip.getInputStream(ze).use { String(it.readBytes(), Charsets.UTF_8).take(12000) } } catch (_: Exception) { "" }
                            designItems.add(DesignAssetItem(packageName, appName, ext.uppercase(), name.substringAfterLast('/'), snippet, name))
                        }

                        if (sourceItems.size < 240 && (name == "AndroidManifest.xml" || name.endsWith(".dex") || name.startsWith("assets/") || name.startsWith("res/raw/") || name.startsWith("res/xml/") || name.startsWith("META-INF/"))) {
                            val group = when {
                                name == "AndroidManifest.xml" -> "MANIFEST"
                                name.endsWith(".dex") -> "DEX"
                                name.startsWith("assets/") -> "ASSETS"
                                name.startsWith("res/raw/") -> "RAW"
                                name.startsWith("res/xml/") -> "XML"
                                else -> "META-INF"
                            }
                            sourceItems.add(ApkSourceFileItem(packageName, appName, apk.absolutePath, name, ze.size, group))
                        }

                        when {
                            name.endsWith(".dex") && !name.contains("/") -> {
                                if (pendingDexEntries.size < 40) {
                                    pendingDexEntries.add(apk to name)
                                }
                            }
                            name == "AndroidManifest.xml" || name == "resources.arsc" -> {
                                val mTag = if (name == "AndroidManifest.xml") "MFST" else "ARSC"
                                val binBytes = zip.getInputStream(ze).use { input ->
                                    DexRetrofitParser.readStreamToBytes(input, maxBytes = 18 * 1024 * 1024)
                                }
                                if (name == "AndroidManifest.xml" && rawManifestBytes == null) rawManifestBytes = binBytes
                                if (name == "resources.arsc" && rawArscBytes == null) rawArscBytes = binBytes
                                DexStringParser.extractBinaryXmlAndArscStrings(ByteArrayInputStream(binBytes)) { str -> inspectStringCandidate(str, name, mTag) }
                            }
                            name.startsWith("res/xml/") && name.endsWith(".xml") && ze.size in 16..(256 * 1024) -> {
                                try {
                                    val xmlBytes = zip.getInputStream(ze).use { it.readBytes() }
                                    val secXml = BinaryResourceExtractor.parseResXmlSecurityConfig(xmlBytes)
                                    secXml.domains.forEach { dom ->
                                        registerBaseCandidate("https://$dom")
                                        emitFinding("SSL-XML", "https://$dom", name, setOf("API", "NET"), HashMap(defaultHeaders))
                                    }
                                    if (secXml.pins.isNotEmpty() || secXml.domains.isNotEmpty() || name.contains("network", true) || name.contains("security", true)) {
                                        val xmlFindings = ArrayList<CryptoSslFinding>()
                                        secXml.pins.forEach { p ->
                                            xmlFindings.add(CryptoSslFinding(packageName, appName, "SSL-PIN", "NetworkSecurityConfig Pin", name, certSha256Pin = p, detail = "Pin SSL en $name: $p\nDominios: ${secXml.domains.joinToString(", ")}\nTrustsUserCA: ${secXml.trustsUserCerts}"))
                                        }
                                        if (xmlFindings.isEmpty() && (name.contains("network", true) || name.contains("security", true))) {
                                            xmlFindings.add(CryptoSslFinding(packageName, appName, "SSL-CONFIG", "NetworkSecurityConfig", name, detail = "Dominios: ${secXml.domains.joinToString(", ")}\nTrustsUserCA: ${secXml.trustsUserCerts}\nCleartextHint: ${secXml.cleartextAllowed}"))
                                        }
                                        if (xmlFindings.isNotEmpty()) ScopeRepository.addCryptoSslFindings(xmlFindings)
                                    }
                                    secXml.rawStrings.forEach { rs -> inspectStringCandidate(rs, name, "XML") }
                                } catch (_: Throwable) {}
                            }
                            (ext in setOf("db", "sqlite", "sqlite3", "realm", "bin", "dat")) && (name.startsWith("assets/") || name.startsWith("res/raw/")) && ze.size in 64..(10 * 1024 * 1024) -> {
                                try {
                                    zip.getInputStream(ze).use { input ->
                                        DexStringParser.extractNativePrintableStrings(input, maxBytes = 6 * 1024 * 1024) { str ->
                                            inspectStringCandidate(str, name, "DB")
                                        }
                                    }
                                } catch (_: Throwable) {}
                            }
                            (name.startsWith("assets/") || name.startsWith("res/raw/")) && ze.size in 12..(5 * 1024 * 1024) -> {
                                if (ext in TEXT_ASSET_EXT && assetTextCount < 350) {
                                    assetTextCount++
                                    zip.getInputStream(ze).use { input ->
                                        DexStringParser.extractTextStreamLines(input) { text ->
                                            if (ext == "json" && text.contains("\"fr\":") && text.contains("\"layers\":")) return@extractTextStreamLines
                                            if (ext == "svg") {
                                                embeddedMedia.add(
                                                    MediaAssetItem("apk|$packageName|$name", packageName, appName, name.substringAfterLast('/'), "SVG", "svg", "SVG_INLINE", name, apk.absolutePath, text, ze.size)
                                                )
                                            }
                                            if (ext == "html" || ext == "htm") {
                                                try {
                                                    val doc = Jsoup.parse(text)
                                                    doc.select("img[src], video[src], source[src], script[src], link[href], a[href]").forEach { el ->
                                                        val u = el.attr("src").ifBlank { el.attr("href") }
                                                        if (u.startsWith("http://", true) || u.startsWith("https://", true)) {
                                                            registerBaseCandidate(u)
                                                            emitFinding("HTML", u, name, reqHeaders = HashMap(defaultHeaders))
                                                        }
                                                    }
                                                } catch (_: Exception) {}
                                            }
                                            for (m in FULL_URL_RE.findAll(text)) {
                                                registerBaseCandidate(m.value)
                                                emitFinding("ASSET", m.value, name, reqHeaders = HashMap(defaultHeaders))
                                            }
                                            for (rm in Regex("""["'](/[a-zA-Z0-9_\-.]+/[a-zA-Z0-9_\-./{}:?=&%]{1,120})["']""").findAll(text)) {
                                                val p = rm.groupValues[1]
                                                if (RETROFIT_API_PATH_RE.matches(p) && discoveredRelativeRoutes.size < 500) {
                                                    val gm = if (p.contains("search", true) || p.contains("login", true) || p.contains("chat", true)) "POST" else "GET"
                                                    discoveredRelativeRoutes.add(Triple(p, gm, name))
                                                }
                                            }
                                            for (m in PatternEngine.BASE64_DATA_URI_RE.findAll(text)) {
                                                val full = m.value.take(240000)
                                                val bExt = m.groupValues[2].lowercase().substringBefore("+")
                                                embeddedMedia.add(
                                                    MediaAssetItem("b64|$packageName|${full.hashCode()}", packageName, appName, "asset_${name.substringAfterLast('/')}.$bExt", if (bExt == "svg") "SVG" else if (bExt == "gif") "GIF" else "BASE64", bExt, "BASE64", name, "", full, full.length.toLong())
                                                )
                                            }
                                            for (s in PatternEngine.scanSecrets(text, name)) emitFinding("KEY", "${s.name}: ${s.value}", name, setOf("SECRET"), respBody = text.take(1500))
                                            for (p in PatternEngine.scanPii(text, name)) emitFinding("PII", "${p.name}: ${p.value}", name, setOf("PII"))
                                            val ids = PatternEngine.extractSessionIds(text, name, appName, packageName)
                                            if (ids.isNotEmpty()) ScopeRepository.addSessionIds(ids)
                                            MtlsKeystoreExtractor.extractPasswordCandidatesFromText(text, labeledPwdCandidates, "asset:$name")
                                            for ((tokName, tokVal) in MtlsKeystoreExtractor.extractAuthTokenCandidatesFromText(text)) {
                                                if (SdkNoiseFilter.isValidAuthTokenCandidate(tokVal)) {
                                                    emitFinding("TOK", "$tokName: $tokVal", name, setOf("TOKEN", "SECRET"), reqHeaders = mapOf("authorization" to tokVal))
                                                }
                                            }
                                            val assetRealCreds = RealTokenApiKeyEngine.scanText(text, packageName, appName, "APK_ASSET", name)
                                            if (assetRealCreds.isNotEmpty()) realCredsFound.addAll(assetRealCreds)
                                            val risks = PatternEngine.scanAuditRisks(appName, packageName, text, name)
                                            if (risks.isNotEmpty()) ScopeRepository.addSecurityAudits(risks)
                                            val obf = SmartDecoder.findObfuscatedStrings(text)
                                            if (obf.isNotEmpty()) {
                                                ScopeRepository.addDecodedStrings(obf.map { (m, enc, dec) -> DecodedStringFinding(packageName, appName, m, enc, dec, name) })
                                                obf.forEach { (_, _, dec) ->
                                                    for (m in FULL_URL_RE.findAll(dec)) {
                                                        registerBaseCandidate(m.value)
                                                        emitFinding("DEC", m.value, "decoded:$name", setOf("API"), HashMap(defaultHeaders))
                                                    }
                                                    for (s in PatternEngine.scanSecrets(dec, "decoded:$name")) emitFinding("KEY", "${s.name}: ${s.value}", "decoded:$name", setOf("SECRET"), respBody = dec.take(1000))
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            includeNativeSo && name.startsWith("lib/") && name.endsWith(".so") && nativeSoCount < 8 && ze.size < 14 * 1024 * 1024 -> {
                                nativeSoCount++
                                zip.getInputStream(ze).use { input ->
                                    DexStringParser.extractNativePrintableStrings(input) { str -> inspectStringCandidate(str, name, "SO") }
                                }
                            }
                        }
                    }

                    candidateMedia.sortWith(compareBy<Triple<String, Long, String>> { it.third != "VIDEO" && it.third != "GIF" && it.third != "SVG" }.thenByDescending { it.second })
                    candidateMedia.take(160).forEach { (entryPath, sz, mType) ->
                        val ext = entryPath.substringAfterLast('.', "png").lowercase()
                        embeddedMedia.add(
                            MediaAssetItem("apk|$packageName|$entryPath", packageName, appName, entryPath.substringAfterLast('/'), mType, ext, "APK", entryPath, apk.absolutePath, "", sz)
                        )
                    }
                }
            } catch (_: Throwable) {}
        }

        if (sourceItems.isNotEmpty()) ScopeRepository.addSourceFiles(sourceItems)

        var arscIdMap: Map<Int, String> = emptyMap()
        rawArscBytes?.let { ab ->
            runCatching {
                val arscRes = BinaryResourceExtractor.parseResourcesArsc(ab, packageName, appName)
                arscIdMap = arscRes.idToString
                if (arscRes.entries.isNotEmpty()) {
                    arscResFound.addAll(arscRes.entries)
                    realCredsFound.addAll(RealTokenApiKeyEngine.extractFromArscResources(arscRes.entries, packageName, appName))
                    arscRes.entries.forEach { re ->
                        if (re.value.startsWith("http://", true) || re.value.startsWith("https://", true)) {
                            registerBaseCandidate(re.value)
                            emitFinding("RES", re.value, "resources.arsc:${re.name}", setOf("API"), HashMap(defaultHeaders))
                        }
                        if (re.name.contains("pass", true) || re.name.contains("pfx", true) || re.name.contains("pwd", true) || re.name.contains("secret", true)) {
                            labeledPwdCandidates.add(0, re.value to "arsc:${re.name}")
                        }
                    }
                }
            }
            rawArscBytes = null
        }

        rawManifestBytes?.let { mb ->
            runCatching {
                val mfstRes = BinaryResourceExtractor.parseBinaryManifest(mb, arscIdMap, packageName, appName)
                if (mfstRes.metaEntries.isNotEmpty()) {
                    manifestMetaFound.addAll(mfstRes.metaEntries)
                    realCredsFound.addAll(RealTokenApiKeyEngine.extractFromManifestMeta(mfstRes.metaEntries, packageName, appName))
                    mfstRes.metaEntries.forEach { me ->
                        if (me.value.startsWith("http://", true) || me.value.startsWith("https://", true)) {
                            registerBaseCandidate(me.value)
                            emitFinding("META", me.value, "AndroidManifest:${me.name}", setOf("API"), HashMap(defaultHeaders))
                        }
                    }
                }
                mfstRes.deepLinks.forEach { dl ->
                    emitFinding("LINK", dl, "AndroidManifest.xml", setOf("API"), HashMap(defaultHeaders))
                }
            }
            rawManifestBytes = null
        }

        if (manifestMetaFound.isNotEmpty()) ScopeRepository.addManifestMetadata(manifestMetaFound)
        if (arscResFound.isNotEmpty()) ScopeRepository.addArscResources(arscResFound)

        val dexByApk = pendingDexEntries.groupBy({ it.first }, { it.second })
        for ((srcApk, dexNames) in dexByApk) {
            try {
                ZipFile(srcApk).use { zip ->
                    for (dexName in dexNames) {
                        val ze = zip.getEntry(dexName) ?: continue
                        dexCount++
                        val dexBytes = try {
                            zip.getInputStream(ze).use { input -> DexRetrofitParser.readStreamToBytes(input, maxBytes = 24 * 1024 * 1024) }
                        } catch (_: Throwable) {
                            continue
                        }

                        val filteredStrings = ArrayList<String>(1024)
                        val allStringsForNeighbors = ArrayList<String>(4096)
                        runCatching {
                            DexStringParser.extractDexStrings(ByteArrayInputStream(dexBytes)) { s ->
                                if (allStringsForNeighbors.size < 35000) allStringsForNeighbors.add(s)
                                if (s.length in 4..4000 && (
                                    s.contains("://") || s.startsWith("/") || s.contains("/") ||
                                    s.contains("user-agent", true) || s.contains("authorization", true) ||
                                    s.contains("api", true) || s.contains("token", true) ||
                                    s.contains("key", true) || s.contains("secret", true) ||
                                    s.contains("http", true) || s.contains("x-", true) ||
                                    s.contains("@") || s.startsWith("#") || s.startsWith("data:", true) ||
                                    s.contains("TrustManager", true) || s.contains("okhttp", true) ||
                                    s.contains("AES", false) || s.contains("RSA/", true) ||
                                    s.contains("HmacSHA", true) || s.contains("sha256/", false) ||
                                    s.contains("CertificatePinner", false) || s.contains("SecretKeySpec", false) ||
                                    s.contains("PBKDF2", true) || s.contains("retrofit", true) ||
                                    s.contains("firebase", true) || s.contains("stripe", true) ||
                                    s.contains("lottie", true)
                                )) {
                                    filteredStrings.add(s)
                                }
                            }
                        }

                        val neighborPwds = LinkedHashSet<String>()
                        runCatching { MtlsKeystoreExtractor.collectDexNeighborPasswordCandidates(allStringsForNeighbors, neighborPwds) }
                        allStringsForNeighbors.clear()

                        val routeSweep = runCatching {
                            DexRetrofitParser.extractExactRoutesFromDex(dexBytes)
                        }.getOrNull()

                        val mtlsRes = runCatching {
                            DexMtlsBytecodeAnalyzer.analyzeDex(dexBytes, dexName, packageName, appName)
                        }.getOrNull()

                        if (mtlsRes != null) {
                            labeledPwdCandidates.addAll(mtlsRes.prioritizedPasswordCandidates)
                            if (mtlsRes.constants.isNotEmpty()) {
                                dexConstantsFound.addAll(mtlsRes.constants)
                                ScopeRepository.addDexConstants(mtlsRes.constants)
                            }
                            if (mtlsRes.methodTraces.isNotEmpty()) {
                                mtlsTracesFound.addAll(mtlsRes.methodTraces)
                                ScopeRepository.addMtlsMethodTraces(mtlsRes.methodTraces)
                            }
                            mtlsRes.firstPartyEndpoints.forEach { fpEp ->
                                registerBaseCandidate(fpEp.fullUrl)
                                addFirstPartyBlueprint(fpEp)
                                val hdrMap = HashMap(defaultHeaders)
                                fpEp.headers.forEach { h -> if (!hdrMap.containsKey(h.lowercase())) hdrMap[h.lowercase()] = "(detectado en ${fpEp.className.substringAfterLast('.')})" }
                                val bodyHint = if (fpEp.bodyKeys.isNotEmpty() && fpEp.method == "POST") {
                                    "{\n" + fpEp.bodyKeys.take(10).joinToString(",\n") { k -> "  \"$k\": \"\"" } + "\n}"
                                } else ""
                                emitFinding(fpEp.method, fpEp.fullUrl, "1P-DEX:${fpEp.className.substringAfterLast('.')}", setOf("API"), hdrMap, bodyHint)
                            }
                            mtlsRes.discoveredTokens.forEach { (tkSrc, tkVal) ->
                                if (SdkNoiseFilter.isValidAuthTokenCandidate(tkVal)) {
                                    emitFinding("TOK", "$tkSrc: $tkVal", dexName, setOf("TOKEN", "SECRET"), reqHeaders = mapOf("authorization" to tkVal))
                                }
                            }
                            mtlsRes.discoveredUrls.forEach { u ->
                                registerBaseCandidate(u)
                                emitFinding("DEX", u, "mTLS:$dexName", setOf("API"), HashMap(defaultHeaders))
                            }
                        }

                        nPwdsLoop@ for (p in neighborPwds) {
                            if (labeledPwdCandidates.size > 4000) break@nPwdsLoop
                            labeledPwdCandidates.add(p to "dex-neighbor:$dexName")
                        }

                        if (routeSweep != null) {
                            routeSweep.exactFullUrls.forEach { u ->
                                registerBaseCandidate(u)
                                emitFinding("DEX-URL", u, "Exact:$dexName", setOf("API"), HashMap(defaultHeaders))
                            }
                            routeSweep.exactRelativePaths.forEach { (rPath, rMethod) ->
                                if (discoveredRelativeRoutes.size < 500) {
                                    discoveredRelativeRoutes.add(Triple(rPath, rMethod, dexName))
                                }
                            }
                            routeSweep.signingHints.forEach { hint ->
                                if (dexConstantsFound.size < 450) {
                                    val dc = DexConstantFinding(packageName, appName, "SigningOrCrypto", "sign_hint", hint, dexName)
                                    dexConstantsFound.add(dc)
                                    ScopeRepository.addDexConstants(listOf(dc))
                                }
                            }
                            for (ep in routeSweep.retrofitEndpoints) {
                                if (deferredRetrofitRoutes.size < 500) {
                                    deferredRetrofitRoutes.add(dexName to ep)
                                }
                                val epHeaders = LinkedHashMap(defaultHeaders)
                                for (hRaw in ep.headers) {
                                    val cIdx = hRaw.indexOf(':')
                                    if (cIdx > 0) {
                                        val hk = hRaw.substring(0, cIdx).trim().lowercase()
                                        val hv = hRaw.substring(cIdx + 1).trim()
                                        epHeaders[hk] = hv
                                        discoveredHeaders.add(HeaderFinding(packageName, appName, hk, hv, "Retrofit:$dexName", ep.path))
                                    }
                                }
                                for (hp in ep.headerParams) {
                                    discoveredHeaders.add(HeaderFinding(packageName, appName, hp.lowercase(), "(parámetro @Header)", "Retrofit:$dexName", ep.path))
                                }
                                val querySuffix = if (ep.queryParams.isNotEmpty() && !ep.path.contains("?")) {
                                    "?" + ep.queryParams.joinToString("&") { "$it=sample" }
                                } else ""
                                val rawPath = ep.path.trim() + querySuffix
                                val bodyHint = if (ep.fieldParams.isNotEmpty()) {
                                    "{\n" + ep.fieldParams.joinToString(",\n") { fp -> "  \"$fp\": \"\"" } + "\n}"
                                } else if (ep.method == "POST" && rawPath.contains("search", true)) {
                                    "{\n  \"keyword\": \"test\",\n  \"size\": 20\n}"
                                } else ""
                                if (ep.isMultipart || ep.partParams.isNotEmpty()) {
                                    ScopeRepository.addUploads(
                                        listOf(
                                            MultipartUploadFinding(
                                                packageName = packageName,
                                                appName = appName,
                                                method = ep.method,
                                                url = rawPath,
                                                fileFields = ep.partParams.ifEmpty { listOf("file") },
                                                textFields = ep.fieldParams.associateWith { "field" },
                                                source = "Retrofit:$dexName"
                                            )
                                        )
                                    )
                                }
                                if (rawPath.startsWith("http://", true) || rawPath.startsWith("https://", true)) {
                                    registerBaseCandidate(rawPath)
                                    emitFinding(ep.method, rawPath, "Retrofit:$dexName", setOf("API"), epHeaders, bodyHint)
                                    if (probeCandidates.size < 60 && !rawPath.contains("{")) probeCandidates.add(Triple(ep.method, rawPath, bodyHint))
                                } else {
                                    val norm = if (rawPath.startsWith("/")) rawPath else "/$rawPath"
                                    if (discoveredRelativeRoutes.size < 500) discoveredRelativeRoutes.add(Triple(norm, ep.method, "Retrofit:$dexName"))
                                    emitFinding(ep.method, norm, "Retrofit:$dexName", setOf("API"), epHeaders, bodyHint)
                                }
                            }
                        }

                        val dexCredBuf = StringBuilder(4096)
                        for (s in filteredStrings) {
                            inspectStringCandidate(s, dexName, "DEX")
                            if (s.length in 14..320 && !s.startsWith("http", true)) {
                                dexCredBuf.append(s).append('\n')
                                if (dexCredBuf.length >= 4000) {
                                    val foundCreds = RealTokenApiKeyEngine.scanText(dexCredBuf.toString(), packageName, appName, "DEX_POOL", dexName)
                                    if (foundCreds.isNotEmpty()) realCredsFound.addAll(foundCreds)
                                    dexCredBuf.setLength(0)
                                }
                            }
                        }
                        if (dexCredBuf.isNotEmpty()) {
                            val foundCreds = RealTokenApiKeyEngine.scanText(dexCredBuf.toString(), packageName, appName, "DEX_POOL", dexName)
                            if (foundCreds.isNotEmpty()) realCredsFound.addAll(foundCreds)
                        }
                    }
                }
            } catch (_: Throwable) {}
        }

        val extraNeedles = ArrayList<String>()
        rawKeystoreEntries.forEach { (_, ep, _) ->
            extraNeedles.add(ep.substringAfterLast('/'))
            extraNeedles.add(ep.substringAfterLast('/').substringBeforeLast('.'))
        }
        discoveredBaseUrls.take(5).forEach { u ->
            val h = PatternEngine.extractHost(u)
            if (h.length >= 4) extraNeedles.add(h)
        }

        val sortedNativeTargets = nativeScanTargets.sortedByDescending { (_, n) ->
            when {
                n.endsWith("libapp.so") -> 10
                n.endsWith("index.android.bundle") -> 9
                n.contains(appSlug, true) -> 8
                else -> 3
            }
        }
        val maxNativeToScan = if (rawKeystoreEntries.isNotEmpty()) 8 else 4
        for ((srcApk, entryName) in sortedNativeTargets.take(maxNativeToScan)) {
            try {
                ZipFile(srcApk).use { z ->
                    val ze = z.getEntry(entryName) ?: return@use
                    z.getInputStream(ze).use { stream ->
                        val nRes = NativeMtlsScanner.scanStream(stream, entryName, extraNeedles)
                        labeledPwdCandidates.addAll(0, nRes.passwordCandidates.take(600))
                        nRes.urls.forEach { u ->
                            registerBaseCandidate(u)
                            emitFinding("NAT", u, entryName.substringAfterLast('/'), setOf("API"), HashMap(defaultHeaders))
                            if (isLikelyFirstPartyBase(u)) {
                                val host = PatternEngine.extractHost(u)
                                val p = u.substringAfter("://").substringAfter("/", "")
                                if (p.isNotBlank()) {
                                    addFirstPartyBlueprint(
                                        FirstPartyApiEndpoint(
                                            packageName = packageName,
                                            appName = appName,
                                            host = host,
                                            path = "/$p",
                                            fullUrl = u,
                                            method = "GET",
                                            className = "NativeBinary",
                                            methodName = entryName.substringAfterLast('/'),
                                            headers = defaultHeaders.keys.take(5),
                                            sourceDex = entryName
                                        )
                                    )
                                }
                            }
                        }
                        nRes.tokens.forEach { (tsrc, tval) ->
                            if (SdkNoiseFilter.isValidAuthTokenCandidate(tval)) {
                                emitFinding("TOK", "$tsrc: $tval", entryName.substringAfterLast('/'), setOf("TOKEN", "SECRET"), reqHeaders = mapOf("authorization" to tval))
                            }
                        }
                        if (nRes.contextSnippets.isNotEmpty()) {
                            val trace = MtlsMethodTrace(
                                packageName = packageName,
                                appName = appName,
                                className = "NativeBinary",
                                methodName = entryName.substringAfterLast('/'),
                                sourceDex = entryName,
                                referencedStrings = nRes.contextSnippets.take(20),
                                decodedPayloads = nRes.passwordCandidates.take(20).map { it.first }
                            )
                            mtlsTracesFound.add(trace)
                            ScopeRepository.addMtlsMethodTraces(listOf(trace))
                        }
                    }
                }
            } catch (_: Throwable) {}
        }

        val cleanBases = discoveredBaseUrls.filter { isLikelyFirstPartyBase(it) }
        val rankedBases = cleanBases.sortedByDescending { b ->
            val low = b.lowercase()
            var score = 0
            if (low.contains("://api.") || low.contains("://ai-api.") || low.contains("://mobile-api.") || low.contains("://cloud-api.")) score += 20
            if (appSlug.length >= 3 && low.contains(appSlug)) score += 15
            if (low.contains("api")) score += 8
            if (low.contains("cdn") || low.contains("static") || low.contains("img")) score -= 10
            score
        }
        val primaryBase = rankedBases.firstOrNull()

        if (primaryBase != null) {
            val baseClean = primaryBase.trimEnd('/')
            val primaryHost = PatternEngine.extractHost(baseClean)

            for ((dexName, ep) in deferredRetrofitRoutes) {
                val querySuffix = if (ep.queryParams.isNotEmpty() && !ep.path.contains("?")) {
                    "?" + ep.queryParams.joinToString("&") { "$it={$it}" }
                } else ""
                val full = if (ep.path.startsWith("http://", true) || ep.path.startsWith("https://", true)) {
                    ep.path + querySuffix
                } else {
                    val norm = if (ep.path.startsWith("/")) ep.path else "/${ep.path}"
                    "$baseClean$norm$querySuffix"
                }
                val host = PatternEngine.extractHost(full).ifBlank { primaryHost }
                val pathOnly = full.substringAfter("://").substringAfter("/", ep.path)
                addFirstPartyBlueprint(
                    FirstPartyApiEndpoint(
                        packageName = packageName,
                        appName = appName,
                        host = host,
                        path = if (pathOnly.startsWith("/")) pathOnly else "/$pathOnly",
                        fullUrl = full,
                        method = ep.method,
                        className = ep.className,
                        methodName = ep.methodName.ifBlank { "retrofitEndpoint" },
                        headers = (ep.headers + ep.headerParams).distinct(),
                        bodyKeys = (ep.fieldParams + ep.queryParams + ep.pathParams).distinct(),
                        sourceDex = "Retrofit:$dexName"
                    )
                )
            }

            for ((route, method, src) in discoveredRelativeRoutes.take(240)) {
                val combinedUrl = "$baseClean$route"
                val sampleBody = if (route.contains("search", true) || route.contains("smartSearch", true)) "{\n  \"keyword\": \"test\",\n  \"size\": 20\n}" else ""
                emitFinding(method, combinedUrl, "API+$src", setOf("API"), HashMap(defaultHeaders), sampleBody)
                addFirstPartyBlueprint(
                    FirstPartyApiEndpoint(
                        packageName = packageName,
                        appName = appName,
                        host = primaryHost,
                        path = route,
                        fullUrl = combinedUrl,
                        method = method,
                        className = src,
                        methodName = "dexRoute",
                        headers = defaultHeaders.keys.take(6),
                        sourceDex = src
                    )
                )
                if (probeCandidates.size < 60 && !combinedUrl.contains("{")) {
                    probeCandidates.add(Triple(method, combinedUrl, sampleBody))
                }
            }
        }

        dexConstantsFound.forEach { dc ->
            realCredsFound.addAll(RealTokenApiKeyEngine.scanText("${dc.fieldName}=\"${dc.value}\"", packageName, appName, "DEX_STATIC", "${dc.className}.${dc.fieldName}"))
        }
        if (realCredsFound.isNotEmpty()) ScopeRepository.addRealCredentials(realCredsFound)
        if (firstPartyEpsFound.isNotEmpty()) ScopeRepository.addFirstPartyEndpoints(firstPartyEpsFound)

        if (rawKeystoreEntries.isNotEmpty()) {
            val crackedKeystores = ArrayList<ClientKeystoreFinding>(rawKeystoreEntries.size)
            val cryptoItems = ArrayList<CryptoSslFinding>(rawKeystoreEntries.size)
            for ((srcApkPath, entryPath, fmtPair) in rawKeystoreEntries) {
                val (fmt, cBytes) = fmtPair
                val finding = MtlsKeystoreExtractor.inspectAndCrackKeystoreParallel(
                    context = context,
                    packageName = packageName,
                    appName = appName,
                    apkPath = srcApkPath,
                    entryPath = entryPath,
                    format = fmt,
                    bytes = cBytes,
                    labeledCandidates = labeledPwdCandidates
                )
                crackedKeystores.add(finding)
                val passStatus = if (finding.verifiedPassword != null) {
                    val keyFlag = if (finding.privateKeyUnlocked) "CLAVE PRIVADA DESBLOQUEADA ✓" else "Store abierto"
                    "PFX_PASS VERIFICADA: '${finding.verifiedPassword}' ($keyFlag · via ${finding.crackSource})"
                } else {
                    "Probadas (${finding.crackSource}) · Top candidatas: ${finding.candidatePasswords.take(6).joinToString(", ")}"
                }
                cryptoItems.add(
                    CryptoSslFinding(
                        packageName = packageName,
                        appName = appName,
                        category = "CLIENT-CERT",
                        title = "${finding.format} · ${finding.fileName}",
                        hostOrSource = finding.exportedPath.ifBlank { finding.entryPath },
                        certSubject = finding.certSubject,
                        certIssuer = finding.certIssuer,
                        certSha256Pin = finding.certSha256,
                        detail = "PFX_PATH (APK): ${finding.entryPath}\nPFX_EXPORTED: ${finding.exportedPath}\n$passStatus\nAliases: ${finding.aliases.joinToString(", ")}\nClave privada: ${finding.hasPrivateKey} (Unlocked: ${finding.privateKeyUnlocked})"
                    )
                )
                emitFinding(
                    "CERT",
                    "${finding.entryPath}${if (finding.verifiedPassword != null) " [PASS: ${finding.verifiedPassword}]" else ""}",
                    finding.format,
                    setOf("SECRET", "TOKEN"),
                    respBody = "PFX_PATH=${finding.entryPath}\nPFX_EXPORTED=${finding.exportedPath}\nPFX_PASS=${finding.verifiedPassword ?: finding.candidatePasswords.firstOrNull().orEmpty()}\nVERIFIED=${finding.verifiedPassword != null}\nPRIVATE_KEY_UNLOCKED=${finding.privateKeyUnlocked}\nSOURCE=${finding.crackSource}\nSubject=${finding.certSubject}"
                )
            }
            ScopeRepository.addClientKeystores(crackedKeystores)
            ScopeRepository.addCryptoSslFindings(cryptoItems)

            val unlockedKs = crackedKeystores.firstOrNull { it.privateKeyUnlocked && it.verifiedPassword != null && it.format == "PKCS12" }
            if (unlockedKs != null && ScopeRepository.liveProbeEnabled.get()) {
                val pfxBytes = MtlsKeystoreExtractor.readKeystoreBytesFromApk(unlockedKs.apkPath, unlockedKs.entryPath)
                if (pfxBytes != null) {
                    val mtlsUrls = firstPartyEpsFound.map { it.fullUrl }.distinct().take(4)
                    for (tUrl in mtlsUrls) {
                        val resMtls = MtlsKeystoreExtractor.probeUrlWithUnlockedPfx(pfxBytes, unlockedKs.verifiedPassword!!, tUrl, defaultHeaders)
                        if (resMtls != null) {
                            ScopeRepository.addEntry(
                                CaptureEntry(
                                    id = 0L,
                                    packageName = packageName,
                                    appName = appName,
                                    kind = "live-probe",
                                    method = "mTLS",
                                    url = tUrl,
                                    status = resMtls.first,
                                    sourceFile = "LIVE-mTLS-PFX",
                                    reqHeaders = HashMap(defaultHeaders),
                                    respHeaders = resMtls.second,
                                    respBody = resMtls.third,
                                    tags = setOf("API", "NET", "LIVE")
                                ),
                                deduplicate = false
                            )
                        }
                    }
                }
            }
        }

        defaultHeaders.forEach { (k, v) ->
            discoveredHeaders.add(0, HeaderFinding(packageName, appName, k, v, "Android-APK"))
        }
        ScopeRepository.addHeaders(discoveredHeaders)

        if (discoveredColors.isNotEmpty()) {
            designItems.add(DesignAssetItem(packageName, appName, "PALETTE", "Colores detectados (${discoveredColors.size})", discoveredColors.joinToString("\n"), "resources"))
        }
        if (designItems.isNotEmpty()) ScopeRepository.addDesignAssets(designItems)
        if (batch.isNotEmpty()) { ScopeRepository.addBatch(batch.toList()); batch.clear() }
        if (embeddedMedia.isNotEmpty()) { mediaCount += embeddedMedia.size; ScopeRepository.addMedia(embeddedMedia) }

        val atlasDetected = ArrayList<AtlasTechItem>()
        for ((group, techName, needles) in ATLAS_SIGNATURES) {
            val matched = needles.firstOrNull { atlasSignals.contains(it.lowercase()) }
            if (matched != null) atlasDetected.add(AtlasTechItem(group, techName, "Detectado via $matched", appName, packageName))
        }
        if (atlasDetected.isNotEmpty()) ScopeRepository.addAtlasItems(atlasDetected)

        ScopeRepository.putCreatorInfo(
            ApkCreatorInfo(
                packageName = packageName,
                appName = appName,
                versionName = versionName,
                versionCode = versionCode,
                minSdk = minSdk,
                targetSdk = targetSdk,
                firstInstallTime = firstInstall,
                lastUpdateTime = lastUpdate,
                apkSizeBytes = totalApkBytes,
                certSubject = certMeta.subject,
                certOrganization = certMeta.organization,
                certIssuer = certMeta.issuer,
                certSha256 = certMeta.sha256,
                certSha1 = certMeta.sha1,
                developerEmails = discoveredEmails.toList(),
                developerWebsites = discoveredWebsites.toList(),
                userAgentTemplate = detectedUserAgent,
                playStoreUrl = "https://play.google.com/store/apps/details?id=$packageName",
                permissions = permissions,
                activities = activities,
                services = services,
                receivers = receivers,
                providers = providers,
                deepLinks = discoveredDeepLinks.toList()
            )
        )

        val summary = AppScanSummary(
            packageName = packageName,
            appName = appName,
            versionName = versionName,
            scannedAt = System.currentTimeMillis(),
            totalFindings = seenLocal.size,
            apisCount = apisCount,
            secretsCount = secretsCount,
            tokensCount = tokensCount,
            mediaCount = mediaCount,
            headersCount = discoveredHeaders.size,
            dexFilesScanned = dexCount,
            apkPath = mainApkPath
        )
        return Triple(summary, probeCandidates, defaultHeaders)
    }
}
