package com.xrljosedv.nexusscope.model

import android.graphics.drawable.Drawable

data class SecretFinding(
    val name: String,
    val value: String,
    val severity: String,
    val source: String,
    val context: String = ""
)

data class PiiFinding(
    val name: String,
    val value: String,
    val severity: String,
    val source: String
)

data class TokenFinding(
    val name: String,
    val value: String,
    val type: String,
    val where: String,
    val appName: String = "",
    val packageName: String = "",
    val jwtHeader: String? = null,
    val jwtPayload: String? = null,
    val expired: Boolean? = null
)

data class HeaderFinding(
    val packageName: String,
    val appName: String,
    val name: String,
    val value: String,
    val source: String,
    val endpointHint: String = ""
)

data class SearchQueryFinding(
    val packageName: String,
    val appName: String,
    val paramName: String,
    val value: String,
    val url: String,
    val method: String = "GET"
)

data class SessionIdFinding(
    val name: String,
    val value: String,
    val kind: String,
    val source: String,
    val appName: String,
    val packageName: String
)

data class CookieItem(
    val name: String,
    val value: String,
    val domain: String,
    val isAuth: Boolean,
    val isJwt: Boolean,
    val isHttpOnlyHint: Boolean = false,
    val appName: String = "Mail/Web"
)

data class StorageItem(
    val key: String,
    val value: String,
    val type: String,
    val isAuth: Boolean,
    val isJwt: Boolean,
    val appName: String = "Mail/Web"
)

data class MediaAssetItem(
    val id: String,
    val packageName: String,
    val appName: String,
    val label: String,
    val mediaType: String,
    val formatExt: String,
    val sourceKind: String,
    val urlOrEntryPath: String,
    val apkPath: String = "",
    val inlineData: String = "",
    val sizeBytes: Long = 0L,
    val isLiveReal: Boolean = false,
    val httpStatus: Int = 0,
    val finalUrl: String = "",
    val mimeType: String = "",
    val width: Int = 0,
    val height: Int = 0,
    val isAnimated: Boolean = false,
    val cdnProvider: String = "",
    val sha256: String = "",
    val serverHeader: String = "",
    val cacheControl: String = "",
    val contextTitle: String = "",
    val authorOrSource: String = "",
    val shareUrl: String = "",
    val analyzedDeep: Boolean = false
)

data class ApkCreatorInfo(
    val packageName: String,
    val appName: String,
    val versionName: String,
    val versionCode: Long,
    val minSdk: Int,
    val targetSdk: Int,
    val firstInstallTime: Long,
    val lastUpdateTime: Long,
    val apkSizeBytes: Long,
    val certSubject: String,
    val certOrganization: String,
    val certIssuer: String,
    val certSha256: String,
    val certSha1: String,
    val developerEmails: List<String>,
    val developerWebsites: List<String>,
    val userAgentTemplate: String,
    val playStoreUrl: String,
    val permissions: List<String> = emptyList(),
    val activities: List<String> = emptyList(),
    val services: List<String> = emptyList(),
    val receivers: List<String> = emptyList(),
    val providers: List<String> = emptyList(),
    val deepLinks: List<String> = emptyList()
)

data class DeviceTelemetryInfo(
    val manufacturer: String,
    val brand: String,
    val model: String,
    val device: String,
    val androidVersion: String,
    val sdkInt: Int,
    val securityPatch: String,
    val abis: String,
    val batteryLevel: Int,
    val batteryStatus: String,
    val batteryTempC: Float,
    val batteryVoltageMv: Int,
    val batteryPlugType: String,
    val localIp: String,
    val publicIp: String,
    val networkType: String,
    val screenSpec: String,
    val cpuCores: Int,
    val ramSummary: String,
    val locale: String,
    val timezone: String,
    val defaultUserAgent: String
)

data class DesignAssetItem(
    val packageName: String,
    val appName: String,
    val kind: String,
    val title: String,
    val content: String,
    val sourceFile: String
)

data class ApkSourceFileItem(
    val packageName: String,
    val appName: String,
    val apkPath: String,
    val entryPath: String,
    val sizeBytes: Long,
    val group: String
)

data class SecurityAuditItem(
    val appName: String,
    val packageName: String,
    val severity: String,
    val label: String,
    val detail: String,
    val target: String
)

data class CorsFinding(
    val appName: String,
    val url: String,
    val acao: String,
    val acac: String?,
    val wildcard: Boolean,
    val danger: Boolean
)

data class SsrfFinding(
    val appName: String,
    val url: String,
    val param: String,
    val value: String
)

data class AntibotFinding(
    val name: String,
    val vendor: String,
    val severity: String
)

data class AtlasTechItem(
    val group: String,
    val name: String,
    val detail: String,
    val appName: String,
    val packageName: String
)

data class CaptureEntry(
    val id: Long,
    val packageName: String,
    val appName: String,
    val kind: String,
    val method: String,
    val url: String,
    val host: String = "",
    val status: Int = 0,
    val durationMs: Long = 0L,
    val sourceFile: String = "",
    val reqHeaders: Map<String, String> = emptyMap(),
    val reqBody: String = "",
    val respHeaders: Map<String, String> = emptyMap(),
    val respBody: String = "",
    val respContentType: String = "",
    val tags: Set<String> = emptySet(),
    val apiType: String? = null,
    val cdn: String? = null,
    val tunnelType: String? = null,
    val downloadCategory: String? = null,
    val captchaKind: String? = null,
    val sitekey: String? = null,
    val noiseCategory: String? = null,
    val secrets: List<SecretFinding> = emptyList(),
    val pii: List<PiiFinding> = emptyList(),
    val tokens: List<TokenFinding> = emptyList(),
    val antibots: List<AntibotFinding> = emptyList(),
    val timestamp: Long = System.currentTimeMillis()
)

data class AppScanSummary(
    val packageName: String,
    val appName: String,
    val versionName: String,
    val scannedAt: Long,
    val totalFindings: Int,
    val apisCount: Int,
    val secretsCount: Int,
    val tokensCount: Int,
    val mediaCount: Int,
    val headersCount: Int,
    val dexFilesScanned: Int,
    val apkPath: String = ""
)

data class InstalledAppInfo(
    val packageName: String,
    val appName: String,
    val versionName: String,
    val sourceDir: String,
    val isSystem: Boolean,
    val icon: Drawable? = null
)

data class JwtDecoded(
    val header: String,
    val payload: String,
    val expired: Boolean?
)

data class MultipartUploadFinding(
    val packageName: String,
    val appName: String,
    val method: String,
    val url: String,
    val fileFields: List<String>,
    val textFields: Map<String, String>,
    val source: String,
    val timestamp: Long = System.currentTimeMillis()
)

data class SignatureFinding(
    val packageName: String,
    val appName: String,
    val kind: String,
    val name: String,
    val sample: String,
    val method: String,
    val url: String
)

data class DecodedStringFinding(
    val packageName: String,
    val appName: String,
    val method: String,
    val encodedPreview: String,
    val decodedValue: String,
    val source: String
)

data class ScreenUiCapture(
    val packageName: String,
    val appName: String,
    val eventKind: String,
    val viewId: String,
    val className: String,
    val text: String,
    val timestamp: Long = System.currentTimeMillis()
)

data class RecognizedAppStatus(
    val packageName: String,
    val appName: String,
    val isOnScreen: Boolean,
    val liveCount: Int,
    val totalCount: Int,
    val lastSeenAt: Long = System.currentTimeMillis()
)

data class CryptoSslFinding(
    val packageName: String,
    val appName: String,
    val category: String,
    val title: String,
    val hostOrSource: String,
    val tlsVersion: String = "",
    val ja3Hash: String = "",
    val cipherSummary: String = "",
    val certSubject: String = "",
    val certIssuer: String = "",
    val certSha256Pin: String = "",
    val detail: String = "",
    val timestamp: Long = System.currentTimeMillis()
)

data class ClientKeystoreFinding(
    val id: String,
    val packageName: String,
    val appName: String,
    val apkPath: String,
    val entryPath: String,
    val fileName: String,
    val format: String,
    val sizeBytes: Long,
    val verifiedPassword: String? = null,
    val privateKeyUnlocked: Boolean = false,
    val crackSource: String = "",
    val exportedPath: String = "",
    val candidatePasswords: List<String> = emptyList(),
    val aliases: List<String> = emptyList(),
    val certSubject: String = "",
    val certIssuer: String = "",
    val validUntil: String = "",
    val certSha256: String = "",
    val hasPrivateKey: Boolean = false,
    val base64Content: String = "",
    val timestamp: Long = System.currentTimeMillis()
)

data class DexConstantFinding(
    val packageName: String,
    val appName: String,
    val className: String,
    val fieldName: String,
    val value: String,
    val sourceDex: String
)

data class MtlsMethodTrace(
    val packageName: String,
    val appName: String,
    val className: String,
    val methodName: String,
    val sourceDex: String,
    val referencedStrings: List<String>,
    val decodedPayloads: List<String>,
    val calledMethods: List<String> = emptyList(),
    val disassembly: List<String> = emptyList()
)

data class FirstPartyApiEndpoint(
    val packageName: String,
    val appName: String,
    val host: String,
    val path: String,
    val fullUrl: String,
    val method: String,
    val className: String,
    val methodName: String,
    val headers: List<String> = emptyList(),
    val bodyKeys: List<String> = emptyList(),
    val sourceDex: String = ""
)

data class AppEnvBundle(
    val packageName: String,
    val appName: String,
    val envPrefix: String,
    val aliasPrefixes: List<String>,
    val apiBase: String,
    val apiPath: String,
    val authToken: String,
    val pfxPath: String,
    val pfxExportedPath: String,
    val pfxPass: String,
    val pfxPassVerified: Boolean,
    val privateKeyUnlocked: Boolean,
    val crackSource: String,
    val allApiPaths: List<String>,
    val allAuthTokens: List<String>,
    val allPfxPaths: List<String>,
    val allPfxPasswords: List<String>,
    val jsObjectSnippet: String,
    val nodeJsSnippet: String,
    val dotenvSnippet: String
)

data class RealCredentialFinding(
    val id: String,
    val packageName: String,
    val appName: String,
    val category: String,
    val provider: String,
    val name: String,
    val value: String,
    val confidence: Int,
    val entropy: Double,
    val environment: String,
    val severity: String,
    val whereFound: String,
    val sourceFile: String,
    val context: String = "",
    val jwtHeader: String? = null,
    val jwtPayload: String? = null,
    val jwtExpired: Boolean? = null,
    val timestamp: Long = System.currentTimeMillis()
)

data class ManifestMetaEntry(
    val packageName: String,
    val appName: String,
    val tag: String,
    val name: String,
    val value: String
)

data class ArscResourceEntry(
    val packageName: String,
    val appName: String,
    val resourceIdHex: String,
    val resourceType: String,
    val name: String,
    val value: String
)

data class ExternalOsintInfo(
    val packageName: String,
    val appName: String,
    val playStoreUrl: String,
    val storeTitle: String = "",
    val developerName: String = "",
    val developerEmail: String = "",
    val developerWebsite: String = "",
    val privacyPolicyUrl: String = "",
    val category: String = "",
    val ratingText: String = "",
    val downloadsText: String = "",
    val shortDescription: String = "",
    val iconUrl: String = "",
    val screenshotUrls: List<String> = emptyList(),
    val promoVideoUrls: List<String> = emptyList(),
    val discoveredSocialUrls: List<String> = emptyList(),
    val discoveredExternalUrls: List<String> = emptyList(),
    val discoveredCreatorProfiles: List<String> = emptyList(),
    val fetchedAt: Long = System.currentTimeMillis()
)

data class HiddenWebFinding(
    val id: String,
    val source: String,
    val category: String,
    val url: String,
    val title: String = "",
    val statusCode: Int = 0,
    val detail: String = "",
    val packageName: String = "web.discovery",
    val appName: String = "Webs Ocultas",
    val timestamp: Long = System.currentTimeMillis()
)
