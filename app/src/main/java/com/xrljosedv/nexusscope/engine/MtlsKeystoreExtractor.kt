package com.xrljosedv.nexusscope.engine

import android.content.Context
import android.util.Base64
import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.model.ClientKeystoreFinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.io.ByteArrayInputStream
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicReference
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.brotli.BrotliInterceptor
import java.security.SecureRandom
import java.util.concurrent.TimeUnit
import java.util.zip.ZipFile
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

object MtlsKeystoreExtractor {

    private val bcProvider = BouncyCastleProvider()

    private val KEYSTORE_EXTS = mapOf(
        "pfx" to "PKCS12",
        "p12" to "PKCS12",
        "pkcs12" to "PKCS12",
        "bks" to "BKS",
        "uber" to "UBER",
        "jks" to "JKS",
        "keystore" to "JKS",
        "truststore" to "BKS",
        "pem" to "PEM",
        "crt" to "X509",
        "cer" to "X509",
        "der" to "X509",
        "key" to "PRIVATE_KEY",
        "p8" to "PKCS8_KEY",
        "pub" to "PUBLIC_KEY",
        "jwk" to "JWK"
    )

    private val PASSWORD_CONTEXT_RE = Regex(
        """(?:pfx|p12|pkcs12|keystore|truststore|bks|jks|cert|client[_-]?cert|mtls|ssl|passphrase)[A-Za-z0-9_.-]{0,24}(?:pass|password|pwd|secret|pin|key)?["']?\s*[:=]\s*["']([^"'\r\n]{1,120})["']""",
        RegexOption.IGNORE_CASE
    )

    private val KEYSTORE_TRIGGER_RE = Regex(
        """(?:\.pfx|\.p12|\.bks|\.jks|pkcs12|keystore|keymanagerfactory|trustmanagerfactory|sslcontext|pfx_pass|cert_pass|clientcert)""",
        RegexOption.IGNORE_CASE
    )

    private val AUTH_ASSIGN_RE = Regex(
        """(?:auth[_-]?token|access[_-]?token|api[_-]?token|bearer[_-]?token|client[_-]?token|zueira[_-]?auth|x-auth-token|x-api-key|authorization)["']?\s*[:=]\s*["']([A-Za-z0-9_.\-+/=: ]{8,300})["']""",
        RegexOption.IGNORE_CASE
    )

    fun detectKeystoreFormat(entryPath: String, bytes: ByteArray): String? {
        val low = entryPath.lowercase()
        if (low.startsWith("meta-inf/") && (low.endsWith(".rsa") || low.endsWith(".dsa") || low.endsWith(".ec") || low.endsWith(".sf") || low.endsWith(".mf"))) {
            return null
        }
        val ext = low.substringAfterLast('/', "").substringAfterLast('.', "")
        KEYSTORE_EXTS[ext]?.let { return it }

        if (bytes.size < 16) return null
        val b0 = bytes[0].toInt() and 0xFF
        val b1 = bytes[1].toInt() and 0xFF
        val b2 = bytes[2].toInt() and 0xFF
        val b3 = bytes[3].toInt() and 0xFF

        if (b0 == 0xFE && b1 == 0xED && b2 == 0xFE && b3 == 0xED) return "JKS"

        if (b0 == 0x00 && b1 == 0x00 && b2 == 0x00 && (b3 == 0x01 || b3 == 0x02) && bytes.size > 32) {
            val s0 = bytes[4].toInt() and 0xFF
            val s1 = bytes[5].toInt() and 0xFF
            val s2 = bytes[6].toInt() and 0xFF
            val s3 = bytes[7].toInt() and 0xFF
            if (s0 == 0 && s1 == 0 && s2 == 0 && (s3 == 16 || s3 == 20)) return "BKS"
        }

        val headText = String(bytes, 0, minOf(bytes.size, 256), Charsets.UTF_8)
        if (headText.contains("-----BEGIN ") && headText.contains("KEY-----")) return "PRIVATE_KEY"
        if (headText.contains("-----BEGIN CERTIFICATE-----")) return "PEM"

        if (b0 == 0x30 && (b1 == 0x82 || b1 == 0x81 || b1 == 0x83) && containsBytes(bytes, byteArrayOf(0x2A, 0x86.toByte(), 0x48, 0x86.toByte(), 0xF7.toByte(), 0x0D, 0x01, 0x07, 0x01))) {
            return "PKCS12"
        }

        // Support Base64-wrapped PKCS12/PFX stored inside res/raw/ or assets/
        val trimmedB64 = headText.trim()
        if (trimmedB64.startsWith("MII") && bytes.size <= 256 * 1024) {
            try {
                val decoded = Base64.decode(String(bytes, Charsets.US_ASCII).replace(Regex("\\s+"), ""), Base64.DEFAULT)
                if (decoded.size >= 32 && (decoded[0].toInt() and 0xFF) == 0x30 &&
                    containsBytes(decoded, byteArrayOf(0x2A, 0x86.toByte(), 0x48, 0x86.toByte(), 0xF7.toByte(), 0x0D, 0x01, 0x07, 0x01))
                ) {
                    return "PKCS12_B64"
                }
            } catch (_: Throwable) {}
        }

        return null
    }

    fun extractPasswordCandidatesFromText(text: String, out: MutableList<Pair<String, String>>, sourceTag: String = "text") {
        if (text.length < 4) return
        for (m in PASSWORD_CONTEXT_RE.findAll(text)) {
            val p = m.groupValues[1].trim()
            if (p.length in 1..120) out.add(p to sourceTag)
        }
    }

    fun extractAuthTokenCandidatesFromText(text: String): List<Pair<String, String>> {
        if (text.length < 10) return emptyList()
        val out = ArrayList<Pair<String, String>>()
        val seen = HashSet<String>()
        for (m in AUTH_ASSIGN_RE.findAll(text)) {
            val v = m.groupValues[1].trim()
            if (v.length >= 8 && !PatternEngine.isFalsePositive(v) && seen.add(v)) {
                out.add("AUTH_TOKEN" to v)
            }
        }
        return out
    }

    fun collectDexNeighborPasswordCandidates(allDexStrings: List<String>, out: MutableSet<String>) {
        val n = allDexStrings.size
        for (i in 0 until n) {
            val s = allDexStrings[i]
            if (s.length in 3..180 && KEYSTORE_TRIGGER_RE.containsMatchIn(s)) {
                val from = maxOf(0, i - 14)
                val to = minOf(n - 1, i + 14)
                for (j in from..to) {
                    if (j == i) continue
                    val cand = allDexStrings[j].trim()
                    if (isPlausiblePassword(cand)) {
                        out.add(cand)
                        if (out.size >= 300) return
                    }
                }
            }
        }
    }

    fun isPlausiblePassword(s: String): Boolean = SdkNoiseFilter.isValidPasswordCandidate(s) && s.length >= 3

    private fun legacyIsPlausiblePassword(s: String): Boolean {
        if (s.length !in 3..72) return false
        if (s.contains('\n') || s.contains('\r') || s.contains("://")) return false
        if (s.startsWith("L") && s.endsWith(";") && s.contains('/')) return false
        if (s.startsWith("android.") || s.startsWith("androidx.") || s.startsWith("java.") || s.startsWith("kotlin.")) return false
        if (s.startsWith("com.google.") || s.startsWith("com.android.")) return false
        if (s.count { it == '/' } >= 2 || s.count { it == ' ' } >= 3) return false
        return true
    }

    private data class CrackSuccess(
        val password: String,
        val source: String,
        val privateKeyUnlocked: Boolean,
        val aliases: List<String>,
        val subject: String,
        val issuer: String,
        val validUntil: String,
        val sha256: String,
        val hasPrivateKey: Boolean
    )

    suspend fun inspectAndCrackKeystoreParallel(
        context: Context,
        packageName: String,
        appName: String,
        apkPath: String,
        entryPath: String,
        format: String,
        bytes: ByteArray,
        labeledCandidates: List<Pair<String, String>>
    ): ClientKeystoreFinding {
        val fileName = entryPath.substringAfterLast('/')
        val effectiveFormat = if (format == "PKCS12_B64") "PKCS12" else format
        val effectiveBytes = if (format == "PKCS12_B64") {
            try {
                Base64.decode(String(bytes, Charsets.US_ASCII).replace(Regex("\\s+"), ""), Base64.DEFAULT)
            } catch (_: Throwable) {
                bytes
            }
        } else bytes
        val b64 = if (effectiveBytes.size <= 96 * 1024) Base64.encodeToString(effectiveBytes, Base64.NO_WRAP) else ""

        // Auto-export client keystore/PFX to Downloads/NexusScope/Certs so user has immediate real PFX_PATH!
        val exportedPath = try {
            val cleanApp = appName.replace(Regex("[^A-Za-z0-9_-]"), "_").take(24)
            val cleanName = fileName.replace(Regex("[^A-Za-z0-9._-]"), "_")
            val finalName = "${cleanApp}_$cleanName"
            ScopeRepository.exportBinaryToDownloads(context, finalName, "application/x-pkcs12", effectiveBytes, "NexusScope/Certs") ?: ""
        } catch (_: Exception) {
            ""
        }

        if (format == "X509" || format == "PEM") {
            try {
                val cf = CertificateFactory.getInstance("X.509")
                val cert = cf.generateCertificate(ByteArrayInputStream(bytes)) as? X509Certificate
                if (cert != null) {
                    val sha256 = sha256Hex(cert.encoded)
                    return ClientKeystoreFinding(
                        id = "cert|$packageName|$entryPath",
                        packageName = packageName,
                        appName = appName,
                        apkPath = apkPath,
                        entryPath = entryPath,
                        fileName = fileName,
                        format = format,
                        sizeBytes = bytes.size.toLong(),
                        exportedPath = exportedPath,
                        certSubject = cert.subjectX500Principal?.name ?: "",
                        certIssuer = cert.issuerX500Principal?.name ?: "",
                        validUntil = cert.notAfter?.toString() ?: "",
                        certSha256 = sha256,
                        hasPrivateKey = String(bytes, 0, minOf(bytes.size, 256), Charsets.UTF_8).contains("PRIVATE KEY"),
                        base64Content = b64
                    )
                }
            } catch (_: Exception) {
            }
        }

        if (effectiveFormat in setOf("PKCS12", "BKS", "JKS", "UBER")) {
            val orderedMap = LinkedHashMap<String, String>()
            fun enqueue(p: String, src: String) {
                if (orderedMap.size < 12000 && (p.isEmpty() || SdkNoiseFilter.isValidPasswordCandidate(p)) && !orderedMap.containsKey(p)) orderedMap[p] = src
            }

            // 1) Highest priority: bytecode const-string, static fields, native/Flutter window hits, resources.arsc
            for ((cand, src) in labeledCandidates) {
                enqueue(cand, src)
                if (cand.length in 5..40) enqueue(cand.reversed(), "rev($src)")
            }

            // 2) Built-in smart dictionary derived from app name, package name, filename & standard keystore defaults
            val slug = appName.lowercase().replace(Regex("[^a-z0-9]"), "")
            val pkgTail = packageName.substringAfterLast('.').lowercase()
            val baseFile = fileName.substringBeforeLast('.').lowercase()
            val builtIns = listOf(
                "", "changeit", "android", "password", "123456", "12345678", "secret", "client", "mtls",
                packageName, pkgTail, slug, baseFile,
                "${slug}123", "${slug}2024", "${slug}2025", "${slug}2026",
                "${pkgTail}123", "${pkgTail}2024", "${pkgTail}2025", "${pkgTail}2026",
                "${slug}_pfx", "${slug}_pass", "${slug}_cert", "${slug}_mtls", "${slug}@2025", "${slug}@2026", "voz", "zueira", "vozdazueira", "client.pfx", "res/raw/client.pfx"
            )
            for (b in builtIns) enqueue(b, "dictionary")

            val allCandidates = orderedMap.entries.map { it.key to it.value }
            val ksTypes = when (effectiveFormat) {
                "PKCS12" -> listOf("PKCS12" to true, "PKCS12" to false)
                "BKS" -> listOf("BKS" to true, "BKS-V1" to true, "BKS" to false)
                "UBER" -> listOf("UBER" to true)
                else -> listOf("JKS" to false, "PKCS12" to true, "BKS" to true)
            }

            val bestUnlocked = AtomicReference<CrackSuccess?>(null)
            val fallbackStoreOnly = AtomicReference<CrackSuccess?>(null)
            val workers = 4
            val chunkSize = maxOf(1, (allCandidates.size + workers - 1) / workers)

            coroutineScope {
                allCandidates.chunked(chunkSize).map { slice ->
                    async(Dispatchers.Default) {
                        for ((pwd, src) in slice) {
                            if (bestUnlocked.get() != null) return@async
                            val hit = tryOpenKeystore(effectiveBytes, ksTypes, pwd, src) ?: continue
                            if (hit.privateKeyUnlocked) {
                                bestUnlocked.compareAndSet(null, hit)
                                return@async
                            } else {
                                fallbackStoreOnly.compareAndSet(null, hit)
                            }
                        }
                    }
                }.awaitAll()
            }

            val winner = bestUnlocked.get() ?: fallbackStoreOnly.get()
            if (winner != null) {
                return ClientKeystoreFinding(
                    id = "cert|$packageName|$entryPath",
                    packageName = packageName,
                    appName = appName,
                    apkPath = apkPath,
                    entryPath = entryPath,
                    fileName = fileName,
                    format = format,
                    sizeBytes = bytes.size.toLong(),
                    verifiedPassword = winner.password,
                    privateKeyUnlocked = winner.privateKeyUnlocked,
                    crackSource = winner.source,
                    exportedPath = exportedPath,
                    candidatePasswords = allCandidates.take(25).map { it.first },
                    aliases = winner.aliases,
                    certSubject = winner.subject,
                    certIssuer = winner.issuer,
                    validUntil = winner.validUntil,
                    certSha256 = winner.sha256,
                    hasPrivateKey = winner.hasPrivateKey,
                    base64Content = b64
                )
            }

            return ClientKeystoreFinding(
                id = "cert|$packageName|$entryPath",
                packageName = packageName,
                appName = appName,
                apkPath = apkPath,
                entryPath = entryPath,
                fileName = fileName,
                format = format,
                sizeBytes = bytes.size.toLong(),
                verifiedPassword = null,
                privateKeyUnlocked = false,
                crackSource = "tested:${allCandidates.size}",
                exportedPath = exportedPath,
                candidatePasswords = allCandidates.take(35).map { it.first },
                hasPrivateKey = format == "PKCS12",
                base64Content = b64
            )
        }

        return ClientKeystoreFinding(
            id = "cert|$packageName|$entryPath",
            packageName = packageName,
            appName = appName,
            apkPath = apkPath,
            entryPath = entryPath,
            fileName = fileName,
            format = format,
            sizeBytes = bytes.size.toLong(),
            exportedPath = exportedPath,
            candidatePasswords = labeledCandidates.take(25).map { it.first },
            hasPrivateKey = format in setOf("PRIVATE_KEY", "PKCS8_KEY"),
            base64Content = b64
        )
    }

    private fun tryOpenKeystore(
        bytes: ByteArray,
        ksTypes: List<Pair<String, Boolean>>,
        pwd: String,
        source: String
    ): CrackSuccess? {
        val chars = pwd.toCharArray()
        for ((ksType, useBc) in ksTypes) {
            try {
                val ks = if (useBc) KeyStore.getInstance(ksType, bcProvider) else KeyStore.getInstance(ksType)
                ks.load(ByteArrayInputStream(bytes), chars)

                val aliases = ArrayList<String>()
                val enumA = ks.aliases()
                while (enumA.hasMoreElements()) aliases.add(enumA.nextElement())

                var subject = ""
                var issuer = ""
                var validUntil = ""
                var sha256 = ""
                var hasPriv = false
                var privUnlocked = false

                for (al in aliases) {
                    if (ks.isKeyEntry(al)) {
                        hasPriv = true
                        try {
                            val key = ks.getKey(al, chars)
                            if (key != null) privUnlocked = true
                        } catch (_: Throwable) {
                            try {
                                val keyEmpty = ks.getKey(al, CharArray(0))
                                if (keyEmpty != null) privUnlocked = true
                            } catch (_: Throwable) {}
                        }
                    }
                    val cert = ks.getCertificate(al) as? X509Certificate
                    if (cert != null && subject.isBlank()) {
                        subject = cert.subjectX500Principal?.name ?: ""
                        issuer = cert.issuerX500Principal?.name ?: ""
                        validUntil = cert.notAfter?.toString() ?: ""
                        sha256 = sha256Hex(cert.encoded)
                    }
                }

                // If PKCS12 has no aliases and empty pass succeeded, avoid false positive on encrypted bags
                if (aliases.isEmpty() && pwd.isEmpty()) continue

                return CrackSuccess(
                    password = pwd,
                    source = source,
                    privateKeyUnlocked = privUnlocked || (!hasPriv && aliases.isNotEmpty()),
                    aliases = aliases,
                    subject = subject,
                    issuer = issuer,
                    validUntil = validUntil,
                    sha256 = sha256,
                    hasPrivateKey = hasPriv
                )
            } catch (_: Throwable) {
            }
        }
        return null
    }


    fun probeUrlWithUnlockedPfx(
        pfxBytes: ByteArray,
        password: String,
        targetUrl: String,
        extraHeaders: Map<String, String> = emptyMap()
    ): Triple<Int, Map<String, String>, String>? {
        return try {
            val chars = password.toCharArray()
            val ks = try {
                KeyStore.getInstance("PKCS12", bcProvider).apply { load(ByteArrayInputStream(pfxBytes), chars) }
            } catch (_: Throwable) {
                KeyStore.getInstance("PKCS12").apply { load(ByteArrayInputStream(pfxBytes), chars) }
            }
            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            kmf.init(ks, chars)

            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            tmf.init(null as KeyStore?)
            val x509Tm = tmf.trustManagers.firstOrNull { it is X509TrustManager } as? X509TrustManager ?: return null

            val sslCtx = SSLContext.getInstance("TLS")
            sslCtx.init(kmf.keyManagers, arrayOf(x509Tm), SecureRandom())

            val client = OkHttpClient.Builder()
                .addInterceptor(BrotliInterceptor)
                .sslSocketFactory(sslCtx.socketFactory, x509Tm)
                .connectTimeout(6, TimeUnit.SECONDS)
                .readTimeout(8, TimeUnit.SECONDS)
                .followRedirects(true)
                .build()

            val rb = Request.Builder().url(targetUrl).get()
            extraHeaders.forEach { (k, v) ->
                if (!k.equals("content-length", true) && !k.equals("accept-encoding", true)) {
                    try { rb.header(k, v) } catch (_: Exception) {}
                }
            }
            client.newCall(rb.build()).execute().use { resp ->
                val rh = LinkedHashMap<String, String>()
                for (i in 0 until resp.headers.size) rh[resp.headers.name(i)] = resp.headers.value(i)
                val body = try { resp.body?.string().orEmpty().take(12000) } catch (_: Exception) { "" }
                Triple(resp.code, rh, body)
            }
        } catch (_: Throwable) {
            null
        }
    }

    fun readKeystoreBytesFromApk(apkPath: String, entryPath: String): ByteArray? {
        return try {
            ZipFile(apkPath).use { zip ->
                val ze = zip.getEntry(entryPath) ?: return null
                zip.getInputStream(ze).use { it.readBytes() }
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun containsBytes(haystack: ByteArray, needle: ByteArray): Boolean {
        val limit = minOf(haystack.size, 8192) - needle.size
        if (limit < 0) return false
        outer@ for (i in 0..limit) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return true
        }
        return false
    }

    private fun sha256Hex(data: ByteArray): String {
        return try {
            MessageDigest.getInstance("SHA-256").digest(data).joinToString(":") { "%02X".format(it) }
        } catch (_: Exception) {
            ""
        }
    }
}
