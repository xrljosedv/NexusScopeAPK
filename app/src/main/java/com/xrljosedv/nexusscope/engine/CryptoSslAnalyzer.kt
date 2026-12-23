package com.xrljosedv.nexusscope.engine

import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.model.CryptoSslFinding
import com.xrljosedv.nexusscope.model.HiddenWebFinding
import java.net.InetSocketAddress
import java.net.Socket
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

object CryptoSslAnalyzer {

    private val inspectedHosts = ConcurrentHashMap<String, Long>()

    private val CRYPTO_RULES = listOf(
        Triple("AES-GCM / CBC", "CRYPTO", Regex("""\bAES(?:/(?:GCM|CBC|CTR|ECB)/(?:NoPadding|PKCS5Padding|PKCS7Padding))?\b""")),
        Triple("RSA Cifrado", "CRYPTO", Regex("""\bRSA/(?:ECB|NONE)/(?:OAEPWithSHA-?256AndMGF1Padding|PKCS1Padding)\b""", RegexOption.IGNORE_CASE)),
        Triple("ChaCha20-Poly1305", "CRYPTO", Regex("""\bChaCha20(?:-Poly1305)?\b""", RegexOption.IGNORE_CASE)),
        Triple("HMAC Firma", "CRYPTO", Regex("""\bHmacSHA(?:256|384|512|1)\b""", RegexOption.IGNORE_CASE)),
        Triple("PBKDF2 / KDF", "CRYPTO", Regex("""\bPBKDF2WithHmacSHA(?:256|1|512)\b""", RegexOption.IGNORE_CASE)),
        Triple("ECDH / Ed25519 / ECDSA", "CRYPTO", Regex("""\b(?:SHA256withECDSA|Ed25519|X25519|ECDH)\b""")),
        Triple("Argon2 / BCrypt / Scrypt", "CRYPTO", Regex("""\b(?:Argon2id|BCrypt|SCrypt)\b""", RegexOption.IGNORE_CASE)),
        Triple("KeyStore / Cipher Engine", "CRYPTO", Regex("""\b(?:AndroidKeyStore|SecretKeySpec|IvParameterSpec|GCMParameterSpec)\b""")),
        Triple("SSL Pinning (CertificatePinner)", "SSL-PIN", Regex("""\b(?:CertificatePinner|sha256/[A-Za-z0-9+/=]{32,50})\b""")),
        Triple("Custom TrustManager / SSLContext", "SSL-CONFIG", Regex("""\b(?:X509TrustManager|TrustManagerFactory|HostnameVerifier|network_security_config)\b"""))
    )

    private val SHA256_PIN_RE = Regex("""sha256/[A-Za-z0-9+/=]{32,50}""")

    fun scanTextForCryptoAndSsl(packageName: String, appName: String, text: String, sourceFile: String): List<CryptoSslFinding> {
        if (text.length < 6) return emptyList()
        val out = ArrayList<CryptoSslFinding>()
        val seen = HashSet<String>()

        for (m in SHA256_PIN_RE.findAll(text)) {
            val pin = m.value
            if (seen.add("PIN|$pin")) {
                out.add(
                    CryptoSslFinding(
                        packageName = packageName,
                        appName = appName,
                        category = "SSL-PIN",
                        title = "Certificate Pin SHA-256",
                        hostOrSource = sourceFile,
                        certSha256Pin = pin,
                        detail = "Pin detectado en $sourceFile: $pin"
                    )
                )
            }
        }

        for ((title, cat, re) in CRYPTO_RULES) {
            val m = re.find(text)
            if (m != null && seen.add("$cat|$title")) {
                val snippet = text.substring(maxOf(0, m.range.first - 20), minOf(text.length, m.range.last + 25)).replace("\n", " ")
                out.add(
                    CryptoSslFinding(
                        packageName = packageName,
                        appName = appName,
                        category = cat,
                        title = title,
                        hostOrSource = sourceFile,
                        cipherSummary = m.value,
                        detail = "Detectado en $sourceFile: $snippet"
                    )
                )
            }
        }
        return out
    }

    fun recordLiveTlsHandshake(
        packageName: String,
        appName: String,
        host: String,
        port: Int,
        info: TlsSniParser.TlsClientHelloInfo
    ) {
        val pqTag = if (info.isPostQuantum) " · PQ-MLKEM" else ""
        val alpn = if (info.alpnProtocols.isNotEmpty()) info.alpnProtocols.joinToString(",") else "none"
        ScopeRepository.addCryptoSslFindings(
            listOf(
                CryptoSslFinding(
                    packageName = packageName,
                    appName = appName,
                    category = "LIVE-TLS",
                    title = "${info.tlsVersion}$pqTag · $host",
                    hostOrSource = "$host:$port",
                    tlsVersion = info.tlsVersion,
                    ja3Hash = info.ja3Hash,
                    cipherSummary = info.cipherNames.take(3).joinToString(" | "),
                    detail = "ALPN: $alpn\nGroups: ${info.supportedGroups.joinToString(", ")}\nJA3: ${info.ja3Hash}\nJA3 Raw: ${info.ja3String}"
                )
            )
        )
    }

    fun recordLiveServerCertificate(
        packageName: String,
        appName: String,
        host: String,
        upstreamSsl: SSLSocket
    ): List<String> {
        val sanDomains = ArrayList<String>()
        try {
            val session = upstreamSsl.session ?: return sanDomains
            val certs = session.peerCertificates
            val leaf = certs?.firstOrNull() as? X509Certificate ?: return sanDomains
            val pin = CertAuthorityManager.computeSpkiSha256Pin(leaf)
            val subj = leaf.subjectX500Principal?.name ?: host
            val iss = leaf.issuerX500Principal?.name ?: "CA"
            val alg = "${leaf.sigAlgName} · ${leaf.publicKey.algorithm}"
            val tlsVer = session.protocol ?: "TLS"
            val cipher = session.cipherSuite ?: ""

            // Extract ALL Subject Alternative Names (SANs) -> uncovers hidden api.*, cdn.*, img.*, media.*, dev.* hosts!
            try {
                leaf.subjectAlternativeNames?.forEach { entry ->
                    if (entry.size >= 2 && (entry[0] as? Int) == 2) {
                        val dns = (entry[1] as? String)?.lowercase()?.trim()?.removePrefix("*.") ?: return@forEach
                        if (dns.contains('.') && !SdkNoiseFilter.isAdOrSdkHost(dns) && sanDomains.size < 40) {
                            sanDomains.add(dns)
                        }
                    }
                }
            } catch (_: Throwable) {}

            val chainSummary = certs.take(4).mapIndexedNotNull { idx, c ->
                val x = c as? X509Certificate ?: return@mapIndexedNotNull null
                "#$idx ${x.subjectX500Principal?.name} | ${CertAuthorityManager.computeSpkiSha256Pin(x)}"
            }.joinToString("\n")

            ScopeRepository.addCryptoSslFindings(
                listOf(
                    CryptoSslFinding(
                        packageName = packageName,
                        appName = appName,
                        category = "LIVE-CERT",
                        title = "SSL Cert · $host ($tlsVer)",
                        hostOrSource = host,
                        tlsVersion = tlsVer,
                        cipherSummary = "$cipher ($alg)",
                        certSubject = subj,
                        certIssuer = iss,
                        certSha256Pin = pin,
                        detail = "TLS: $tlsVer\nCipher: $cipher\nAlgoritmo: $alg\nVálido: ${leaf.notBefore} -> ${leaf.notAfter}\nPin SPKI: $pin\nSANs (${sanDomains.size}): ${sanDomains.take(15).joinToString(", ")}\nSubject: $subj\nIssuer: $iss\n\nCadena X.509:\n$chainSummary"
                    )
                )
            )
            ScopeRepository.pushEspEvent("SSL", "$host ($tlsVer · ${sanDomains.size} SANs)")

            if (sanDomains.isNotEmpty()) {
                val hid = sanDomains.distinct().filter { !it.equals(host, true) }.take(25).map { dom ->
                    HiddenWebFinding(
                        id = "san|$packageName|$dom",
                        source = "SSL-SAN",
                        category = when {
                            dom.contains("api") || dom.contains("graphql") -> "SAN-API"
                            dom.contains("cdn") || dom.contains("media") || dom.contains("img") || dom.contains("static") -> "SAN-CDN"
                            dom.contains("dev") || dom.contains("stag") || dom.contains("admin") || dom.contains("internal") -> "SAN-OCULTO"
                            else -> "SAN-HOST"
                        },
                        url = "https://$dom",
                        title = "SSL SAN de $host",
                        statusCode = 200,
                        detail = "Extraído del certificado X.509 real de $host ($pin)",
                        packageName = packageName,
                        appName = appName
                    )
                }
                if (hid.isNotEmpty()) ScopeRepository.addHiddenWebFindings(hid)
            }
        } catch (_: Exception) {
        }
        return sanDomains
    }

    fun inspectUpstreamTlsHost(
        packageName: String,
        appName: String,
        host: String,
        port: Int = 443,
        socketProtector: ((Socket) -> Boolean)? = null
    ): List<String> {
        val clean = host.lowercase().trim()
        if (clean.isBlank() || !clean.contains('.') || SdkNoiseFilter.isAdOrSdkHost(clean)) return emptyList()
        val now = System.currentTimeMillis()
        if (now - (inspectedHosts[clean] ?: 0L) < 120_000L) return emptyList()
        inspectedHosts[clean] = now

        val plain = Socket()
        return try {
            socketProtector?.invoke(plain)
            plain.connect(InetSocketAddress(clean, port), 5500)
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val ssl = factory.createSocket(plain, clean, port, true) as SSLSocket
            try {
                val p = ssl.sslParameters
                if (!Regex("""^\d{1,3}(\.\d{1,3}){3}$""").matches(clean)) {
                    p.serverNames = listOf(SNIHostName(clean))
                }
                ssl.sslParameters = p
            } catch (_: Throwable) {}
            ssl.soTimeout = 5500
            ssl.startHandshake()
            val sans = recordLiveServerCertificate(packageName, appName, clean, ssl)
            try { ssl.close() } catch (_: Exception) {}
            sans
        } catch (_: Throwable) {
            try { plain.close() } catch (_: Exception) {}
            emptyList()
        }
    }
}
