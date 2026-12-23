package com.xrljosedv.nexusscope.engine

import android.content.Context
import android.util.Base64
import com.xrljosedv.nexusscope.data.ScopeRepository
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Date
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext

object CertAuthorityManager {

    private const val CA_FILE_NAME = "nexusscope_root_ca_v11.p12"
    private const val CA_ALIAS = "nexusscope_ca"
    private val CA_PASS = "nexusscope_ca_2026".toCharArray()
    private val bcProvider = BouncyCastleProvider()
    private val random = SecureRandom()

    @Volatile private var caPrivateKey: PrivateKey? = null
    @Volatile private var caCertificate: X509Certificate? = null
    @Volatile private var sharedLeafKeyPair: KeyPair? = null

    private val hostSslContexts = ConcurrentHashMap<String, SSLContext>()
    private val hostLocks = ConcurrentHashMap<String, Any>()
    private val initLock = Any()

    fun ensureCaReady(context: Context): X509Certificate {
        caCertificate?.let { return it }
        synchronized(initLock) {
            caCertificate?.let { return it }
            val file = File(context.filesDir, CA_FILE_NAME)
            if (file.exists() && file.length() > 100) {
                try {
                    val ks = KeyStore.getInstance("PKCS12", bcProvider)
                    FileInputStream(file).use { ks.load(it, CA_PASS) }
                    val key = ks.getKey(CA_ALIAS, CA_PASS) as? PrivateKey
                    val cert = ks.getCertificate(CA_ALIAS) as? X509Certificate
                    if (key != null && cert != null) {
                        caPrivateKey = key
                        caCertificate = cert
                        if (sharedLeafKeyPair == null) sharedLeafKeyPair = generateRsaKeyPair(2048)
                        return cert
                    }
                } catch (_: Exception) {
                }
            }

            val kp = generateRsaKeyPair(2048)
            val now = System.currentTimeMillis()
            val notBefore = Date(now - 86_400_000L)
            val notAfter = Date(now + 3650L * 86_400_000L)
            val subject = X500Name("CN=NexusScope Pro Root CA, O=Jose Elber NexusScope, OU=SSL Inspector, C=PE")
            val serial = BigInteger(128, random).abs()

            val extUtils = JcaX509ExtensionUtils()
            val builder = JcaX509v3CertificateBuilder(subject, serial, notBefore, notAfter, subject, kp.public)
            builder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
            builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign or KeyUsage.digitalSignature))
            builder.addExtension(Extension.subjectKeyIdentifier, false, extUtils.createSubjectKeyIdentifier(kp.public))

            val signer = JcaContentSignerBuilder("SHA256withRSA").setProvider(bcProvider).build(kp.private)
            val cert = JcaX509CertificateConverter().setProvider(bcProvider).getCertificate(builder.build(signer))

            try {
                val ks = KeyStore.getInstance("PKCS12", bcProvider)
                ks.load(null, CA_PASS)
                ks.setKeyEntry(CA_ALIAS, kp.private, CA_PASS, arrayOf(cert))
                FileOutputStream(file).use { ks.store(it, CA_PASS) }
            } catch (_: Exception) {
            }

            caPrivateKey = kp.private
            caCertificate = cert
            sharedLeafKeyPair = generateRsaKeyPair(2048)
            return cert
        }
    }

    fun getCaDerBytes(context: Context): ByteArray = ensureCaReady(context).encoded

    fun exportCaPemToDownloads(context: Context): String? {
        return try {
            val der = getCaDerBytes(context)
            val b64 = Base64.encodeToString(der, Base64.DEFAULT)
            val pem = "-----BEGIN CERTIFICATE-----\n$b64-----END CERTIFICATE-----\n"
            ScopeRepository.exportToDownloads(context, "NexusScopeCA.crt", "application/x-x509-ca-cert", pem, "NexusScope")
        } catch (_: Exception) {
            null
        }
    }

    fun exportUserCaNetworkConfig(context: Context): String? {
        val xml = """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors>
            <certificates src="system" />
            <certificates src="user" />
        </trust-anchors>
    </base-config>
</network-security-config>
"""
        return ScopeRepository.exportToDownloads(context, "network_security_config.xml", "application/xml", xml, "NexusScope")
    }

    fun computeSpkiSha256Pin(cert: X509Certificate): String {
        return try {
            val spki = cert.publicKey.encoded
            val digest = MessageDigest.getInstance("SHA-256").digest(spki)
            "sha256/" + Base64.encodeToString(digest, Base64.NO_WRAP)
        } catch (_: Exception) {
            ""
        }
    }

    fun getServerSslContextForHost(context: Context, host: String): SSLContext {
        val cleanHost = host.lowercase().trim()
        hostSslContexts[cleanHost]?.let { return it }

        val lockObj = hostLocks.computeIfAbsent(cleanHost) { Any() }
        synchronized(lockObj) {
            hostSslContexts[cleanHost]?.let { return it }

            ensureCaReady(context)
            val rootKey = caPrivateKey ?: throw IllegalStateException("CA key unavailable")
            val rootCert = caCertificate ?: throw IllegalStateException("CA cert unavailable")
            val leafKp = sharedLeafKeyPair ?: generateRsaKeyPair(2048).also { sharedLeafKeyPair = it }

            val now = System.currentTimeMillis()
            val notBefore = Date(now - 86_400_000L)
            val notAfter = Date(now + 390L * 86_400_000L)
            val issuer = X500Name.getInstance(rootCert.subjectX500Principal.encoded)
            val subject = X500Name("CN=$cleanHost, O=NexusScope Pro SSL")
            val serial = BigInteger(128, random).abs()

            val extUtils = JcaX509ExtensionUtils()
            val builder = JcaX509v3CertificateBuilder(issuer, serial, notBefore, notAfter, subject, leafKp.public)
            builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature or KeyUsage.keyEncipherment))
            builder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth))
            builder.addExtension(Extension.subjectKeyIdentifier, false, extUtils.createSubjectKeyIdentifier(leafKp.public))
            builder.addExtension(Extension.authorityKeyIdentifier, false, extUtils.createAuthorityKeyIdentifier(rootCert.publicKey))

            val isIp = Regex("""^\d{1,3}(\.\d{1,3}){3}$""").matches(cleanHost)
            val sanList = if (isIp) {
                arrayOf(GeneralName(GeneralName.iPAddress, cleanHost))
            } else {
                val baseDomain = cleanHost.split('.').takeLast(2).joinToString(".")
                if (cleanHost.count { it == '.' } >= 2 && baseDomain.contains('.')) {
                    arrayOf(GeneralName(GeneralName.dNSName, cleanHost), GeneralName(GeneralName.dNSName, "*.$baseDomain"))
                } else {
                    arrayOf(GeneralName(GeneralName.dNSName, cleanHost))
                }
            }
            builder.addExtension(Extension.subjectAlternativeName, false, GeneralNames(sanList))

            val signer = JcaContentSignerBuilder("SHA256withRSA").setProvider(bcProvider).build(rootKey)
            val leafCert = JcaX509CertificateConverter().setProvider(bcProvider).getCertificate(builder.build(signer))

            // Use Android default PKCS12 KeyStore so Conscrypt SSLContext initializes cleanly on Android 8-16
            val leafKs = KeyStore.getInstance("PKCS12")
            leafKs.load(null, CA_PASS)
            leafKs.setKeyEntry("leaf", leafKp.private, CA_PASS, arrayOf(leafCert, rootCert))

            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            kmf.init(leafKs, CA_PASS)

            val sslContext = SSLContext.getInstance("TLS")
            sslContext.init(kmf.keyManagers, null, random)

            if (hostSslContexts.size > 140) hostSslContexts.clear()
            hostSslContexts[cleanHost] = sslContext
            return sslContext
        }
    }

    private fun generateRsaKeyPair(bits: Int): KeyPair {
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(bits, random)
        return kpg.generateKeyPair()
    }
}
