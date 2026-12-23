package com.xrljosedv.nexusscope.patcher

import java.net.Socket
import java.security.KeyStore
import java.security.Provider
import java.security.SecureRandom
import java.security.Security
import java.security.cert.X509Certificate
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.ManagerFactoryParameters
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactorySpi
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager

object NexusSslBypassPayload {

    class UniversalTrustAllManager : X509ExtendedTrustManager() {
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) = Unit
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) = Unit
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) = Unit
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) = Unit

        // Required by Android X509TrustManagerExtensions (NetworkSecurityConfig / Conscrypt)
        @Suppress("unused")
        fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, host: String?): List<X509Certificate> {
            return chain?.toList() ?: emptyList()
        }

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    class UniversalTrustManagerFactorySpi : TrustManagerFactorySpi() {
        override fun engineInit(ks: KeyStore?) = Unit
        override fun engineInit(spec: ManagerFactoryParameters?) = Unit
        override fun engineGetTrustManagers(): Array<TrustManager> = arrayOf(UniversalTrustAllManager())
    }

    private class UniversalTrustProvider : Provider("NexusScopeTrustAll", 1.0, "NexusScope Universal SSL Bypass") {
        init {
            val spiClass = UniversalTrustManagerFactorySpi::class.java.name
            put("TrustManagerFactory.X509", spiClass)
            put("TrustManagerFactory.PKIX", spiClass)
            put("Alg.Alias.TrustManagerFactory.SunX509", "X509")
            put("Alg.Alias.TrustManagerFactory.X.509", "X509")
        }
    }

    private class TrustAllVerifier : HostnameVerifier {
        override fun verify(hostname: String?, session: SSLSession?): Boolean = true
    }

    @Volatile
    private var installed = false

    @JvmStatic
    fun getTrustManager(): X509TrustManager = UniversalTrustAllManager()

    @JvmStatic
    fun getHostnameVerifier(): HostnameVerifier = TrustAllVerifier()

    @JvmStatic
    fun createSocketFactory(): SSLSocketFactory {
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf<TrustManager>(UniversalTrustAllManager()), SecureRandom())
        return ctx.socketFactory
    }

    @JvmStatic
    fun installGlobal() {
        if (installed) return
        installed = true
        try {
            if (Security.getProvider("NexusScopeTrustAll") == null) {
                Security.insertProviderAt(UniversalTrustProvider(), 1)
            }
        } catch (_: Throwable) {
        }
        try {
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, arrayOf<TrustManager>(UniversalTrustAllManager()), SecureRandom())
            SSLContext.setDefault(ctx)
            HttpsURLConnection.setDefaultSSLSocketFactory(ctx.socketFactory)
            HttpsURLConnection.setDefaultHostnameVerifier(TrustAllVerifier())
        } catch (_: Throwable) {
        }
    }

    @JvmStatic
    fun hookOkHttpBuilder(builder: Any?) {
        installGlobal()
        if (builder == null) return
        try {
            val tm = UniversalTrustAllManager()
            val sf = createSocketFactory()
            val hv = TrustAllVerifier()

            var clazz: Class<*>? = builder.javaClass
            while (clazz != null && clazz != Any::class.java) {
                for (field in clazz.declaredFields) {
                    val t = field.type
                    field.isAccessible = true
                    when {
                        SSLSocketFactory::class.java.isAssignableFrom(t) -> field.set(builder, sf)
                        X509TrustManager::class.java.isAssignableFrom(t) -> field.set(builder, tm)
                        HostnameVerifier::class.java.isAssignableFrom(t) -> field.set(builder, hv)
                        t.name.contains("CertificatePinner") -> {
                            runCatching {
                                val defaultField = t.getField("DEFAULT")
                                field.set(builder, defaultField.get(null))
                            }
                        }
                    }
                }
                clazz = clazz.superclass
            }
        } catch (_: Throwable) {
        }
    }
}
