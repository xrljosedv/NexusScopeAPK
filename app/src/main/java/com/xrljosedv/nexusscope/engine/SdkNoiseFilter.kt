package com.xrljosedv.nexusscope.engine

object SdkNoiseFilter {

    private val THIRD_PARTY_CLASS_PREFIXES = listOf(
        "Landroidx/", "Landroid/", "Ljava/", "Ljavax/", "Lkotlin/", "Lkotlinx/", "Ldalvik/",
        "Lcom/google/android/gms/", "Lcom/google/android/material/", "Lcom/google/android/play/",
        "Lcom/google/android/exoplayer", "Lcom/google/firebase/", "Lcom/google/gson/",
        "Lcom/google/common/", "Lcom/google/protobuf/", "Lcom/google/crypto/",
        "Lcom/vungle/", "Lcom/applovin/", "Lcom/unity3d/", "Lcom/facebook/",
        "Lcom/ironsource/", "Lcom/bytedance/", "Lcom/mbridge/", "Lcom/chartboost/",
        "Lcom/inmobi/", "Lcom/fyber/", "Lcom/adcolony/", "Lcom/tapjoy/", "Lcom/startapp/",
        "Lcom/mopub/", "Lcom/pangle/", "Lcom/adjust/", "Lcom/appsflyer/", "Lcom/branch/",
        "Lcom/amazonaws/", "Lsg/bigo/", "Lcom/moloco/", "Lio/bidmachine/",
        "Lio/sentry/", "Lcom/datadog/", "Lcom/mixpanel/", "Lcom/amplitude/", "Lcom/onesignal/",
        "Lorg/conscrypt/", "Lorg/bouncycastle/", "Lorg/apache/", "Lorg/json/", "Lorg/jsoup/",
        "Lorg/chromium/", "Lokhttp3/internal/", "Lokio/", "Lretrofit2/"
    )

    private val THIRD_PARTY_SO_SUBSTRINGS = listOf(
        "conscrypt", "boringssl", "libssl", "libcrypto", "cronet", "libflutter", "libunity",
        "libil2cpp", "libc++", "libsqlite", "libwebp", "libpng", "libjpeg", "libvungle",
        "libapplovin", "libads", "libcrashlytics", "libfirebase", "libandroidx", "libgraphics",
        "libdatastore", "libbarhopper", "libmlkit", "libopencv", "libavcodec", "libavformat",
        "libavutil", "libswscale", "libffmpeg", "libhermes", "libjsi", "libreactnative",
        "libfbjni", "libfolly", "libyoga", "libglog", "libimagepipeline"
    )

    private val AD_OR_SDK_DOMAINS = listOf(
        "vungle.com", "applovin.com", "applvn.com", "unity3d.com", "unityads",
        "doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google",
        "adtrafficquality.google", "google-analytics.com", "googletagmanager.com",
        "app-measurement.com", "crashlytics.com", "crashlyticsreports", "firebaseinstallations",
        "firebaselogging", "firebaseremoteconfig", "firebaseio.com", "googleapis.com",
        "gstatic.com", "googleusercontent.com", "accounts.google.com", "play.google.com",
        "support.google.com", "issuetracker.google.com", "goo.gle", "r.appspot.com",
        "facebook.com", "fbcdn.net", "facebook.net", "instagram.com", "cdninstagram.com",
        "ironsrc.mobi", "ironsrc.com", "supersonicads.com", "mbridge.com", "rayjump.com",
        "chartboost.com", "inmobi.com", "inmobicdn.net", "adcolony.com", "fyber.com",
        "inner-active.mobi", "adjust.com", "adjust.io", "appsflyer.com", "branch.io",
        "sentry.io", "datadoghq.com", "mixpanel.com", "amplitude.com", "onesignal.com",
        "pangle.io", "pangolin-sdk", "pglstatp.com", "bytedance.com", "byteoversea.com",
        "startappservice.com", "liftoff.io", "tapjoy.com", "mopub.com", "pubmatic.com",
        "criteo.com", "taboola.com", "outbrain.com", "smaato.net", "openx.net",
        "rubiconproject.com", "casalemedia.com", "adnxs.com", "amazon-adsystem.com",
        "mobvista.com", "mintegral.net", "nativex.com", "mtgglobals.com", "aihelp.net",
        "mythad.com", "funmora.com", "bidmachine.io", "moloco.com", "adsmoloco.com",
        "bidease.com", "taxssp.com", "mossturbo.com", "doubleverify.com", "kwcdn.com",
        "temu.com", "lazybumblebee.com", "everestop.io", "blueduckredapple.com",
        "thecatmachine.com", "dspunion.com", "mobpowertech.com", "whatsappbgr.com",
        "whatsapplp.com", "lenzmx.com", "appbackgroud.com", "bktpcross.com",
        "catsonictp.com", "meetdn.com", "mossfast.com", "mosspf.cn", "mosspf.com",
        "mosspf.net", "mossru.com", "parrot-flow.com", "rfvgcross.com", "robin-flow.com",
        "cheatblocker.com", "aliyuncs.com", "amazonaws.com", "slf4j.org", "aomedia.org",
        "xmlpull.org", "tizen.org", "schemas.microsoft.com", "developer.apple.com",
        "developer.android.com", "schemas.android.com", "www.w3.org", "apache.org",
        "github.com", "opensource.org", "mozilla.org", "wikipedia.org", "local.com",
        "example.com", "localhost", "127.0.0.1"
    )

    private val OID_RE = Regex("""^\d+(?:\.\d+){2,}$""")
    private val NATIVE_CRYPTO_SYMBOL_RE = Regex(
        """^(?:MLDSA|SLHDSA|MLKEM|EVP_|OPENSSL_|CRYPTO_|BORINGSSL|SSL_|X509_|ASN1_|PKCS|ECDSA_|RSA_|SHA256_|SHA512_|HMAC_|AES_|BN_|BIO_|PEM_|ERR_|sk_|lh_|d2i_|i2d_|Java_|JNI_|conscrypt|__cxa_|_ZN)""",
        RegexOption.IGNORE_CASE
    )
    private val CRYPTO_CONST_NOISE_RE = Regex(
        """^(?:TLS_|SSL_|ECDHE_|DHE_|AES_|RSA_|SHA\d+with|HmacSHA|PBEWith|OID\.|EKU_|X\.509|PKCS12|BKS|JKS|AndroidKeyStore|AndroidCAStore|SunJSSE|BC|Conscrypt)$""",
        RegexOption.IGNORE_CASE
    )
    private val FAKE_TOKEN_CONSTANT_RE = Regex(
        """^(?:Authorization|Authentication-Info|Proxy-Authenticate|Proxy-Authentication-Info|Proxy-Authorization|WWW-Authenticate|Lock-Token|X-Amzn-Authorization|X-Amz-Date|x-amz-security-token|AWS_SESSION_TOKEN|CHALLENGE_NAME|REFRESH_TOKEN|VALIDATION_DATA|USER_PASSWORD_AUTH|USER_SRP_AUTH|REFRESH_TOKEN_AUTH|SOFTWARE_TOKEN_MFA(?:_CODE)?|DEVICE_SRP_AUTH|PASSWORD_CLAIM_SECRET_BLOCK|PASSWORD_CLAIM_SIGNATURE|INAPP_CONTINUATION_TOKEN|CUSTOM_AUTH|DEVICE_KEY|SECRET_HASH|USERNAME|PASSWORD|BypassPolicyLockoutSafetyCheck|CustomKeyStore[A-Za-z]+|AesGcmNoPadding[A-Za-z0-9\-]+|access_token|token_string|id_token|client_id|auth_type|rerequest|purchaseToken|fb_iap_purchase_token|fb_mobile_obtain_push_token|isReauthorize|0_auth_logger_id|oauth/authorize|tokenUri|re_receive_fail_sub_title)$""",
        RegexOption.IGNORE_CASE
    )
    private val REGEX_OR_SCOPE_NOISE_RE = Regex("""^[\(\[\^].*[\)\]\$]$|^[a-z_]+(?:,[a-z_]+){2,}$""")

    fun isThirdPartyClassDescriptor(desc: String): Boolean {
        return THIRD_PARTY_CLASS_PREFIXES.any { desc.startsWith(it) }
    }

    fun isThirdPartyNativeLib(entryPath: String): Boolean {
        val low = entryPath.lowercase()
        if (low.endsWith("/libapp.so") || low == "libapp.so") return false
        return THIRD_PARTY_SO_SUBSTRINGS.any { low.contains(it) }
    }

    fun isAdOrSdkHost(hostOrUrl: String): Boolean {
        val low = hostOrUrl.lowercase().trim()
        if (low.isBlank()) return true
        return AD_OR_SDK_DOMAINS.any { low.contains(it) }
    }

    fun isOidOrNativeSymbolNoise(value: String): Boolean {
        val v = value.trim()
        if (v.isEmpty()) return true
        if (OID_RE.matches(v)) return true
        if (NATIVE_CRYPTO_SYMBOL_RE.containsMatchIn(v)) return true
        if (CRYPTO_CONST_NOISE_RE.matches(v)) return true
        if (v.contains("_verify_") || v.contains("_sign_") || v.contains("conscrypt", true) || v.contains("boringssl", true)) return true
        return false
    }

    fun isValidAuthTokenCandidate(value: String): Boolean {
        val v = value.trim()
        if (v.length < 10 || v.length > 512) return false
        if (isOidOrNativeSymbolNoise(v)) return false
        if (FAKE_TOKEN_CONSTANT_RE.matches(v)) return false
        if (REGEX_OR_SCOPE_NOISE_RE.matches(v)) return false
        if (PatternEngine.isFalsePositive(v)) return false
        if (v.startsWith("http://", true) || v.startsWith("https://", true)) return false
        if (v.startsWith("L") && v.endsWith(";") && v.contains('/')) return false
        if (v.contains("android.") || v.contains("androidx.") || v.contains("java.") || v.contains("javax.") || v.contains("com.facebook.") || v.contains("com.google.") || v.contains("com.amazonaws.") || v.endsWith(".AUTHORITY")) return false
        if (v.count { it == ' ' } > 2) return false
        if (v.all { it == 'F' || it == 'E' || it == 'C' || it == 'D' || it == 'B' || it == 'A' || it == '4' } && v.length == 32) return false
        return true
    }

    fun isValidPasswordCandidate(value: String): Boolean {
        val v = value.trim()
        if (v.length !in 1..96) return false
        if (v.contains('\n') || v.contains('\r') || v.contains("://")) return false
        if (isOidOrNativeSymbolNoise(v)) return false
        if (v.startsWith("L") && v.endsWith(";") && v.contains('/')) return false
        if (v.startsWith("android.") || v.startsWith("androidx.") || v.startsWith("java.") || v.startsWith("javax.") || v.startsWith("kotlin.") || v.startsWith("com.google.") || v.startsWith("com.android.")) return false
        if (v.count { it == '/' } >= 2 || v.count { it == ' ' } >= 3) return false
        return true
    }
}
