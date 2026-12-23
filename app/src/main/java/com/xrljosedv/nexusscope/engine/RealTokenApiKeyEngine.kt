package com.xrljosedv.nexusscope.engine

import com.xrljosedv.nexusscope.model.ArscResourceEntry
import com.xrljosedv.nexusscope.model.CaptureEntry
import com.xrljosedv.nexusscope.model.ManifestMetaEntry
import com.xrljosedv.nexusscope.model.RealCredentialFinding
import kotlin.math.ln

object RealTokenApiKeyEngine {

    private data class ProviderRule(
        val provider: String,
        val category: String,
        val regex: Regex,
        val severity: String,
        val baseConfidence: Int,
        val group: Int = 0
    )

    private val HIGH_PRECISION_RULES = listOf(
        ProviderRule("OpenAI", "API_KEY", Regex("""\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}\b"""), "critical", 98),
        ProviderRule("Anthropic", "API_KEY", Regex("""\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{50,}\b"""), "critical", 99),
        ProviderRule("OpenRouter", "API_KEY", Regex("""\bsk-or-v1-[a-f0-9]{40,}\b""", RegexOption.IGNORE_CASE), "critical", 98),
        ProviderRule("Groq", "API_KEY", Regex("""\bgsk_[A-Za-z0-9]{40,}\b"""), "critical", 98),
        ProviderRule("Perplexity", "API_KEY", Regex("""\bpplx-[A-Za-z0-9]{40,}\b"""), "critical", 98),
        ProviderRule("xAI Grok", "API_KEY", Regex("""\bxai-[A-Za-z0-9]{45,}\b"""), "critical", 98),
        ProviderRule("HuggingFace", "TOKEN", Regex("""\bhf_[A-Za-z0-9]{28,}\b"""), "high", 96),
        ProviderRule("Replicate", "TOKEN", Regex("""\br8_[A-Za-z0-9]{28,}\b"""), "critical", 96),
        ProviderRule("Fireworks AI", "API_KEY", Regex("""\bfw_[A-Za-z0-9]{20,}\b"""), "critical", 94),
        ProviderRule("Pinecone", "API_KEY", Regex("""\bpcsk_[A-Za-z0-9_-]{20,}\b"""), "critical", 95),
        ProviderRule("AWS Access Key", "API_KEY", Regex("""\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"""), "critical", 97),
        ProviderRule("Google / Firebase", "API_KEY", Regex("""\bAIza[0-9A-Za-z_-]{35}\b"""), "high", 95),
        ProviderRule("Google OAuth Access", "TOKEN", Regex("""\bya29\.[0-9A-Za-z_-]{24,}"""), "critical", 97),
        ProviderRule("Google OAuth Refresh", "TOKEN", Regex("""\b1//[0-9A-Za-z_-]{40,}\b"""), "critical", 97),
        ProviderRule("Firebase Server Key", "API_KEY", Regex("""\bAAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{100,}"""), "critical", 98),
        ProviderRule("GitHub PAT", "TOKEN", Regex("""\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"""), "critical", 99),
        ProviderRule("GitHub Fine-Grained", "TOKEN", Regex("""\bgithub_pat_[A-Za-z0-9_]{30,}\b"""), "critical", 99),
        ProviderRule("GitLab PAT", "TOKEN", Regex("""\bgl(?:pat|rt|ptt|dt|cbt|ft|imt|soat)-[A-Za-z0-9_-]{18,}\b"""), "critical", 98),
        ProviderRule("Stripe Secret", "API_KEY", Regex("""\bsk_(?:live|test|org)_[0-9A-Za-z]{20,}\b"""), "critical", 99),
        ProviderRule("Stripe Restricted", "API_KEY", Regex("""\brk_(?:live|test)_[0-9A-Za-z]{20,}\b"""), "critical", 98),
        ProviderRule("Stripe Publishable", "PUBLIC_KEY", Regex("""\bpk_(?:live|test)_[0-9A-Za-z]{20,}\b"""), "medium", 92),
        ProviderRule("Stripe Webhook", "SECRET", Regex("""\bwhsec_[A-Za-z0-9]{24,}\b"""), "critical", 98),
        ProviderRule("MercadoPago", "TOKEN", Regex("""\b(?:APP_USR|TEST)-\d{8,}-\d{4,}-[a-f0-9]{32}(?:-\d{9})?\b""", RegexOption.IGNORE_CASE), "critical", 98),
        ProviderRule("Supabase Secret", "API_KEY", Regex("""\b(?:sb_secret_[A-Za-z0-9_-]{18,}|sbp_[a-f0-9]{40})\b"""), "critical", 97),
        ProviderRule("SendGrid", "API_KEY", Regex("""\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{20,}\b"""), "critical", 98),
        ProviderRule("Resend", "API_KEY", Regex("""\bre_[A-Za-z0-9_-]{20,}\b"""), "critical", 94),
        ProviderRule("Mailgun", "API_KEY", Regex("""\bkey-[0-9a-zA-Z]{32}\b"""), "critical", 94),
        ProviderRule("Brevo", "API_KEY", Regex("""\bxkeysib-[A-Za-z0-9_-]{40,}"""), "critical", 98),
        ProviderRule("Twilio", "API_KEY", Regex("""\b(?:AC|SK)[a-f0-9]{32}\b"""), "high", 90),
        ProviderRule("Telegram Bot", "TOKEN", Regex("""\b\d{8,11}:[A-Za-z0-9_-]{35}\b"""), "critical", 97),
        ProviderRule("Discord Bot", "TOKEN", Regex("""\b[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{25,}"""), "critical", 97),
        ProviderRule("Slack Token", "TOKEN", Regex("""\b(?:xox[bporsace]|xapp)-[0-9a-zA-Z-]{10,}\b"""), "critical", 98),
        ProviderRule("Meta / WhatsApp", "TOKEN", Regex("""\bEAA[A-Za-z0-9]{45,}"""), "critical", 96),
        ProviderRule("X / Twitter Bearer", "TOKEN", Regex("""\bAAAAAAAAAAAAAAAAAAAAAA[A-Za-z0-9%]{40,}\b"""), "critical", 97),
        ProviderRule("Shopify", "TOKEN", Regex("""\bshp(?:at|ca|ss|pa)_[a-f0-9]{32}\b"""), "critical", 97),
        ProviderRule("DigitalOcean", "TOKEN", Regex("""\bdo[oprs]_v1_[a-f0-9]{64}\b"""), "critical", 98),
        ProviderRule("Netlify", "TOKEN", Regex("""\bnfp_[A-Za-z0-9]{40,}\b"""), "high", 95),
        ProviderRule("Vercel", "TOKEN", Regex("""\bvercel_[A-Za-z0-9]{24,}\b"""), "high", 95),
        ProviderRule("Render", "TOKEN", Regex("""\brnd_[A-Za-z0-9]{24,}\b"""), "high", 94),
        ProviderRule("Fly.io", "TOKEN", Regex("""\bFlyV1 [A-Za-z0-9_=.-]{50,}"""), "critical", 97),
        ProviderRule("NPM", "TOKEN", Regex("""\bnpm_[A-Za-z0-9]{36}\b"""), "critical", 98),
        ProviderRule("PyPI", "TOKEN", Regex("""\bpypi-[A-Za-z0-9_-]{40,}\b"""), "critical", 98),
        ProviderRule("Docker Hub", "TOKEN", Regex("""\bdckr_pat_[A-Za-z0-9_-]{27,}\b"""), "critical", 97),
        ProviderRule("Notion", "TOKEN", Regex("""\b(?:ntn_|secret_)[A-Za-z0-9]{32,}\b"""), "critical", 96),
        ProviderRule("Linear", "API_KEY", Regex("""\blin_(?:api|oauth)_[A-Za-z0-9]{36,}\b"""), "critical", 97),
        ProviderRule("Figma", "TOKEN", Regex("""\bfigd_[A-Za-z0-9_-]{36,}\b"""), "critical", 97),
        ProviderRule("Mapbox Secret", "API_KEY", Regex("""\bsk\.eyJ[A-Za-z0-9_-]{40,}\b"""), "critical", 97),
        ProviderRule("Mapbox Public", "PUBLIC_KEY", Regex("""\bpk\.eyJ[A-Za-z0-9_-]{40,}\b"""), "medium", 92),
        ProviderRule("Sentry Auth", "TOKEN", Regex("""\bsntr(?:ys|yu)_[A-Za-z0-9_-]{40,}\b"""), "critical", 97),
        ProviderRule("Cloudinary", "SECRET", Regex("""cloudinary://[0-9]+:[A-Za-z0-9_-]+@[A-Za-z0-9-]+"""), "critical", 97),
        ProviderRule("CapSolver", "API_KEY", Regex("""\bCAP-[A-F0-9]{32}\b"""), "high", 95),
        ProviderRule("Apify", "TOKEN", Regex("""\bapify_api_[A-Za-z0-9]{20,}\b"""), "high", 95),
        ProviderRule("JWT Token", "TOKEN", Regex("""\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b"""), "high", 94),
        ProviderRule("Bearer Auth", "TOKEN", Regex("""\bBearer\s+([A-Za-z0-9_.\-+/=]{16,1024})""", RegexOption.IGNORE_CASE), "high", 90, 1),
        ProviderRule("Basic Auth", "TOKEN", Regex("""\bBasic\s+([A-Za-z0-9+/=]{16,512})"""), "high", 88, 1),
        ProviderRule(
            "Contextual API Key",
            "API_KEY",
            Regex("""(?:api[_-]?key|apikey|x-api-key|access[_-]?key|client[_-]?secret|app[_-]?secret|subscription[_-]?key)["']?\s*[:=]\s*["']([A-Za-z0-9_\-./+=]{14,160})["']""", RegexOption.IGNORE_CASE),
            "high",
            82,
            1
        ),
        ProviderRule(
            "Contextual Auth Token",
            "TOKEN",
            Regex("""(?:access[_-]?token|refresh[_-]?token|auth[_-]?token|id[_-]?token|session[_-]?token|x-auth-token|x-access-token)["']?\s*[:=]\s*["']([A-Za-z0-9_\-./+=]{14,1024})["']""", RegexOption.IGNORE_CASE),
            "high",
            84,
            1
        )
    )

    private val KEY_NAME_HINTS_RE = Regex(
        """(?:api[_-]?key|apikey|access[_-]?key|client[_-]?secret|app[_-]?secret|auth[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?token|bearer|authorization|x-api-key|x-auth-token|x-access-token|secret[_-]?key|private[_-]?key|jwt|token|dsn|webhook)""",
        RegexOption.IGNORE_CASE
    )

    fun shannonEntropy(input: String): Double {
        if (input.isEmpty()) return 0.0
        val counts = HashMap<Char, Int>()
        for (c in input) counts[c] = (counts[c] ?: 0) + 1
        var ent = 0.0
        val len = input.length.toDouble()
        for (cnt in counts.values) {
            val p = cnt / len
            ent -= p * (ln(p) / ln(2.0))
        }
        return (ent * 100.0).toInt() / 100.0
    }

    fun classifyEnvironment(value: String, source: String, isPublic: Boolean): String {
        val v = value.trim()
        return when {
            Regex("""(?:sk|pk|rk|rzp)_test_|FLWSECK_TEST-|TEST-""", RegexOption.IGNORE_CASE).containsMatchIn(v) -> "test"
            Regex("""(?:sk|pk|rk|rzp)_live_|APP_USR-""", RegexOption.IGNORE_CASE).containsMatchIn(v) -> "production"
            Regex("""(?:sandbox|staging|dev|debug|test|demo)""", RegexOption.IGNORE_CASE).containsMatchIn(source) -> "staging/test"
            isPublic -> "public"
            else -> "production/unknown"
        }
    }

    private fun isRealValue(value: String, allowShortIfKnownPrefix: Boolean = false): Boolean {
        val v = value.trim()
        if (v.length < (if (allowShortIfKnownPrefix) 12 else 14)) return false
        if (v.length > 2048) return false
        if (SdkNoiseFilter.isOidOrNativeSymbolNoise(v)) return false
        if (PatternEngine.isFalsePositive(v)) return false
        if (v.startsWith("http://", true) || v.startsWith("https://", true)) return false
        if (v.startsWith("@0x") || v.startsWith("@string/") || v.startsWith("res/")) return false
        if (v.startsWith("L") && v.endsWith(";") && v.contains('/')) return false
        if (Regex("""^[a-z]+(\.[a-z0-9_]+){2,}$""").matches(v)) return false // Java package name
        if (Regex("""^[0-9]+$""").matches(v)) return false // pure numeric ID
        if (Regex("""^(.)\1{6,}$""").matches(v)) return false // repeated char
        if (!allowShortIfKnownPrefix && shannonEntropy(v) < 3.1) return false
        return true
    }

    fun scanText(
        text: String,
        packageName: String,
        appName: String,
        whereFound: String,
        sourceFile: String
    ): List<RealCredentialFinding> {
        if (text.length < 12) return emptyList()
        val out = ArrayList<RealCredentialFinding>()
        val seen = HashSet<String>()

        for (rule in HIGH_PRECISION_RULES) {
            var hits = 0
            for (m in rule.regex.findAll(text)) {
                if (++hits > 20) break
                val raw = if (rule.group > 0 && rule.group < m.groupValues.size) m.groupValues[rule.group] else m.value
                val v = raw.trim()
                val isKnown = rule.baseConfidence >= 92
                if (!isRealValue(v, allowShortIfKnownPrefix = isKnown)) continue
                val key = "${rule.provider}|$v"
                if (!seen.add(key)) continue

                val ent = shannonEntropy(v)
                val jwt = if (PatternEngine.isJwt(v)) PatternEngine.decodeJwt(v) else null
                val start = maxOf(0, m.range.first - 36)
                val end = minOf(text.length, m.range.last + 37)
                val ctx = text.substring(start, end).replace("\n", " ").take(160)
                val conf = minOf(100, rule.baseConfidence + (if (ent >= 4.0) 2 else 0) + (if (whereFound.startsWith("LIVE")) 3 else 0))

                out.add(
                    RealCredentialFinding(
                        id = "real|$packageName|${rule.provider}|${v.hashCode()}",
                        packageName = packageName,
                        appName = appName,
                        category = rule.category,
                        provider = rule.provider,
                        name = rule.provider,
                        value = v,
                        confidence = conf,
                        entropy = ent,
                        environment = classifyEnvironment(v, sourceFile, rule.category == "PUBLIC_KEY"),
                        severity = rule.severity,
                        whereFound = whereFound,
                        sourceFile = sourceFile,
                        context = ctx,
                        jwtHeader = jwt?.header,
                        jwtPayload = jwt?.payload,
                        jwtExpired = jwt?.expired
                    )
                )
            }
        }
        return out
    }

    fun extractFromManifestMeta(
        entries: List<ManifestMetaEntry>,
        packageName: String,
        appName: String
    ): List<RealCredentialFinding> {
        val out = ArrayList<RealCredentialFinding>()
        for (e in entries) {
            out.addAll(scanText("${e.name}=${e.value}", packageName, appName, "MANIFEST_METADATA", "AndroidManifest.xml:${e.name}"))
            if (KEY_NAME_HINTS_RE.containsMatchIn(e.name) && isRealValue(e.value)) {
                val ent = shannonEntropy(e.value)
                val jwt = if (PatternEngine.isJwt(e.value)) PatternEngine.decodeJwt(e.value) else null
                out.add(
                    RealCredentialFinding(
                        id = "real|$packageName|manifest|${e.name}|${e.value.hashCode()}",
                        packageName = packageName,
                        appName = appName,
                        category = if (e.name.contains("token", true)) "TOKEN" else "API_KEY",
                        provider = inferProviderFromName(e.name),
                        name = e.name,
                        value = e.value,
                        confidence = if (ent >= 3.6) 92 else 82,
                        entropy = ent,
                        environment = classifyEnvironment(e.value, e.name, false),
                        severity = "high",
                        whereFound = "MANIFEST_METADATA",
                        sourceFile = "AndroidManifest.xml",
                        context = "<meta-data name=\"${e.name}\" value=\"${e.value.take(80)}\"/>",
                        jwtHeader = jwt?.header,
                        jwtPayload = jwt?.payload,
                        jwtExpired = jwt?.expired
                    )
                )
            }
        }
        return out.distinctBy { "${it.name}|${it.value}" }
    }

    fun extractFromArscResources(
        entries: List<ArscResourceEntry>,
        packageName: String,
        appName: String
    ): List<RealCredentialFinding> {
        val out = ArrayList<RealCredentialFinding>()
        for (e in entries) {
            out.addAll(scanText("${e.name}=${e.value}", packageName, appName, "ARSC_RESOURCE", "resources.arsc:${e.name}"))
            if (KEY_NAME_HINTS_RE.containsMatchIn(e.name) && isRealValue(e.value)) {
                val ent = shannonEntropy(e.value)
                val jwt = if (PatternEngine.isJwt(e.value)) PatternEngine.decodeJwt(e.value) else null
                out.add(
                    RealCredentialFinding(
                        id = "real|$packageName|arsc|${e.name}|${e.value.hashCode()}",
                        packageName = packageName,
                        appName = appName,
                        category = if (e.name.contains("token", true)) "TOKEN" else "API_KEY",
                        provider = inferProviderFromName(e.name),
                        name = "R.${e.resourceType}.${e.name}",
                        value = e.value,
                        confidence = if (ent >= 3.6) 91 else 80,
                        entropy = ent,
                        environment = classifyEnvironment(e.value, e.name, false),
                        severity = "high",
                        whereFound = "ARSC_RESOURCE",
                        sourceFile = "resources.arsc (${e.resourceIdHex})",
                        context = "${e.resourceType}/${e.name} = ${e.value.take(80)}",
                        jwtHeader = jwt?.header,
                        jwtPayload = jwt?.payload,
                        jwtExpired = jwt?.expired
                    )
                )
            }
        }
        return out.distinctBy { "${it.name}|${it.value}" }
    }

    fun extractFromLiveEntry(entry: CaptureEntry): List<RealCredentialFinding> {
        val out = ArrayList<RealCredentialFinding>()
        val isLive = "LIVE" in entry.tags
        val wherePrefix = if (isLive) "LIVE_NET" else "APK_STATIC"

        for ((hk, hv) in entry.reqHeaders) {
            if (KEY_NAME_HINTS_RE.containsMatchIn(hk) && isRealValue(hv, allowShortIfKnownPrefix = true)) {
                val ent = shannonEntropy(hv)
                val cleanVal = if (hv.startsWith("Bearer ", true)) hv.substring(7).trim() else hv
                val jwt = if (PatternEngine.isJwt(cleanVal)) PatternEngine.decodeJwt(cleanVal) else null
                out.add(
                    RealCredentialFinding(
                        id = "real|${entry.packageName}|hdr|$hk|${hv.hashCode()}",
                        packageName = entry.packageName,
                        appName = entry.appName,
                        category = if (hk.contains("key", true)) "API_KEY" else "TOKEN",
                        provider = if (jwt != null) "JWT Header" else if (hk.equals("authorization", true)) "Authorization Header" else hk,
                        name = hk,
                        value = hv,
                        confidence = if (isLive) 98 else 86,
                        entropy = ent,
                        environment = classifyEnvironment(hv, entry.url, false),
                        severity = "critical",
                        whereFound = "${wherePrefix}_HEADER",
                        sourceFile = entry.url.take(120),
                        context = "${entry.method} ${entry.url.take(100)}",
                        jwtHeader = jwt?.header,
                        jwtPayload = jwt?.payload,
                        jwtExpired = jwt?.expired
                    )
                )
            }
        }

        // URL query params like ?api_key=..., ?token=..., ?access_token=...
        val qPart = entry.url.substringAfter("?", "")
        if (qPart.isNotEmpty()) {
            for (pair in qPart.split("&")) {
                val eq = pair.indexOf('=')
                if (eq <= 0) continue
                val k = pair.substring(0, eq).trim()
                val v = pair.substring(eq + 1).trim()
                if (KEY_NAME_HINTS_RE.containsMatchIn(k) && isRealValue(v, allowShortIfKnownPrefix = true)) {
                    val ent = shannonEntropy(v)
                    val jwt = if (PatternEngine.isJwt(v)) PatternEngine.decodeJwt(v) else null
                    out.add(
                        RealCredentialFinding(
                            id = "real|${entry.packageName}|qry|$k|${v.hashCode()}",
                            packageName = entry.packageName,
                            appName = entry.appName,
                            category = if (k.contains("key", true)) "API_KEY" else "TOKEN",
                            provider = inferProviderFromName(k),
                            name = k,
                            value = v,
                            confidence = if (isLive) 96 else 84,
                            entropy = ent,
                            environment = classifyEnvironment(v, entry.url, false),
                            severity = "high",
                            whereFound = "${wherePrefix}_QUERY",
                            sourceFile = entry.url.substringBefore("?").take(120),
                            context = "$k=${v.take(60)}",
                            jwtHeader = jwt?.header,
                            jwtPayload = jwt?.payload,
                            jwtExpired = jwt?.expired
                        )
                    )
                }
            }
        }

        val bodyBlob = buildString {
            if (entry.reqBody.isNotBlank()) append(entry.reqBody.take(10000)).append('\n')
            if (entry.respBody.isNotBlank()) append(entry.respBody.take(14000))
        }
        if (bodyBlob.length >= 12) {
            out.addAll(scanText(bodyBlob, entry.packageName, entry.appName, "${wherePrefix}_BODY", entry.url.take(120)))
        }
        return out.distinctBy { "${it.name}|${it.value}" }
    }

    private fun inferProviderFromName(name: String): String {
        val n = name.lowercase()
        return when {
            n.contains("google") || n.contains("gcp") || n.contains("maps") -> "Google / GCP"
            n.contains("firebase") || n.contains("fcm") -> "Firebase"
            n.contains("stripe") -> "Stripe"
            n.contains("mercadopago") -> "MercadoPago"
            n.contains("aws") || n.contains("amazon") -> "AWS"
            n.contains("azure") -> "Azure"
            n.contains("supabase") -> "Supabase"
            n.contains("openai") -> "OpenAI"
            n.contains("anthropic") -> "Anthropic"
            n.contains("gemini") -> "Google Gemini"
            n.contains("mapbox") -> "Mapbox"
            n.contains("sentry") -> "Sentry"
            n.contains("facebook") || n.contains("meta") -> "Meta / Facebook"
            n.contains("onesignal") -> "OneSignal"
            n.contains("mixpanel") -> "Mixpanel"
            n.contains("amplitude") -> "Amplitude"
            n.contains("algolia") -> "Algolia"
            n.contains("pusher") -> "Pusher"
            n.contains("github") -> "GitHub"
            n.contains("jwt") -> "JWT"
            else -> "App Backend"
        }
    }
}
