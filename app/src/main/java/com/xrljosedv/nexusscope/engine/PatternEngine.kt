package com.xrljosedv.nexusscope.engine

import android.util.Base64
import com.xrljosedv.nexusscope.model.AntibotFinding
import com.xrljosedv.nexusscope.model.CaptureEntry
import com.xrljosedv.nexusscope.model.CorsFinding
import com.xrljosedv.nexusscope.model.JwtDecoded
import com.xrljosedv.nexusscope.model.MultipartUploadFinding
import com.xrljosedv.nexusscope.model.PiiFinding
import com.xrljosedv.nexusscope.model.SearchQueryFinding
import com.xrljosedv.nexusscope.model.SecretFinding
import com.xrljosedv.nexusscope.model.SecurityAuditItem
import com.xrljosedv.nexusscope.model.SessionIdFinding
import com.xrljosedv.nexusscope.model.SignatureFinding
import com.xrljosedv.nexusscope.model.SsrfFinding
import com.xrljosedv.nexusscope.model.TokenFinding
import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder

object PatternEngine {

    private data class SecretRule(val name: String, val regex: Regex, val severity: String, val group: Int = 0)
    private data class SimpleRule(val name: String, val regex: Regex, val severity: String)
    private data class AntibotRule(val name: String, val vendor: String, val regex: Regex, val severity: String)
    private data class CaptchaRule(val kind: String, val regex: Regex, val sitekeyRegex: Regex? = null)

    private val IMAGE_EXT_RE = Regex("""\.(png|jpe?g|webp|avif|bmp|ico)(\?.*|#.*)?$""", RegexOption.IGNORE_CASE)
    private val GIF_EXT_RE = Regex("""\.gif(\?.*|#.*)?$""", RegexOption.IGNORE_CASE)
    private val SVG_EXT_RE = Regex("""\.svg(\?.*|#.*)?$""", RegexOption.IGNORE_CASE)
    private val VIDEO_EXT_RE = Regex("""\.(mp4|webm|mov|mkv|m3u8|mpd|flv|ts|m4s)(\?.*|#.*)?$""", RegexOption.IGNORE_CASE)
    private val AUDIO_EXT_RE = Regex("""\.(mp3|m4a|aac|flac|wav|ogg|opus)(\?.*|#.*)?$""", RegexOption.IGNORE_CASE)
    private val STATIC_NON_MEDIA_EXT = Regex("""\.(css|woff2?|ttf|eot|map|otf)(\?|$)""", RegexOption.IGNORE_CASE)
    private val JS_BUNDLE_EXT = Regex("""\.(mjs|cjs|jsx?|tsx?|chunk\.js|bundle\.js)(\?|$)""", RegexOption.IGNORE_CASE)
    private val DRM_RE = Regex("""(widevine|playready|fairplay|license|/wv/|/drm/|getlicense|acquirelicense)""", RegexOption.IGNORE_CASE)
    private val JWT_RE = Regex("""\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b""")
    val BASE64_DATA_URI_RE = Regex("""data:(image|video|audio)/([a-zA-Z0-9+.\-]+);base64,[A-Za-z0-9+/=]{24,}""", RegexOption.IGNORE_CASE)
    val ANY_URL_RE = Regex("""(?:https?|wss?)://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{6,600}""", RegexOption.IGNORE_CASE)

    private val NOISE_CATEGORIES = listOf(
        "analytics" to Regex("""google-analytics|googletagmanager|analytics|segment\.|mixpanel|amplitude|heap\.|posthog|plausible|matomo|piwik|umami|chartbeat|parsely|statcounter|histats|metrika|msecnd|app-measurement\.com|crashlytics""", RegexOption.IGNORE_CASE),
        "ads" to Regex("""doubleclick|adsense|adservice|googlesyndication|amazon-adsystem|outbrain|taboola|criteo|appnexus|adnxs|moatads|adtrafficquality|pubmatic|openx|indexexchange|rubiconproject|casalemedia|sharethrough|gumgum|spotxchange|smartadserver|adform|adsrvr|33across|applovin|unityads|vungle|ironsrc|adcolony|chartboost|mopub|fyber|inmobi|demdex|omtrdc|adobedtm""", RegexOption.IGNORE_CASE),
        "tracking" to Regex("""facebook\.com/tr|facebook\.net|bat\.bing|sc-static|crwdcntrl|mathtag|agkn|adjust\.com|appsflyer\.com|branch\.io|kochava\.com|singular\.net|scorecardresearch|optimizely|abtasty|vwo\.com""", RegexOption.IGNORE_CASE),
        "errors" to Regex("""sentry\.io|bugsnag|rollbar|datadoghq|newrelic|logrocket|fullstory|clarity\.ms|hotjar|smartlook|nr-data""", RegexOption.IGNORE_CASE),
        "chat" to Regex("""crisp\.chat|intercom|drift\.com|tawk\.to|zendesk|zdassets|tidio""", RegexOption.IGNORE_CASE),
        "fonts" to Regex("""fonts\.googleapis|fonts\.gstatic|typekit|fontawesome""", RegexOption.IGNORE_CASE),
        "marketing" to Regex("""onesignal|braze|mailchimp|hubspot|klaviyo|yotpo|bazaarvoice|powerreviews|trustpilot""", RegexOption.IGNORE_CASE),
        "consent" to Regex("""cookiebot|onetrust|cookieconsent|trustarc|iubenda|quantcast|kissmetrics""", RegexOption.IGNORE_CASE),
        "cloudflare" to Regex("""cloudflareinsights|cdn-cgi""", RegexOption.IGNORE_CASE)
    )

    private val SECRET_RULES = listOf(
        SecretRule("AWS Access Key", Regex("""\b(AKIA|ASIA)[0-9A-Z]{16}\b"""), "critical"),
        SecretRule("AWS Secret Key", Regex("""(?:aws[_-]?(?:secret|access)[_-]?(?:access[_-]?)?key|aws_secret_access_key)["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?""", RegexOption.IGNORE_CASE), "critical", 1),
        SecretRule("AWS Session Token", Regex("""(?:aws[_-]?session[_-]?token|AWS_SESSION_TOKEN)["']?\s*[:=]\s*["']?(FwoGZXIvYXdz[A-Za-z0-9+/=]{80,})""", RegexOption.IGNORE_CASE), "critical", 1),
        SecretRule("AWS Cognito", Regex("""\b[a-z0-9-]+\.auth\.[a-z0-9-]+\.amazoncognito\.com/[a-z0-9-]+""", RegexOption.IGNORE_CASE), "high"),
        SecretRule("AWS S3 Bucket", Regex("""[a-zA-Z0-9_-]{2,}\.s3(?:\.[a-z0-9-]+)?\.amazonaws\.com""", RegexOption.IGNORE_CASE), "medium"),
        SecretRule("AWS Bedrock Key", Regex("""(?:bedrock)[_-]?(?:key|token)["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_-]{20,})["']?""", RegexOption.IGNORE_CASE), "critical", 1),
        SecretRule("AWS KMS Key", Regex("""\barn:aws:kms:[a-z0-9-]+:\d{12}:key/[a-f0-9-]{36}\b"""), "medium"),
        SecretRule("GCP Service Account", Regex("\"type\"\\s*:\\s*\"service_account\""), "critical"),
        SecretRule("GCP Service JSON", Regex("\"private_key_id\"\\s*:\\s*\"[a-f0-9]{40}\""), "critical"),
        SecretRule("GCP API Key", Regex("""\bAIza[0-9A-Za-z_-]{35}\b"""), "high"),
        SecretRule("GCP OAuth Client", Regex("""\b[0-9]{12}-[a-z0-9]{32}\.apps\.googleusercontent\.com\b"""), "medium"),
        SecretRule("Google OAuth Token", Regex("""\bya29\.[0-9A-Za-z_-]{20,}"""), "critical"),
        SecretRule("Google OAuth Refresh", Regex("""\b1//[0-9A-Za-z_-]{40,}\b"""), "critical"),
        SecretRule("Azure Storage Conn", Regex("""DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}"""), "critical"),
        SecretRule("Azure SAS Token", Regex("""\?sv=\d{4}-\d{2}-\d{2}&(?:ss|srt|sp|se|st|spr|sig)=[^"'\s&]+""", RegexOption.IGNORE_CASE), "critical"),
        SecretRule("Azure Cosmos DB", Regex("""AccountEndpoint=https://[^;]+;AccountKey=[A-Za-z0-9+/=]{60,}"""), "critical"),
        SecretRule("Azure Service Bus", Regex("""Endpoint=sb://[^;]+;SharedAccessKeyName=[^;]+;SharedAccessKey=[A-Za-z0-9+/=]{32,}"""), "critical"),
        SecretRule("Azure Function Key", Regex("""\?code=[A-Za-z0-9+/=_-]{40,}"""), "high"),
        SecretRule("Cloudflare Global API", Regex("""(?:cloudflare|cf)[_-]?(?:global[_-]?)?api[_-]?key["']?\s*[:=]\s*["']?([a-f0-9]{37})["']?""", RegexOption.IGNORE_CASE), "critical", 1),
        SecretRule("Cloudflare Worker", Regex("""https://[a-z0-9-]+\.workers\.dev[^\s'"<>]*""", RegexOption.IGNORE_CASE), "medium"),
        SecretRule("DigitalOcean Token", Regex("""\bdo[oprs]_v1_[a-f0-9]{64}\b"""), "critical"),
        SecretRule("DigitalOcean Spaces", Regex("""\b(?:spaces?_?key|DO_SPACES_KEY)["']?\s*[:=]\s*["']?([A-Z0-9]{20})["']?""", RegexOption.IGNORE_CASE), "high", 1),
        SecretRule("Vultr API Key", Regex("""(?:vultr)[_-]?(?:api[_-]?)?key["']?\s*[:=]\s*["']?([A-Z0-9]{36})["']?""", RegexOption.IGNORE_CASE), "high", 1),
        SecretRule("Oracle Cloud", Regex("""(?:oci|oracle)[_-]?(?:api[_-]?)?key["']?\s*[:=]\s*["']?([A-Za-z0-9+/=]{40,})["']?""", RegexOption.IGNORE_CASE), "critical", 1),
        SecretRule("Alibaba Access Key", Regex("""\bLTAI[A-Za-z0-9]{16,20}\b"""), "critical"),
        SecretRule("Tencent SecretId", Regex("""\bAKID[A-Za-z0-9]{13,20}\b"""), "critical"),
        SecretRule("Netlify Token", Regex("""\bnfp_[A-Za-z0-9]{40,}\b"""), "high"),
        SecretRule("Netlify Deploy Hook", Regex("""https://api\.netlify\.com/build_hooks/[a-f0-9]{24}"""), "high"),
        SecretRule("Vercel Token", Regex("""\bvercel_[A-Za-z0-9]{24,}\b"""), "high"),
        SecretRule("Vercel Blob Token", Regex("""\bvercel_blob_\w{30,}\b"""), "high"),
        SecretRule("Vercel Deploy Hook", Regex("""https://api\.vercel\.com/v1/deployments/[A-Za-z0-9]+"""), "high"),
        SecretRule("Heroku API Key", Regex("""(?:heroku)[_-]?(?:api[_-]?)?key["']?\s*[:=]\s*["']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})["']?""", RegexOption.IGNORE_CASE), "critical", 1),
        SecretRule("Fly.io Token", Regex("""\bFlyV1 [A-Za-z0-9_=.-]{60,}"""), "critical"),
        SecretRule("Render Token", Regex("""\brnd_[A-Za-z0-9]{24,}\b"""), "high"),
        SecretRule("Terraform Cloud", Regex("""\b[a-zA-Z0-9]{14}\.atlasv1\.[a-zA-Z0-9]{60,}"""), "critical"),
        SecretRule("Pulumi Token", Regex("""\bpul-[a-f0-9]{40}\b"""), "critical"),
        SecretRule("K8s Service Token", Regex("""eyJhbGciOiJSUzI1NiIsImtpZCI6[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{80,}"""), "critical"),
        SecretRule("Docker Registry Auth", Regex("\"auth\"\\s*:\\s*\"[A-Za-z0-9+/=]{40,}\""), "critical"),
        SecretRule("Doppler Token", Regex("""\bdp\.(?:pt|st|ct)\.[A-Za-z0-9_-]{32,}"""), "critical"),
        SecretRule("Vault Token", Regex("""\b(?:hvs|hvb)\.[A-Za-z0-9_-]{24,}"""), "critical"),
        SecretRule("1Password Connect", Regex("""\bops_[A-Za-z0-9+/=]{40,}"""), "critical"),
        SecretRule("Exoscale Key", Regex("""\bEXO[A-Za-z0-9]{38}\b"""), "high"),
        SecretRule("Backblaze B2 Key", Regex("""\bK00[a-zA-Z0-9]{21}\b"""), "critical"),
        SecretRule("Salesforce Token", Regex("""\b00D[A-Za-z0-9]{12,15}![A-Za-z0-9._]{60,}\b"""), "critical"),
        SecretRule("Salesforce App", Regex("""\b3MVG9[A-Za-z0-9._]{60,}\b"""), "critical"),
        SecretRule("MongoDB URI", Regex("""mongodb(\+srv)?://[^\s'"<>]+""", RegexOption.IGNORE_CASE), "critical"),
        SecretRule("PostgreSQL URI", Regex("""postgres(ql)?://[^\s'"<>]+""", RegexOption.IGNORE_CASE), "critical"),
        SecretRule("MySQL URI", Regex("""mysql://[^\s'"<>]+""", RegexOption.IGNORE_CASE), "critical"),
        SecretRule("MSSQL URI", Regex("""(?:sqlserver|mssql)://[^\s'"<>]+""", RegexOption.IGNORE_CASE), "critical"),
        SecretRule("Oracle URI", Regex("""oracle://[^\s'"<>]+""", RegexOption.IGNORE_CASE), "critical"),
        SecretRule("Redis URI", Regex("""rediss?://[^\s'"<>]+""", RegexOption.IGNORE_CASE), "high"),
        SecretRule("Cassandra URI", Regex("""cassandra://[^\s'"<>]+""", RegexOption.IGNORE_CASE), "high"),
        SecretRule("Neo4j URI", Regex("""(?:neo4j|bolt)://[^\s'"<>]+""", RegexOption.IGNORE_CASE), "high"),
        SecretRule("ClickHouse URI", Regex("""clickhouse://[^\s'"<>]+""", RegexOption.IGNORE_CASE), "high"),
        SecretRule("Elasticsearch URI", Regex("""https?://[^\s'"<>]*:9200[^\s'"<>]*"""), "high"),
        SecretRule("RabbitMQ URI", Regex("""amqps?://[^\s'"<>]+""", RegexOption.IGNORE_CASE), "high"),
        SecretRule("JDBC Conn String", Regex("""jdbc:[a-z]+://[^\s'"<>]+""", RegexOption.IGNORE_CASE), "critical"),
        SecretRule("CockroachDB URI", Regex("""cockroachdb://[^\s'"<>]+""", RegexOption.IGNORE_CASE), "critical"),
        SecretRule("Couchbase URI", Regex("""couchbases?://[^\s'"<>]+""", RegexOption.IGNORE_CASE), "critical"),
        SecretRule("SurrealDB URI", Regex("""surrealdb://[^\s'"<>]+""", RegexOption.IGNORE_CASE), "high"),
        SecretRule("Snowflake Account", Regex("""https?://[a-z0-9-]+\.[a-z0-9-]+\.snowflakecomputing\.com""", RegexOption.IGNORE_CASE), "high"),
        SecretRule("Databricks Token", Regex("""\bdapi[a-f0-9]{32}\b"""), "critical"),
        SecretRule("PlanetScale Token", Regex("""\bpscale_(?:tkn|pw)_[A-Za-z0-9_.-]{32,}\b"""), "critical"),
        SecretRule("Neon API Key", Regex("""\bnapi_[A-Za-z0-9]{36,}\b"""), "critical"),
        SecretRule("FaunaDB Secret", Regex("""\bfnAC[A-Za-z0-9]{36,}\b"""), "critical"),
        SecretRule("Xata Key", Regex("""\bxau_[A-Za-z0-9]{36,}\b"""), "critical"),
        SecretRule("Stripe Secret Key", Regex("""\bsk_(?:test|live|org)_[0-9a-zA-Z]{20,}\b"""), "critical"),
        SecretRule("Stripe Publishable", Regex("""\bpk_(?:test|live)_[0-9a-zA-Z]{20,}\b"""), "medium"),
        SecretRule("Stripe Restricted Key", Regex("""\brk_(?:test|live)_[0-9a-zA-Z]{20,}\b"""), "critical"),
        SecretRule("Stripe Webhook Secret", Regex("""\bwhsec_[A-Za-z0-9]{24,}\b"""), "critical"),
        SecretRule("MercadoPago Token", Regex("""\b(?:TEST|APP_USR)-\d{8,}-\d{4,}-[a-f0-9]{32}(?:-\d{9})?\b""", RegexOption.IGNORE_CASE), "critical"),
        SecretRule("PayPal Access Token", Regex("""\baccess_token\x24production\x24[A-Za-z0-9]{20,}\b"""), "critical"),
        SecretRule("Braintree Token", Regex("""\baccess_token\x24(?:production|sandbox)\x24[a-z0-9]{16}\x24[a-f0-9]{32}\b"""), "critical"),
        SecretRule("Square Token", Regex("""\bsq0(?:atp|csp)-[A-Za-z0-9_-]{22,}\b"""), "critical"),
        SecretRule("Razorpay Key", Regex("""\brzp_(?:test|live)_[A-Za-z0-9]{14,}"""), "high"),
        SecretRule("Shopify Access Token", Regex("""\bshp(?:at|ca|ss|pa)_[a-f0-9]{32}\b"""), "critical"),
        SecretRule("Paddle API Key", Regex("""\b(?:pdl|paddle)[_-]?(?:live|test|sandbox)[_-]?[a-z0-9]{24,}""", RegexOption.IGNORE_CASE), "critical"),
        SecretRule("Adyen API Key", Regex("""\bAQE[A-Za-z0-9+/=]{40,180}\b"""), "critical"),
        SecretRule("Flutterwave Key", Regex("""\bFLW(?:SECK|PUBK)(?:_TEST)?-[A-Za-z0-9]{32}(?:-X)?\b""", RegexOption.IGNORE_CASE), "critical"),
        SecretRule("Wompi Key", Regex("""\bpub_(?:test|prod)_[A-Za-z0-9]{32,}\b"""), "medium"),
        SecretRule("WooCommerce Key", Regex("""\b(?:ck|cs)_[a-f0-9]{40}\b"""), "critical"),
        SecretRule("Plaid Token", Regex("""\b(?:access|public)-(?:sandbox|development|production)-[a-f0-9-]{36}\b"""), "critical"),
        SecretRule("SendGrid API Key", Regex("""\bSG\.[0-9a-zA-Z_-]{16,}\.[0-9a-zA-Z_-]{20,}\b"""), "critical"),
        SecretRule("Mailgun API Key", Regex("""\bkey-[0-9a-zA-Z]{32}\b"""), "critical"),
        SecretRule("Mailchimp API Key", Regex("""\b[0-9a-f]{32}-us\d{1,2}\b"""), "high"),
        SecretRule("Brevo/Sendinblue Key", Regex("""\bxkeysib-[A-Za-z0-9_-]{40,}"""), "critical"),
        SecretRule("Resend API Key", Regex("""\bre_[A-Za-z0-9_-]{20,}\b"""), "critical"),
        SecretRule("Twilio SID", Regex("""\bAC[a-f0-9]{32}\b"""), "high"),
        SecretRule("Twilio API Key", Regex("""\bSK[a-f0-9]{32}\b"""), "high"),
        SecretRule("Twilio Auth Token", Regex("""(?:twilio[_-]?auth[_-]?token|TWILIO_AUTH_TOKEN)["']?\s*[:=]\s*["']?([a-f0-9]{32})["']?""", RegexOption.IGNORE_CASE), "critical", 1),
        SecretRule("WhatsApp/Meta Token", Regex("""\bEAA[A-Za-z0-9]{40,}"""), "critical"),
        SecretRule("Telegram Bot Token", Regex("""\b\d{8,11}:[A-Za-z0-9_-]{35}\b"""), "critical"),
        SecretRule("Telegram Webhook", Regex("""https?://api\.telegram\.org/bot\d{5,}:\w{35}/setWebhook[^\s"'<>]*""", RegexOption.IGNORE_CASE), "critical"),
        SecretRule("Discord Webhook", Regex("""https?://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d{15,}/[A-Za-z0-9_-]{40,}""", RegexOption.IGNORE_CASE), "critical"),
        SecretRule("Discord Bot Token", Regex("""\b[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{25,}"""), "critical"),
        SecretRule("Slack Token", Regex("""\bxox[bporsace]-[0-9a-zA-Z-]{10,}\b"""), "critical"),
        SecretRule("Slack App Token", Regex("""\bxapp-[A-Za-z0-9-]{10,}"""), "critical"),
        SecretRule("Slack Webhook", Regex("""https://hooks\.slack\.com/(?:services|workflows)/[A-Z0-9/]{30,}""", RegexOption.IGNORE_CASE), "critical"),
        SecretRule("Teams Webhook", Regex("""https?://[\w.-]+\.webhook\.office\.com/webhookb2/[^\s"'<>]+""", RegexOption.IGNORE_CASE), "high"),
        SecretRule("X/Twitter Bearer", Regex("""\bAAAAAAAAAAAAAAAAAAAAAA[A-Za-z0-9%]{40,}\b"""), "critical"),
        SecretRule("PubNub Key", Regex("""\b(?:pub|sub|sec)-c-[a-f0-9-]{36}\b"""), "high"),
        SecretRule("GitHub PAT", Regex("""\bgh[pousr]_[A-Za-z0-9]{36,}\b"""), "critical"),
        SecretRule("GitHub Fine-Grained PAT", Regex("""\bgithub_pat_[A-Za-z0-9_]{30,}\b"""), "critical"),
        SecretRule("GitLab PAT", Regex("""\bgl(?:pat|rt|ptt|dt|cbt|ft|imt|soat)-[A-Za-z0-9_-]{18,}\b"""), "critical"),
        SecretRule("Bitbucket App Pass", Regex("""\bATBB[A-Za-z0-9]{28}\b"""), "critical"),
        SecretRule("Atlassian Token", Regex("""\bATATT[A-Za-z0-9_-]{40,}\b"""), "critical"),
        SecretRule("NPM Token", Regex("""\bnpm_[A-Za-z0-9]{36}\b"""), "critical"),
        SecretRule("PyPI Token", Regex("""\bpypi-[A-Za-z0-9_-]{40,}\b"""), "critical"),
        SecretRule("Docker PAT", Regex("""\bdckr_pat_[A-Za-z0-9_-]{27,}\b"""), "critical"),
        SecretRule("Buildkite Token", Regex("""\bbkua_[a-f0-9]{40}\b"""), "critical"),
        SecretRule("OpenAI API Key", Regex("""\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}\b"""), "critical"),
        SecretRule("Anthropic API Key", Regex("""\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{50,}\b"""), "critical"),
        SecretRule("OpenRouter Key", Regex("""\bsk-or-v1-[a-f0-9]{40,}\b""", RegexOption.IGNORE_CASE), "critical"),
        SecretRule("Groq API Key", Regex("""\bgsk_[A-Za-z0-9]{40,}\b"""), "critical"),
        SecretRule("Perplexity Key", Regex("""\bpplx-[A-Za-z0-9]{40,}\b"""), "critical"),
        SecretRule("xAI Grok Key", Regex("""\bxai-[A-Za-z0-9]{45,}\b"""), "critical"),
        SecretRule("HuggingFace Token", Regex("""\bhf_[A-Za-z0-9]{28,}\b"""), "high"),
        SecretRule("Replicate Token", Regex("""\br8_[A-Za-z0-9]{28,}\b"""), "critical"),
        SecretRule("Fireworks AI Key", Regex("""\bfw_[A-Za-z0-9]{20,}\b"""), "critical"),
        SecretRule("Anyscale Token", Regex("""\besecret_[A-Za-z0-9]{20,}\b"""), "critical"),
        SecretRule("Pinecone API Key", Regex("""\bpcsk_[A-Za-z0-9_-]{20,}\b"""), "critical"),
        SecretRule("Voyage AI Key", Regex("""\bpa-[A-Za-z0-9_-]{36,}\b"""), "high"),
        SecretRule("Jina AI Key", Regex("""\bjina_[A-Za-z0-9_-]{36,}\b"""), "high"),
        SecretRule("Fal.ai Key", Regex("""\b[a-f0-9]{8}-[a-f0-9-]{20,}:[a-f0-9]{32}\b"""), "critical"),
        SecretRule("Freepik API Key", Regex("""\bFPSX[a-f0-9]{30,}\b"""), "high"),
        SecretRule("Baidu Qianfan", Regex("""\bbce-v3/[A-Z0-9]{8,}/[a-f0-9]{40,}"""), "critical"),
        SecretRule("Ollama Endpoint", Regex("""https?://[^\s'"]*:11434[^\s'"]*"""), "medium"),
        SecretRule("LM Studio Endpoint", Regex("""https?://[^\s'"]*:1234/v1[^\s'"]*"""), "medium"),
        SecretRule("Firebase Server Key", Regex("""\bAAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{100,}"""), "critical"),
        SecretRule("Firebase Realtime DB", Regex("""https?://[a-zA-Z0-9_-]+\.firebaseio\.com[^\s'"<>]*""", RegexOption.IGNORE_CASE), "high"),
        SecretRule("Firebase Storage", Regex("""[a-zA-Z0-9_-]+\.appspot\.com""", RegexOption.IGNORE_CASE), "medium"),
        SecretRule("Supabase URL", Regex("""https?://[a-z0-9-]+\.supabase\.co[^\s'"<>]*""", RegexOption.IGNORE_CASE), "high"),
        SecretRule("Supabase Secret Key", Regex("""\bsb_secret_[A-Za-z0-9_-]{18,}\b"""), "critical"),
        SecretRule("Supabase Personal Token", Regex("""\bsbp_[a-f0-9]{40}\b"""), "critical"),
        SecretRule("Okta SSWS", Regex("""\bSSWS [A-Za-z0-9_-]{36,}\b"""), "critical"),
        SecretRule("Stytch Secret", Regex("""\bsecret-(?:test|live)-[A-Za-z0-9_-]{36,}\b"""), "critical"),
        SecretRule("Ory Token", Regex("""\bory_[a-zA-Z0-9_-]{30,}\b"""), "critical"),
        SecretRule("Notion Token", Regex("""\b(?:secret|ntn)_[A-Za-z0-9]{32,}\b"""), "critical"),
        SecretRule("Airtable PAT", Regex("""\bpat[A-Za-z0-9]{14}\.[a-f0-9]{64}\b"""), "critical"),
        SecretRule("Linear API Key", Regex("""\blin_(?:api|oauth)_[A-Za-z0-9]{36,}\b"""), "critical"),
        SecretRule("Asana PAT", Regex("""\b[12]/[0-9]{15,}/[0-9]{15,}:[a-f0-9]{32}\b"""), "critical"),
        SecretRule("ClickUp Token", Regex("""\bpk_[0-9]{6,10}_[A-Z0-9]{32}\b"""), "critical"),
        SecretRule("Figma PAT", Regex("""\bfigd_[A-Za-z0-9_-]{36,}\b"""), "critical"),
        SecretRule("Contentful PAT", Regex("""\bCFPAT-(?:PR)?[A-Za-z0-9_-]{36,}\b"""), "critical"),
        SecretRule("HubSpot PAT", Regex("""\bpat-(?:na1|eu1)-[a-f0-9-]{36}\b"""), "critical"),
        SecretRule("Mapbox Secret", Regex("""\bsk\.eyJ[A-Za-z0-9_-]{40,}\b"""), "critical"),
        SecretRule("Mapbox Public", Regex("""\bpk\.eyJ[A-Za-z0-9_-]{40,}\b"""), "medium"),
        SecretRule("Cloudinary URL", Regex("""cloudinary://[0-9]+:[A-Za-z0-9_-]+@[A-Za-z0-9-]+"""), "critical"),
        SecretRule("Sentry DSN", Regex("""https://[a-f0-9]{32}@(?:o\d+\.)?[a-z0-9.-]*ingest\.sentry\.io/\d+"""), "medium"),
        SecretRule("Sentry Auth Token", Regex("""\bsntr(?:ys|yu)_[A-Za-z0-9_-]{40,}\b"""), "critical"),
        SecretRule("New Relic Key", Regex("""\bNRAK-[A-Z0-9]{27}\b"""), "critical"),
        SecretRule("Grafana Token", Regex("""\bglsa_[A-Za-z0-9]{32}_[a-f0-9]{8}\b"""), "critical"),
        SecretRule("Dynatrace Token", Regex("""\bdt0c01\.[A-Z0-9]{24}\.[A-Z0-9]{64}\b"""), "critical"),
        SecretRule("LaunchDarkly Key", Regex("""\b(?:sdk|api|mob)-[a-f0-9-]{36}\b"""), "high"),
        SecretRule("PostHog Key", Regex("""\bph[cx]_[A-Za-z0-9]{36,}\b"""), "high"),
        SecretRule("Axiom Token", Regex("""\bxaat-[A-Za-z0-9-]{30,}\b"""), "critical"),
        SecretRule("Appwrite Key", Regex("""\bstandard_[a-f0-9]{64}\b"""), "critical"),
        SecretRule("Cal.com Key", Regex("""\bcal_(?:live|test)_[A-Za-z0-9]{36,}\b"""), "critical"),
        SecretRule("Retool Token", Regex("""\bretool_[A-Za-z0-9]{36,}\b"""), "high"),
        SecretRule("Infisical Token", Regex("""\bst\.[a-f0-9-]{36}\.[A-Za-z0-9_-]{36,}\b"""), "critical"),
        SecretRule("Postman API Key", Regex("""\bPMAK-[A-Za-z0-9-]{20,}\b"""), "high"),
        SecretRule("n8n API Key", Regex("""\bn8n_api_[A-Za-z0-9]{28,}\b"""), "critical"),
        SecretRule("CapSolver Key", Regex("""\bCAP-[A-F0-9]{32}\b"""), "high"),
        SecretRule("CaptchaAI Key", Regex("""\bca_[a-f0-9]{32}\b"""), "high"),
        SecretRule("BestCaptchasolver", Regex("""\bBCS-[A-Za-z0-9_-]{20,}\b"""), "high"),
        SecretRule("Apify Token", Regex("""\bapify_api_[A-Za-z0-9]{20,}\b"""), "high"),
        SecretRule("Scrapfly Key", Regex("""\bscp[_-]?[a-z0-9]{20,}\b""", RegexOption.IGNORE_CASE), "high"),
        SecretRule("Crawlbase Token", Regex("""\bc_[a-zA-Z0-9]{35}\b"""), "high"),
        SecretRule("Captcha Solver URL", Regex("""https?://[^\s"'<>]*(?:2captcha|anticaptcha|capsolver|yescaptcha|deathbycaptcha|captchaai|sadcaptcha)[^\s"'<>]*""", RegexOption.IGNORE_CASE), "high"),
        SecretRule("Zapier Webhook", Regex("""https://hooks\.zapier\.com/hooks/catch/\d+/[A-Za-z0-9]+/?"""), "high"),
        SecretRule("Make Webhook", Regex("""https?://hooks?\.[a-z0-9-]*make\.com/[A-Za-z0-9]+""", RegexOption.IGNORE_CASE), "high"),
        SecretRule("IFTTT Webhook", Regex("""maker\.ifttt\.com/trigger/[a-z0-9_-]+/with/key/[A-Za-z0-9_-]+""", RegexOption.IGNORE_CASE), "high"),
        SecretRule("Pipedream Webhook", Regex("""https?://[a-z0-9]+\.m\.pipedream\.net/[A-Za-z0-9]+""", RegexOption.IGNORE_CASE), "high"),
        SecretRule("Twitch OAuth", Regex("""\boauth:[a-z0-9]{30}\b"""), "critical"),
        SecretRule("Alchemy Key", Regex("""\balch_[A-Za-z0-9_-]{28,}\b"""), "critical"),
        SecretRule("CoinGecko Key", Regex("""\bCG-[A-Za-z0-9]{24,}\b"""), "high"),
        SecretRule("Pexels Key", Regex("""\b563492ad6f91700001000001[a-f0-9]{24}\b"""), "high"),
        SecretRule("Private Key PEM", Regex("""-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"""), "critical"),
        SecretRule("Age Secret Key", Regex("""AGE-SECRET-KEY-1[A-Z0-9]{50,}"""), "critical"),
        SecretRule("Tailscale Key", Regex("""\btskey-(?:auth|api)-[A-Za-z0-9-]{20,}\b"""), "critical"),
        SecretRule("Spring Actuator", Regex("""/actuator(?:/[^\s"'<>]*)?""", RegexOption.IGNORE_CASE), "critical"),
        SecretRule("Swagger/OpenAPI", Regex("""/(?:swagger(?:-ui)?(?:\.html|/)?|api-docs|openapi\.(?:json|yaml|yml))""", RegexOption.IGNORE_CASE), "high"),
        SecretRule("Env Leak Path", Regex("""/(?:\.env|\.git/config|\.git/HEAD)(?:$|\?)""", RegexOption.IGNORE_CASE), "critical"),
        SecretRule("Argon2 Hash", Regex("""\x24argon2(?:id|i|d)\x24[^\s"']{15,256}""", RegexOption.IGNORE_CASE), "medium"),
        SecretRule("Bcrypt Hash", Regex("""\x242[aby]\x24\d{2}\x24[./A-Za-z0-9]{53}"""), "medium"),
        SecretRule("JWT Token", JWT_RE, "medium"),
        SecretRule("Bearer Token", Regex("""\bBearer\s+[A-Za-z0-9_.\-+/=]{20,}""", RegexOption.IGNORE_CASE), "high"),
        SecretRule("Basic Auth", Regex("""\bBasic\s+[A-Za-z0-9+/=]{16,}"""), "high"),
        SecretRule("API Key (ctx)", Regex("""(?:api[_-]?key|apikey|access[_-]?key|app[_-]?key|client[_-]?secret|auth[_-]?key|secret[_-]?key|x-api-key|x-auth-token|jwt[_-]?secret|session[_-]?secret|nextauth[_-]?secret)["']?\s*[:=]\s*["']?([A-Za-z0-9_\-./+=]{16,120})["']?""", RegexOption.IGNORE_CASE), "high", 1),
        SecretRule("Password (ctx)", Regex("""(?:password|passwd|pwd)["']?\s*[:=]\s*["']([^"'\s]{6,80})["']""", RegexOption.IGNORE_CASE), "high", 1),
        SecretRule("Env Var Secret", Regex("""(?:[A-Z_]{3,}_(?:SECRET|TOKEN|KEY|PASSWORD))["']?\s*[:=]\s*["']([^"'\s]{8,120})["']"""), "high", 1)
    )

    private val PII_RULES = listOf(
        SimpleRule("Email", Regex("""\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,15}\b"""), "medium"),
        SimpleRule("Phone (E.164)", Regex("""\+(?:[0-9]{1,3}[-.\s]?){1,3}[0-9]{7,12}\b"""), "medium"),
        SimpleRule("Credit Card", Regex("""\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b"""), "critical"),
        SimpleRule("SSN (US)", Regex("""\b(?!000|666|9\d\d)\d{3}-\d{2}-\d{4}\b"""), "critical"),
        SimpleRule("IBAN", Regex("""\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"""), "high"),
        SimpleRule("RUC (PE)", Regex("""\b(?:10|15|17|20)\d{9}\b"""), "high"),
        SimpleRule("DNI (ES)", Regex("""\b\d{8}[A-HJ-NP-TV-Z]\b"""), "critical"),
        SimpleRule("NIE (ES)", Regex("""\b[XYZ]\d{7}[A-HJ-NP-TV-Z]\b"""), "critical"),
        SimpleRule("CURP (MX)", Regex("""\b[A-Z]{4}\d{6}[HM][A-Z]{5}[A-Z0-9]\d\b"""), "critical"),
        SimpleRule("RFC (MX)", Regex("""\b[A-Z]{3,4}\d{6}[A-Z0-9]{3}\b"""), "high"),
        SimpleRule("CPF (BR)", Regex("""\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"""), "critical"),
        SimpleRule("CNPJ (BR)", Regex("""\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b"""), "high"),
        SimpleRule("RUT (CL)", Regex("""\b\d{1,2}\.\d{3}\.\d{3}-[\dK]\b"""), "critical"),
        SimpleRule("CUIL (AR)", Regex("""\b(?:20|23|24|27|30|33|34)-\d{8}-\d\b"""), "critical"),
        SimpleRule("PAN (IN)", Regex("""\b[A-Z]{5}\d{4}[A-Z]\b"""), "critical"),
        SimpleRule("NRIC (SG)", Regex("""\b[STFGM]\d{7}[A-Z]\b"""), "critical"),
        SimpleRule("MAC Address", Regex("""\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"""), "low"),
        SimpleRule("ICCID SIM", Regex("""\b89\d{17,18}\b"""), "high"),
        SimpleRule("GPS Coordinates", Regex("""-?\d{1,2}\.\d{4,},\s?-?\d{1,3}\.\d{4,}"""), "medium"),
        SimpleRule("IPv4 Public", Regex("""\b(?!(?:0|10|127|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.)(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b"""), "low")
    )

    private val ANTIBOT_RULES = listOf(
        AntibotRule("Cloudflare", "Cloudflare", Regex("""(?:__cf_bm|__cfruid|cf_clearance|_cfuvid|cf_chl_|cdn-cgi/challenge|cf-mitigated|challenges\.cloudflare\.com)""", RegexOption.IGNORE_CASE), "high"),
        AntibotRule("Cloudflare Turnstile", "Cloudflare Turnstile", Regex("""(?:challenges\.cloudflare\.com|turnstile)""", RegexOption.IGNORE_CASE), "high"),
        AntibotRule("Akamai Bot Manager", "Akamai", Regex("""(?:_abck|bm_sz|ak_bmsc|akamai|_bm_cm|sensor_data)""", RegexOption.IGNORE_CASE), "high"),
        AntibotRule("DataDome", "DataDome", Regex("""(?:datadome|dd_cookie|dd_ses|x-dd-b|captcha\.datadome)""", RegexOption.IGNORE_CASE), "critical"),
        AntibotRule("PerimeterX / HUMAN", "PerimeterX", Regex("""(?:_pxhd|_pxvid|_px\d|px-captcha|perimeterx|humansecurity|human-challenge)""", RegexOption.IGNORE_CASE), "critical"),
        AntibotRule("Kasada", "Kasada", Regex("""(?:x-kpsdk-ct|x-kpsdk-cd|kasada|kp_uid)""", RegexOption.IGNORE_CASE), "critical"),
        AntibotRule("Imperva / Incapsula", "Imperva", Regex("""(?:incap_ses|visid_incap|nlbi_|incapsula|imperva)""", RegexOption.IGNORE_CASE), "high"),
        AntibotRule("AWS WAF", "AWS WAF", Regex("""(?:aws-waf-token|awswaf|captcha\.awswaf)""", RegexOption.IGNORE_CASE), "high"),
        AntibotRule("F5 / Shape", "F5/Shape", Regex("""(?:TS[0-9a-f]{8}|f5_cspm|ShapeSecurity|x-shape)""", RegexOption.IGNORE_CASE), "high"),
        AntibotRule("Radware", "Radware", Regex("""(?:rbzid|radware|__uzm)""", RegexOption.IGNORE_CASE), "high"),
        AntibotRule("Distil Networks", "Distil", Regex("""(?:distil|d\.distil)""", RegexOption.IGNORE_CASE), "high"),
        AntibotRule("Forter", "Forter", Regex("""(?:forter|ftr_)""", RegexOption.IGNORE_CASE), "medium"),
        AntibotRule("Reblaze", "Reblaze", Regex("""(?:reblaze|_rbz)""", RegexOption.IGNORE_CASE), "high"),
        AntibotRule("Sucuri", "Sucuri", Regex("""(?:sucuri|x-sucuri)""", RegexOption.IGNORE_CASE), "medium"),
        AntibotRule("GCP Cloud Armor", "GCP Armor", Regex("""(?:cloud-armor|gca_)""", RegexOption.IGNORE_CASE), "medium"),
        AntibotRule("Fastly Bot Mgmt", "Fastly Bot", Regex("""(?:signal[_-]?sciences|fastly-signal)""", RegexOption.IGNORE_CASE), "high"),
        AntibotRule("Netacea", "Netacea", Regex("""(?:netacea|__na__)""", RegexOption.IGNORE_CASE), "high"),
        AntibotRule("Queue-it", "Queue-it", Regex("""(?:queue-it|queueittoken)""", RegexOption.IGNORE_CASE), "medium"),
        AntibotRule("Sift Science", "Sift", Regex("""(?:siftscience|_sift_sid)""", RegexOption.IGNORE_CASE), "medium"),
        AntibotRule("Kount", "Kount", Regex("""(?:kount\.com|kount)""", RegexOption.IGNORE_CASE), "medium"),
        AntibotRule("Riskified", "Riskified", Regex("""(?:riskified|_rs_)""", RegexOption.IGNORE_CASE), "medium"),
        AntibotRule("Arkose Labs", "Arkose", Regex("""(?:arkoselabs|funcaptcha)""", RegexOption.IGNORE_CASE), "high"),
        AntibotRule("CHEQ", "CHEQ", Regex("""(?:cheq\.ai|cheq)""", RegexOption.IGNORE_CASE), "high"),
        AntibotRule("ThreatMetrix", "ThreatMetrix", Regex("""(?:threatmetrix|tmx_)""", RegexOption.IGNORE_CASE), "medium"),
        AntibotRule("Play Integrity / SafetyNet", "Google Integrity", Regex("""(?:playintegrity|safetynet|integrity\.googleapis\.com|recaptchaenterprise)""", RegexOption.IGNORE_CASE), "high"),
        AntibotRule("Root / Frida Guard", "Anti-Tamper", Regex("""(?:rootbeer|frida-server|magisk|xposed|sslpinning|certificatepinner)""", RegexOption.IGNORE_CASE), "high")
    )

    private val CAPTCHA_RULES = listOf(
        CaptchaRule("Cloudflare Turnstile", Regex("""(?:challenges\.cloudflare\.com|turnstile)""", RegexOption.IGNORE_CASE), Regex("""0x4[A-Za-z0-9_-]{15,}""")),
        CaptchaRule("Cloudflare Challenge", Regex("""(?:cf_chl_|cf-chl-widget|cf-mitigated)""", RegexOption.IGNORE_CASE), Regex("""0x4[A-Za-z0-9_-]{15,}""")),
        CaptchaRule("reCAPTCHA Enterprise", Regex("""(?:recaptcha/enterprise|recaptchaenterprise)""", RegexOption.IGNORE_CASE), Regex("""6L[0-9A-Za-z_-]{38}""")),
        CaptchaRule("reCAPTCHA", Regex("""(?:google\.com/recaptcha|gstatic\.com/recaptcha|grecaptcha)""", RegexOption.IGNORE_CASE), Regex("""6L[0-9A-Za-z_-]{38}""")),
        CaptchaRule("hCaptcha", Regex("""(?:hcaptcha\.com|h-captcha)""", RegexOption.IGNORE_CASE), Regex("""[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}""")),
        CaptchaRule("Arkose / FunCaptcha", Regex("""(?:arkoselabs|funcaptcha)""", RegexOption.IGNORE_CASE), Regex("""[A-F0-9]{8}-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{12}""")),
        CaptchaRule("GeeTest", Regex("""(?:geetest|gcaptcha4)""", RegexOption.IGNORE_CASE), Regex("""[a-f0-9]{32}""")),
        CaptchaRule("MTCaptcha", Regex("""(?:mtcaptcha|MTPublic-)""", RegexOption.IGNORE_CASE), Regex("""MTPublic-[A-Za-z0-9_-]{24,}""")),
        CaptchaRule("Friendly Captcha", Regex("""(?:friendlycaptcha|frc-captcha)""", RegexOption.IGNORE_CASE), Regex("""FCM[A-Za-z0-9_-]{16,}""")),
        CaptchaRule("Yandex SmartCaptcha", Regex("""(?:smartcaptcha|yandex\.ru/captcha)""", RegexOption.IGNORE_CASE), Regex("""ysc1_[A-Za-z0-9]{36,}""")),
        CaptchaRule("AWS WAF Captcha", Regex("""(?:captcha\.awswaf|awswaf\.com/captcha)""", RegexOption.IGNORE_CASE)),
        CaptchaRule("DataDome Captcha", Regex("""(?:datadome.*captcha|geo\.captcha\.datadome)""", RegexOption.IGNORE_CASE)),
        CaptchaRule("DDoS-Guard", Regex("""(?:ddos-guard|ddosguard)""", RegexOption.IGNORE_CASE))
    )

    private val AUDIT_RISK_RULES = listOf(
        Triple("TrustAllCerts / SSL Bypass", Regex("""(?:X509TrustManager|ALLOW_ALL_HOSTNAME_VERIFIER|rejectUnauthorized\s*:\s*false)""", RegexOption.IGNORE_CASE), "high"),
        Triple("WebView JS Bridge", Regex("""addJavascriptInterface""", RegexOption.IGNORE_CASE), "medium"),
        Triple("eval / Function Dinámico", Regex("""\b(?:eval|new\s+Function)\s*\("""), "high"),
        Triple("Weak Crypto (MD5/SHA1)", Regex("""(?:MessageDigest\.getInstance\(["'](?:MD5|SHA-?1)["']\)|createHash\(["'](?:md5|sha1)["']\))""", RegexOption.IGNORE_CASE), "medium"),
        Triple("JWT sin verificar firma", Regex("""\bjwt\.decode\s*\(""", RegexOption.IGNORE_CASE), "high"),
        Triple("CORS Abierto (*)", Regex("""Access-Control-Allow-Origin["']?\s*[:=]\s*["']\*""", RegexOption.IGNORE_CASE), "medium"),
        Triple("InnerHTML / XSS Sink", Regex("""(?:\.innerHTML\s*=|dangerouslySetInnerHTML|bypassSecurityTrustHtml)"""), "medium"),
        Triple("Bypass Param (?admin/debug)", Regex("""[?&](?:admin=1|debug=1|test=1|bypass=1|skip_auth=1|noauth=1)""", RegexOption.IGNORE_CASE), "high"),
        Triple("SQL Concatenación", Regex("""\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n]{0,120}(?:\$\{|\+\s*\w+)"""), "medium")
    )

    private val CDN_PATTERNS = listOf(
        Regex("""\.cloudfront\.net""", RegexOption.IGNORE_CASE) to "CloudFront",
        Regex("""\.akamaized\.net|akamaihd\.net""", RegexOption.IGNORE_CASE) to "Akamai",
        Regex("""\.fastly\.net""", RegexOption.IGNORE_CASE) to "Fastly",
        Regex("""\.b-cdn\.net|bunnycdn""", RegexOption.IGNORE_CASE) to "BunnyCDN",
        Regex("""\.cloudflarestream\.com|videodelivery\.net""", RegexOption.IGNORE_CASE) to "Cloudflare Stream",
        Regex("""\.googlevideo\.com""", RegexOption.IGNORE_CASE) to "Google Video",
        Regex("""\.vimeocdn\.com""", RegexOption.IGNORE_CASE) to "Vimeo",
        Regex("""\.mux\.com|litix\.io""", RegexOption.IGNORE_CASE) to "Mux",
        Regex("""\.tiktokcdn(-us)?\.com|byteoversea|ibyteimg""", RegexOption.IGNORE_CASE) to "TikTok CDN",
        Regex("""\.azureedge\.net""", RegexOption.IGNORE_CASE) to "Azure CDN",
        Regex("""\.cdninstagram\.com|fbcdn\.net""", RegexOption.IGNORE_CASE) to "Meta CDN",
        Regex("""ttvnw\.net""", RegexOption.IGNORE_CASE) to "Twitch",
        Regex("""sticker\.ly|snowcorp|pstatic\.net|line-scdn|stickerly""", RegexOption.IGNORE_CASE) to "Sticker/Snow CDN",
        Regex("""\.r2\.dev""", RegexOption.IGNORE_CASE) to "Cloudflare R2",
        Regex("""\.s3(?:\.[a-z0-9-]+)?\.amazonaws\.com""", RegexOption.IGNORE_CASE) to "AWS S3"
    )

    private val TUNNEL_PATTERNS = listOf(
        Regex("""/tunnel\?""", RegexOption.IGNORE_CASE) to "tunnel",
        Regex("""/share/download""", RegexOption.IGNORE_CASE) to "terabox",
        Regex("""/api/download""", RegexOption.IGNORE_CASE) to "api_tunnel",
        Regex("""/proxy[/_-]?download""", RegexOption.IGNORE_CASE) to "proxy_download",
        Regex("""/stream[/_-]?proxy""", RegexOption.IGNORE_CASE) to "stream_proxy",
        Regex("""/get[/_-]?file\?""", RegexOption.IGNORE_CASE) to "get_file",
        Regex("""/download[/_-]?link""", RegexOption.IGNORE_CASE) to "download_link",
        Regex("""/hls/.*\.m3u8\?""", RegexOption.IGNORE_CASE) to "hls_tunnel",
        Regex("""(?:media|dl|cdn|d)\d*\.[^/]+/[^?]*\?[^"'\s]*(?:sig|signature|token|expires)=""", RegexOption.IGNORE_CASE) to "media_tunnel"
    )

    private val API_HINTS = listOf(
        "/api/", "/ajax/", "/graphql", "/rest/", "/rpc/", "/v1/", "/v2/", "/v3/", "/v4/", "/v5/",
        ".json", "/gql", "/wp-json", "/_next/data/", "/_nuxt/", "/trpc", "/socket.io", "/oauth", "/auth/",
        "/token", "/login", "/session", "/webhook", "/search", "smartsearch", "stickerpack", "/upload",
        "api.", "gateway.", "backend.", "graphql.", "gmail.googleapis.com", "graph.microsoft.com"
    )

    private val AUTH_QUERY_KEYS = listOf(
        "token=", "sig=", "signature=", "key=", "apikey=", "api_key=", "hash=", "exp=",
        "expires=", "auth=", "access_token=", "x-signature=", "id_token=", "code=", "session_id=", "sid="
    )

    private val SIG_HEADER_RE = Regex("""(?:^|-)(?:sign|signature|hmac|sig|digest|checksum|content-hash|amz-signature|hub-signature|cf-signature|timestamp|nonce)(?:$|-|256|1)""", RegexOption.IGNORE_CASE)
    private val SIG_PARAM_RE = Regex("""^(?:_{0,2}(?:sig|signature|hmac|hash|sign|nonce|ts|timestamp|expires|exp|mac|checksum)|x-(?:signature|expires|timestamp))$""", RegexOption.IGNORE_CASE)

    private val SEARCH_PARAM_KEYS = setOf(
        "q", "s", "search", "query", "keyword", "keywords", "term", "wd", "text", "tag", "filter", "smartsearch"
    )

    private val DOWNLOAD_EXT = mapOf(
        "video" to listOf(".mp4", ".mkv", ".avi", ".mov", ".webm", ".m3u8", ".ts", ".flv", ".mpd"),
        "audio" to listOf(".mp3", ".wav", ".flac", ".aac", ".ogg", ".m4a", ".opus"),
        "document" to listOf(".pdf", ".docx", ".xlsx", ".pptx", ".epub"),
        "archive" to listOf(".zip", ".rar", ".7z", ".tar", ".gz", ".apk", ".xapk")
    )

    private val FALSE_POSITIVES = listOf(
        Regex("""^0{12,}$"""),
        Regex("""^f{12,}$""", RegexOption.IGNORE_CASE),
        Regex("""^(?:test|demo|example|sample|placeholder|your[_-]|xxx|changeme)""", RegexOption.IGNORE_CASE),
        Regex("""^(?:undefined|null|true|false|localhost)$""", RegexOption.IGNORE_CASE)
    )

    private val SENSITIVE_HEADER_RE = Regex(
        """(?:authorization|proxy-authorization|cookie|set-cookie|api[_-]?key|access[_-]?key|client[_-]?secret|x-auth-token|x-access-token|x-api-key|x-csrf-token|x-xsrf-token|x-session|x-owa-canary|x-goog-authuser|bearer|session[_-]?id|subscription-key)""",
        RegexOption.IGNORE_CASE
    )

    private val MAIL_SESSION_COOKIE_RE = Regex(
        """^(?:SID|HSID|SSID|APISID|SAPISID|__Secure-1PSID|__Secure-3PSID|__Secure-1PAPISID|__Secure-3PAPISID|__Secure-1PSIDTS|__Secure-3PSIDTS|SIDCC|OSID|GMAIL_AT|ESTSAUTH|ESTSAUTHPERSISTENT|RPSSecAuth|MsaAuth|OWA|X-OWA-CANARY|AUTH-[A-Za-z0-9]+|PHPSESSID|JSESSIONID|connect\.sid|_sid|session|session_id|sessionid|session_token|access_token|refresh_token|id_token|csrf|xsrf|token)$""",
        RegexOption.IGNORE_CASE
    )

    private val SESSION_ID_FIELD_RE = Regex(
        """["']((?:session[_-]?id|session[_-]?uid|session[_-]?token|sid|jsessionid|phpsessid|user[_-]?id|account[_-]?id|uid|profile[_-]?id|tenant[_-]?id|org[_-]?id|client[_-]?id|app[_-]?id|device[_-]?id|workspace[_-]?id|customer[_-]?id|email|mail))["']\s*[:=]\s*["']([^"'\r\n]{2,220})["']""",
        RegexOption.IGNORE_CASE
    )

    private val SSRF_PARAM_RE = Regex(
        """[?&](url|redirect|redirect_uri|return|returnUrl|next|target|dest|destination|continue|callback|forward|goto|link|to|ref)=([^&\s"'<>]{3,220})""",
        RegexOption.IGNORE_CASE
    )

    private val MULTIPART_DISP_RE = Regex(
        """Content-Disposition:\s*form-data;\s*name="([^"]{1,80})"(?:;\s*filename="([^"]{1,160})")?""",
        RegexOption.IGNORE_CASE
    )

    fun isFalsePositive(value: String): Boolean {
        val v = value.trim()
        if (v.length < 6) return true
        if (v.length > 480 && (v.contains("AAAA") || v.contains("IEND") || v.startsWith("iVBORw0KGgo"))) return true
        return FALSE_POSITIVES.any { it.containsMatchIn(v) }
    }

    fun classifyMediaUrl(url: String, contentType: String = "", magicBytes: ByteArray? = null): Pair<String, String>? {
        return MediaSniffer.classify(url, contentType, magicBytes)
    }

    fun looksLikeAuthKey(name: String, value: String): Boolean {
        if (MAIL_SESSION_COOKIE_RE.matches(name.trim())) return true
        val low = name.lowercase()
        if (Regex("""token|auth|session|sess|sid|jwt|access|refresh|secret|csrf|xsrf|login|bearer|oauth|cookie|apikey|api_key|mail|canary""").containsMatchIn(low)) return true
        if (JWT_RE.matches(value.trim())) return true
        if (value.startsWith("ya29.") || value.startsWith("1//") || value.startsWith("Bearer ", true)) return true
        return false
    }

    fun isJwt(value: String): Boolean = JWT_RE.matches(value.trim())

    fun categorizeNoise(url: String): String? {
        for ((cat, re) in NOISE_CATEGORIES) if (re.containsMatchIn(url)) return cat
        return null
    }

    fun detectCdn(url: String): String? {
        for ((re, name) in CDN_PATTERNS) if (re.containsMatchIn(url)) return name
        return null
    }

    fun detectTunnel(url: String): String? {
        for ((re, type) in TUNNEL_PATTERNS) if (re.containsMatchIn(url)) return type
        return null
    }

    fun detectDownload(url: String, contentType: String = ""): String? {
        val low = url.lowercase()
        for ((cat, exts) in DOWNLOAD_EXT) if (exts.any { low.contains(it) }) return cat
        val ct = contentType.lowercase()
        return when {
            ct.contains("video/") -> "video"
            ct.contains("audio/") -> "audio"
            ct.contains("octet-stream") -> "data"
            ct.contains("/pdf") -> "document"
            ct.contains("zip") || ct.contains("android.package-archive") -> "archive"
            else -> null
        }
    }

    fun isApi(url: String, method: String, contentType: String = ""): Boolean {
        if (STATIC_NON_MEDIA_EXT.containsMatchIn(url) || JS_BUNDLE_EXT.containsMatchIn(url)) return false
        if (classifyMediaUrl(url, contentType) != null) return false
        if (method.uppercase() in setOf("POST", "PUT", "DELETE", "PATCH")) return true
        val low = url.lowercase()
        if (API_HINTS.any { low.contains(it) }) return true
        if (contentType.lowercase().contains("json")) return true
        return false
    }

    fun apiType(url: String): String {
        val u = url.lowercase()
        return when {
            u.contains("/graphql") || u.contains("/gql") -> "graphql"
            u.contains("search") || u.contains("smartsearch") -> "search_api"
            u.contains("/upload") -> "upload_api"
            u.contains("/trpc") -> "trpc"
            u.contains("/socket.io") || u.startsWith("ws://") || u.startsWith("wss://") -> "websocket"
            u.contains("/wp-json") -> "wp_rest"
            Regex("""/v[1-9]/""").containsMatchIn(u) -> "versioned_api"
            u.contains("gmail") || u.contains("mail.google") || u.contains("graph.microsoft") || u.contains("outlook") -> "mail_api"
            u.contains("/api/") || u.contains("://api.") -> "rest_api"
            u.contains("/oauth") || u.contains("/auth") || u.contains("/token") -> "auth_api"
            u.contains("firebaseio.com") || u.contains("firestore") -> "firebase"
            u.contains("supabase.co") -> "supabase"
            u.contains("download") -> "download_api"
            u.contains("stream") -> "stream_api"
            else -> "api"
        }
    }

    fun hasAuthParams(url: String): Boolean {
        val u = url.lowercase()
        return AUTH_QUERY_KEYS.any { u.contains(it) }
    }

    fun detectSearchQuery(packageName: String, appName: String, url: String, method: String, body: String = ""): SearchQueryFinding? {
        try {
            val qPart = url.substringAfter("?", "")
            if (qPart.isNotEmpty()) {
                for (pair in qPart.split("&")) {
                    val eq = pair.indexOf('=')
                    if (eq <= 0) continue
                    val k = pair.substring(0, eq).trim()
                    val rawV = pair.substring(eq + 1).trim()
                    if (k.lowercase() in SEARCH_PARAM_KEYS && rawV.isNotEmpty()) {
                        val decoded = try { URLDecoder.decode(rawV, "UTF-8") } catch (_: Exception) { rawV }
                        return SearchQueryFinding(packageName, appName, k, decoded.take(120), url, method)
                    }
                }
            }
            if (url.contains("search", true) || url.contains("smartSearch", true) || url.contains("suggest", true)) {
                val kwMatch = Regex("""["'](?:keyword|query|q|search|term)["']\s*:\s*["']([^"']{1,120})["']""", RegexOption.IGNORE_CASE).find(body)
                val valStr = kwMatch?.groupValues?.getOrNull(1) ?: "(endpoint de búsqueda)"
                return SearchQueryFinding(packageName, appName, "keyword", valStr, url, method)
            }
        } catch (_: Exception) {}
        return null
    }

    fun parseMultipartUpload(
        packageName: String,
        appName: String,
        method: String,
        url: String,
        reqHeaders: Map<String, String>,
        reqBody: String,
        source: String
    ): MultipartUploadFinding? {
        val ct = reqHeaders.entries.firstOrNull { it.key.equals("Content-Type", true) }?.value ?: ""
        if (!ct.contains("multipart/form-data", true) && !reqBody.contains("Content-Disposition: form-data", true)) {
            return null
        }
        val files = ArrayList<String>()
        val fields = LinkedHashMap<String, String>()
        for (m in MULTIPART_DISP_RE.findAll(reqBody)) {
            val fieldName = m.groupValues[1]
            val fileName = m.groupValues.getOrNull(2).orEmpty()
            if (fileName.isNotBlank()) files.add("$fieldName ($fileName)") else fields[fieldName] = "form-field"
        }
        if (files.isEmpty() && fields.isEmpty()) return null
        return MultipartUploadFinding(packageName, appName, method, url, files.distinct(), fields, source)
    }

    fun extractSignatures(
        packageName: String,
        appName: String,
        method: String,
        url: String,
        reqHeaders: Map<String, String>
    ): List<SignatureFinding> {
        val out = ArrayList<SignatureFinding>()
        for ((k, v) in reqHeaders) {
            if (SIG_HEADER_RE.containsMatchIn(k) && v.length >= 4) {
                out.add(SignatureFinding(packageName, appName, "header", k, v.take(160), method, url))
            }
        }
        val qPart = url.substringAfter("?", "")
        if (qPart.isNotEmpty()) {
            for (pair in qPart.split("&")) {
                val eq = pair.indexOf('=')
                if (eq <= 0) continue
                val k = pair.substring(0, eq).trim()
                val v = pair.substring(eq + 1).trim()
                if (SIG_PARAM_RE.matches(k) && v.length >= 6) {
                    out.add(SignatureFinding(packageName, appName, "query", k, v.take(160), method, url))
                }
            }
        }
        return out
    }

    fun scanAuditRisks(appName: String, packageName: String, text: String, sourceFile: String): List<SecurityAuditItem> {
        if (text.length < 10) return emptyList()
        val out = ArrayList<SecurityAuditItem>()
        for ((label, regex, sev) in AUDIT_RISK_RULES) {
            val m = regex.find(text)
            if (m != null) {
                out.add(SecurityAuditItem(appName, packageName, sev, label, "Detectado en $sourceFile: ${m.value.take(100)}", sourceFile))
            }
        }
        return out
    }

    fun decodeJwt(token: String): JwtDecoded? {
        return try {
            val parts = token.trim().split(".")
            if (parts.size < 2) return null
            val headerBytes = Base64.decode(parts[0], Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
            val payloadBytes = Base64.decode(parts[1], Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
            val headerJson = JSONObject(String(headerBytes, Charsets.UTF_8)).toString(2)
            val payloadObj = JSONObject(String(payloadBytes, Charsets.UTF_8))
            val payloadJson = payloadObj.toString(2)
            val exp = if (payloadObj.has("exp")) payloadObj.optLong("exp", -1L) else -1L
            val expired = if (exp > 0L) exp * 1000L < System.currentTimeMillis() else null
            JwtDecoded(headerJson, payloadJson, expired)
        } catch (_: Exception) { null }
    }

    fun scanSecrets(text: String, source: String): List<SecretFinding> {
        if (text.length < 7) return emptyList()
        val out = ArrayList<SecretFinding>()
        val seen = HashSet<String>()
        for (rule in SECRET_RULES) {
            var count = 0
            for (m in rule.regex.findAll(text)) {
                if (++count > 25) break
                val raw = if (rule.group > 0 && rule.group < m.groupValues.size) m.groupValues[rule.group] else m.value
                val v = raw.trim()
                if (v.length < 6 || isFalsePositive(v)) continue
                val key = "${rule.name}|$v"
                if (seen.add(key)) {
                    val start = maxOf(0, m.range.first - 30)
                    val end = minOf(text.length, m.range.last + 31)
                    out.add(SecretFinding(rule.name, v, rule.severity, source, text.substring(start, end)))
                }
            }
        }
        return out
    }

    fun scanPii(text: String, source: String): List<PiiFinding> {
        if (text.length < 7) return emptyList()
        val out = ArrayList<PiiFinding>()
        val seen = HashSet<String>()
        for (rule in PII_RULES) {
            var count = 0
            for (m in rule.regex.findAll(text)) {
                if (++count > 15) break
                val v = m.value.trim()
                if (rule.name == "Email" && (v.endsWith(".png") || v.endsWith(".jpg") || v.endsWith(".webp") || v.contains("example.com"))) continue
                val key = "${rule.name}|$v"
                if (seen.add(key)) out.add(PiiFinding(rule.name, v, rule.severity, source))
            }
        }
        return out
    }

    fun detectAntibot(text: String): List<AntibotFinding> {
        val out = ArrayList<AntibotFinding>()
        val seen = HashSet<String>()
        for (rule in ANTIBOT_RULES) {
            if (rule.regex.containsMatchIn(text) && seen.add(rule.vendor)) {
                out.add(AntibotFinding(rule.name, rule.vendor, rule.severity))
            }
        }
        return out
    }

    fun detectCaptcha(text: String): Pair<String, String?>? {
        for (rule in CAPTCHA_RULES) {
            if (rule.regex.containsMatchIn(text)) {
                val sk = rule.sitekeyRegex?.find(text)?.value
                return rule.kind to sk
            }
        }
        return null
    }

    fun scanTokens(
        url: String,
        reqHeaders: Map<String, String>,
        respHeaders: Map<String, String>,
        body: String,
        appName: String = "",
        packageName: String = ""
    ): List<TokenFinding> {
        val out = ArrayList<TokenFinding>()
        val seen = HashSet<String>()

        fun addToken(name: String, value: String, where: String) {
            val v = value.trim()
            if (v.length < 8) return
            val key = "$name|$v"
            if (!seen.add(key)) return
            val jwt = if (JWT_RE.matches(v)) decodeJwt(v) else null
            val type = when {
                jwt != null -> "JWT"
                v.startsWith("ya29.") || v.startsWith("1//") -> "Google OAuth Token"
                v.startsWith("Bearer ", true) -> "Bearer Token"
                v.startsWith("Basic ", true) -> "Basic Auth"
                MAIL_SESSION_COOKIE_RE.matches(name) -> "Session ID / Mail Token"
                name.contains("cookie", true) -> "Cookie"
                name.contains("csrf", true) || name.contains("xsrf", true) -> "CSRF Token"
                name.contains("api", true) -> "API Key"
                name.contains("refresh", true) -> "Refresh Token"
                else -> "Access Token"
            }
            out.add(TokenFinding(name, v, type, where, appName, packageName, jwt?.header, jwt?.payload, jwt?.expired))
        }

        for ((k, v) in reqHeaders) if (SENSITIVE_HEADER_RE.containsMatchIn(k)) addToken(k, v, "req-header")
        for ((k, v) in respHeaders) if (SENSITIVE_HEADER_RE.containsMatchIn(k)) addToken(k, v, "resp-header")
        val combined = "$url\n$body"
        for (m in JWT_RE.findAll(combined)) addToken("JWT", m.value, "payload")
        for (m in Regex("""\bya29\.[0-9A-Za-z_-]{20,}""").findAll(combined)) addToken("Google OAuth", m.value, "payload")
        return out
    }

    fun extractSessionIds(text: String, source: String, appName: String, packageName: String): List<SessionIdFinding> {
        if (text.length < 8) return emptyList()
        val out = ArrayList<SessionIdFinding>()
        val seen = HashSet<String>()
        var count = 0
        for (m in SESSION_ID_FIELD_RE.findAll(text)) {
            if (++count > 30) break
            val field = m.groupValues[1]
            val value = m.groupValues[2].trim()
            if (value.length < 2 || isFalsePositive(value)) continue
            val key = "$field|$value"
            if (seen.add(key)) {
                val kind = when {
                    field.contains("session", true) || field.equals("sid", true) -> "SESSION ID"
                    field.contains("email", true) || field.contains("mail", true) -> "CORREO"
                    else -> "ACCOUNT / DEVICE ID"
                }
                out.add(SessionIdFinding(field, value, kind, source, appName, packageName))
            }
        }
        return out
    }

    fun extractCors(appName: String, url: String, respHeaders: Map<String, String>): CorsFinding? {
        val h = respHeaders.entries.associate { it.key.lowercase() to it.value }
        val acao = h["access-control-allow-origin"] ?: return null
        val acac = h["access-control-allow-credentials"]
        val wildcard = acao.trim() == "*"
        return CorsFinding(appName, url, acao, acac, wildcard, wildcard && acac.equals("true", true))
    }

    fun extractSsrf(appName: String, url: String): List<SsrfFinding> {
        val out = ArrayList<SsrfFinding>()
        for (m in SSRF_PARAM_RE.findAll(url)) out.add(SsrfFinding(appName, url, m.groupValues[1], m.groupValues[2]))
        return out
    }

    fun analyzeSecurityHeaders(appName: String, packageName: String, url: String, respHeaders: Map<String, String>): List<SecurityAuditItem> {
        if (respHeaders.isEmpty()) return emptyList()
        val h = respHeaders.entries.associate { it.key.lowercase() to it.value }
        val out = ArrayList<SecurityAuditItem>()
        if (url.startsWith("http://", true)) out.add(SecurityAuditItem(appName, packageName, "high", "HTTP sin cifrar", "Tráfico en texto plano", url))
        if (h["strict-transport-security"] == null && url.startsWith("https://", true)) out.add(SecurityAuditItem(appName, packageName, "medium", "HSTS ausente", "Falta Strict-Transport-Security", url))
        if (h["content-security-policy"] == null) out.add(SecurityAuditItem(appName, packageName, "medium", "CSP ausente", "Falta Content-Security-Policy", url))
        val acao = h["access-control-allow-origin"]
        if (acao == "*" && h["access-control-allow-credentials"].equals("true", true)) out.add(SecurityAuditItem(appName, packageName, "critical", "CORS * + Credentials", "Origen abierto con credenciales", url))
        else if (acao == "*") out.add(SecurityAuditItem(appName, packageName, "medium", "CORS abierto (*)", "Access-Control-Allow-Origin: *", url))
        val setCookie = h["set-cookie"]
        if (!setCookie.isNullOrBlank()) {
            val low = setCookie.lowercase()
            if (!low.contains("httponly") || !low.contains("secure")) {
                out.add(SecurityAuditItem(appName, packageName, "medium", "Cookie sin Secure/HttpOnly", setCookie.take(120), url))
            }
        }
        val server = h["server"] ?: h["x-powered-by"]
        if (!server.isNullOrBlank()) out.add(SecurityAuditItem(appName, packageName, "low", "Stack expuesto", server, url))
        return out
    }

    fun buildAxiosSnippet(entry: CaptureEntry): String {
        val method = when (entry.method.uppercase()) {
            "POST", "PUT", "DELETE", "PATCH", "GET" -> entry.method.lowercase()
            else -> if (entry.reqBody.isNotBlank()) "post" else "get"
        }
        val headersMap = LinkedHashMap<String, String>()
        if (entry.reqHeaders.isNotEmpty()) {
            headersMap.putAll(entry.reqHeaders)
        } else {
            val slug = entry.packageName.substringAfterLast('.').ifBlank { "app" }
            headersMap["user-agent"] = DeviceTelemetry.buildAppUserAgent(slug, "1.0.0")
            headersMap["content-type"] = "application/json"
            headersMap["accept-encoding"] = "gzip"
        }
        val headersLines = headersMap.entries.joinToString(",\n") { (k, v) ->
            "    '${k.lowercase()}': '${v.replace("'", "\\'")}'"
        }
        return if (method in setOf("post", "put", "patch")) {
            val bodyBlock = entry.reqBody.ifBlank { "{\n    \"keyword\": \"memes\"\n}" }
            "const { data } = await axios.$method('${entry.url}', $bodyBlock, {\n  headers: {\n$headersLines\n  }\n});"
        } else {
            "const { data } = await axios.$method('${entry.url}', {\n  headers: {\n$headersLines\n  }\n});"
        }
    }

    fun buildCurlSnippet(entry: CaptureEntry): String {
        val method = if (entry.method in setOf("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD")) entry.method else "GET"
        val sb = StringBuilder("curl -X $method '${entry.url.replace("'", "'\\''")}'")
        entry.reqHeaders.forEach { (k, v) -> sb.append(" \\\n  -H '$k: ${v.replace("'", "'\\''")}'") }
        if (entry.reqBody.isNotEmpty()) sb.append(" \\\n  --data '${entry.reqBody.replace("'", "'\\''")}'")
        return sb.toString()
    }


    fun buildFetchSnippet(entry: CaptureEntry): String {
        val method = if (entry.method in setOf("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD")) entry.method else if (entry.reqBody.isNotBlank()) "POST" else "GET"
        val headersMap = LinkedHashMap<String, String>()
        if (entry.reqHeaders.isNotEmpty()) headersMap.putAll(entry.reqHeaders)
        else {
            val slug = entry.packageName.substringAfterLast('.').ifBlank { "app" }
            headersMap["user-agent"] = DeviceTelemetry.buildAppUserAgent(slug, "1.0.0")
            headersMap["content-type"] = "application/json"
        }
        val hdrLines = headersMap.entries.joinToString(",\n") { (k, v) -> "    \"${k.lowercase()}\": \"${v.replace("\"", "\\\"")}\"" }
        val bodyPart = if (method in setOf("POST", "PUT", "PATCH")) {
            val b = entry.reqBody.ifBlank { "{\"keyword\":\"memes\"}" }.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n")
            ",\n  body: \"$b\""
        } else ""
        return "const res = await fetch(\"${entry.url}\", {\n  method: \"$method\",\n  headers: {\n$hdrLines\n  }$bodyPart\n});\nconst data = await res.json();"
    }

    fun buildPythonSnippet(entry: CaptureEntry): String {
        val method = if (entry.method in setOf("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD")) entry.method.lowercase() else if (entry.reqBody.isNotBlank()) "post" else "get"
        val headersMap = LinkedHashMap<String, String>()
        if (entry.reqHeaders.isNotEmpty()) headersMap.putAll(entry.reqHeaders)
        else {
            val slug = entry.packageName.substringAfterLast('.').ifBlank { "app" }
            headersMap["user-agent"] = DeviceTelemetry.buildAppUserAgent(slug, "1.0.0")
            headersMap["content-type"] = "application/json"
        }
        val hdrLines = headersMap.entries.joinToString(",\n") { (k, v) -> "    \"${k.lowercase()}\": \"${v.replace("\"", "\\\"")}\"" }
        val bodyArg = if (method in setOf("post", "put", "patch")) {
            val b = entry.reqBody.ifBlank { "{\"keyword\": \"memes\"}" }.replace("\"", "\\\"").replace("\n", " ")
            ",\n    data=\"$b\""
        } else ""
        return "import requests\nheaders = {\n$hdrLines\n}\nr = requests.$method(\"${entry.url}\", headers=headers$bodyArg)\nprint(r.status_code, r.text[:500])"
    }

    fun extractHost(url: String): String {
        return try {
            URI(url).host ?: ""
        } catch (_: Exception) {
            url.removePrefix("https://").removePrefix("http://").removePrefix("wss://").removePrefix("ws://")
                .substringBefore("/").substringBefore("?").substringBefore(":")
        }
    }

    fun classifyEntry(entry: CaptureEntry): CaptureEntry {
        val tags = LinkedHashSet<String>(entry.tags)
        val url = entry.url
        val noiseCat = categorizeNoise(url)
        if (noiseCat != null) tags.add("NOISE")

        val cdn = detectCdn(url)
        if (cdn != null) tags.add("CDN")

        val mediaCls = classifyMediaUrl(url, entry.respContentType)
        if (mediaCls != null) {
            tags.add("MEDIA")
            tags.add(mediaCls.first)
        }
        if (DRM_RE.containsMatchIn("$url ${entry.respContentType}")) tags.add("DRM")

        val tunnel = detectTunnel(url)
        if (tunnel != null) tags.add("TUNNEL")

        val dl = detectDownload(url, entry.respContentType)
        if (dl != null) tags.add("DOWNLOAD")

        if (url.startsWith("ws://", true) || url.startsWith("wss://", true)) tags.add("WS")

        var apiTypeVal = entry.apiType
        if (isApi(url, entry.method, entry.respContentType)) {
            tags.add("API")
            if (apiTypeVal == null) apiTypeVal = apiType(url)
        }
        if (url.contains("search", true) || url.contains("smartSearch", true) || url.contains("?q=")) tags.add("SEARCH")

        val combined = buildString {
            append(url).append('\n')
            entry.reqHeaders.forEach { (k, v) -> append(k).append(": ").append(v).append('\n') }
            entry.respHeaders.forEach { (k, v) -> append(k).append(": ").append(v).append('\n') }
            if (entry.reqBody.isNotEmpty()) append(entry.reqBody.take(8000)).append('\n')
            if (entry.respBody.isNotEmpty()) append(entry.respBody.take(12000)).append('\n')
        }

        val captcha = detectCaptcha(combined)
        if (captcha != null) tags.add("CAPTCHA")

        val antibots = (entry.antibots + detectAntibot(combined)).distinctBy { it.vendor }
        if (antibots.isNotEmpty()) tags.add("ANTIBOT")

        val secrets = (entry.secrets + scanSecrets(combined, entry.sourceFile.ifEmpty { entry.kind })).distinctBy { "${it.name}|${it.value}" }
        if (secrets.isNotEmpty()) tags.add("SECRET")

        val pii = (entry.pii + scanPii(combined, entry.sourceFile.ifEmpty { entry.kind })).distinctBy { "${it.name}|${it.value}" }
        if (pii.isNotEmpty()) tags.add("PII")

        val tokens = (entry.tokens + scanTokens(url, entry.reqHeaders, entry.respHeaders, "${entry.reqBody}\n${entry.respBody}", entry.appName, entry.packageName)).distinctBy { "${it.name}|${it.value}" }
        if (tokens.isNotEmpty() || hasAuthParams(url)) tags.add("TOKEN")

        if (entry.kind in setOf("mitm-https", "vpn-dns", "vpn-pinned", "live-probe", "proxy-http", "proxy-https", "web-fetch", "web-xhr", "web-nav", "playground")) {
            tags.add("NET")
            tags.add("LIVE")
        }

        return entry.copy(
            host = entry.host.ifEmpty { extractHost(url) },
            tags = tags,
            apiType = apiTypeVal,
            cdn = cdn ?: entry.cdn,
            tunnelType = tunnel ?: entry.tunnelType,
            downloadCategory = dl ?: entry.downloadCategory,
            captchaKind = captcha?.first ?: entry.captchaKind,
            sitekey = captcha?.second ?: entry.sitekey,
            noiseCategory = noiseCat ?: entry.noiseCategory,
            secrets = secrets,
            pii = pii,
            tokens = tokens,
            antibots = antibots
        )
    }
}
