package com.xrljosedv.nexusscope.ui

import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.os.Message
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import android.text.style.UnderlineSpan
import android.view.KeyEvent
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.EditorInfo
import android.net.http.SslError
import android.webkit.CookieManager
import android.webkit.SslErrorHandler
import android.webkit.JavascriptInterface
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.recyclerview.widget.GridLayoutManager
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.xrljosedv.nexusscope.R
import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.engine.DeepMediaEngine
import com.xrljosedv.nexusscope.engine.HiddenWebDiscoveryEngine
import com.xrljosedv.nexusscope.engine.MediaSniffer
import com.xrljosedv.nexusscope.engine.PatternEngine
import com.xrljosedv.nexusscope.engine.RealTokenApiKeyEngine
import com.xrljosedv.nexusscope.engine.RemoteAssetLoader
import com.xrljosedv.nexusscope.engine.SdkNoiseFilter
import com.xrljosedv.nexusscope.model.CaptureEntry
import com.xrljosedv.nexusscope.model.CookieItem
import com.xrljosedv.nexusscope.model.HiddenWebFinding
import com.xrljosedv.nexusscope.model.MediaAssetItem
import com.xrljosedv.nexusscope.model.RealCredentialFinding
import com.xrljosedv.nexusscope.model.StorageItem
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLEncoder
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean

class WebInspectorActivity : AppCompatActivity() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    @OptIn(ExperimentalCoroutinesApi::class)
    private val netWorkerScope = CoroutineScope(SupervisorJob() + Dispatchers.IO.limitedParallelism(8))

    private lateinit var webView: WebView
    private lateinit var etAddress: EditText
    private lateinit var tvStatus: TextView
    private lateinit var btnInspector: TextView
    private lateinit var btnDesktopMode: TextView
    private lateinit var drawerOverlay: View
    private lateinit var tvDrawerTitle: TextView
    private lateinit var llDrawerTabs: LinearLayout
    private lateinit var llEvalBar: View
    private lateinit var etJsCommand: EditText
    private lateinit var rvHiddenList: RecyclerView
    private lateinit var rvMediaGrid: RecyclerView
    private lateinit var svDrawerText: View
    private lateinit var tvDrawerContent: TextView

    private val webEntries = CopyOnWriteArrayList<CaptureEntry>()
    private val webMedia = CopyOnWriteArrayList<MediaAssetItem>()
    private val webCookies = CopyOnWriteArrayList<CookieItem>()
    private val webStorage = CopyOnWriteArrayList<StorageItem>()
    private val webRealCreds = CopyOnWriteArrayList<RealCredentialFinding>()
    private val webHiddenFindings = CopyOnWriteArrayList<HiddenWebFinding>()
    private val webConsoleLogs = CopyOnWriteArrayList<Pair<String, String>>()

    private val seenEntryKeys = HashSet<String>(1024)
    private val seenMediaKeys = HashSet<String>(512)
    private val seenCookieKeys = HashSet<String>(256)
    private val seenHiddenUrls = HashSet<String>(256)
    private val statusUpdateScheduled = AtomicBoolean(false)

    @Volatile private var currentHost = "web"
    @Volatile private var lastSearchKeyword = ""
    @Volatile private var lastDomHtml = ""
    @Volatile private var lastMetaJson = ""
    @Volatile private var latestNexusJsReportJson = ""
    private var desktopMode = false
    private var mobileUa = ""
    private val desktopUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
    private var activeDrawerTab = "hidden"
    private var drawerRenderJob: Job? = null

    private val drawerTabs = listOf(
        "hidden" to "Ocultas",
        "realkeys" to "Real Keys",
        "apis" to "APIs/Net",
        "media" to "Media",
        "tokens" to "Cookies/Tokens",
        "secrets" to "Secrets/PII",
        "console" to "Eruda Console",
        "dom" to "DOM/Eval JS",
        "json" to "JSON"
    )

    private val mediaAdapter = WebMediaAdapter(scope) { item -> downloadOrCopyMedia(item) }
    private val hiddenAdapter = HiddenWebAdapter(
        onOpen = { item ->
            drawerOverlay.visibility = View.GONE
            loadTarget(item.url)
            toast("Abriendo ${item.url.take(60)}")
        },
        onCopy = { item ->
            val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            clipboard.setPrimaryClip(ClipData.newPlainText("Hidden URL", item.url))
            toast("URL oculta copiada")
        }
    )

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_web_inspector)

        val ivWall = findViewById<ImageView>(R.id.ivWebsDrawerWallpaper)
        RemoteAssetLoader.loadCustomWallpaper(applicationContext, scope, ivWall)

        webView = findViewById(R.id.webViewInspector)
        etAddress = findViewById(R.id.etWebsAddress)
        tvStatus = findViewById(R.id.tvWebsStatusBar)
        btnInspector = findViewById(R.id.btnWebsOpenInspector)
        btnDesktopMode = findViewById(R.id.btnWebsDesktopMode)
        drawerOverlay = findViewById(R.id.websDrawerOverlay)
        tvDrawerTitle = findViewById(R.id.tvWebsDrawerTitle)
        llDrawerTabs = findViewById(R.id.llWebsDrawerTabs)
        llEvalBar = findViewById(R.id.llWebsEvalBar)
        etJsCommand = findViewById(R.id.etWebsJsCommand)
        rvHiddenList = findViewById(R.id.rvWebsHiddenList)
        rvMediaGrid = findViewById(R.id.rvWebsMediaGrid)
        svDrawerText = findViewById(R.id.svWebsDrawerText)
        tvDrawerContent = findViewById(R.id.tvWebsDrawerContent)

        rvHiddenList.layoutManager = LinearLayoutManager(this)
        rvHiddenList.adapter = hiddenAdapter

        rvMediaGrid.layoutManager = GridLayoutManager(this, 3)
        rvMediaGrid.adapter = mediaAdapter

        val cm = CookieManager.getInstance()
        cm.setAcceptCookie(true)
        cm.setAcceptThirdPartyCookies(webView, true)

        mobileUa = WebSettings.getDefaultUserAgent(this)
            .replace("; wv", "")
            .replace(Regex("""Version/\d+\.\d+\s+"""), "")

        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            databaseEnabled = true
            loadsImagesAutomatically = true
            mediaPlaybackRequiresUserGesture = false
            mixedContentMode = WebSettings.MIXED_CONTENT_COMPATIBILITY_MODE
            userAgentString = mobileUa
            builtInZoomControls = true
            displayZoomControls = false
            useWideViewPort = true
            loadWithOverviewMode = true
            javaScriptCanOpenWindowsAutomatically = true
            setSupportMultipleWindows(true)
        }

        webView.addJavascriptInterface(WebPlaywrightBridge(), "NexusWebsBridge")
        webView.webChromeClient = object : WebChromeClient() {
            override fun onCreateWindow(
                view: WebView?,
                isDialog: Boolean,
                isUserGesture: Boolean,
                resultMsg: Message?
            ): Boolean {
                // Smoothly redirect target="_blank" popups into the main WebView so clicks NEVER stall!
                val tempWeb = WebView(this@WebInspectorActivity)
                tempWeb.webViewClient = object : WebViewClient() {
                    override fun shouldOverrideUrlLoading(v: WebView?, req: WebResourceRequest?): Boolean {
                        val targetU = req?.url?.toString().orEmpty()
                        if (targetU.startsWith("http://", true) || targetU.startsWith("https://", true)) {
                            loadTarget(targetU)
                        }
                        try { tempWeb.destroy() } catch (_: Exception) {}
                        return true
                    }
                }
                val transport = resultMsg?.obj as? WebView.WebViewTransport
                if (transport != null) {
                    transport.webView = tempWeb
                    resultMsg.sendToTarget()
                    return true
                }
                return false
            }
        }

        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                val u = request?.url?.toString().orEmpty()
                if (u.isBlank()) return false
                if (u.startsWith("http://", true) || u.startsWith("https://", true)) {
                    return false // let WebView navigate normally without freezing
                }
                // Record deep links (intent://, whatsapp://, etc.) without crashing or stalling!
                netWorkerScope.launch {
                    addHiddenWebItem(
                        HiddenWebFinding(
                            id = "deeplink|${u.hashCode()}",
                            source = "WebClick",
                            category = "DEEPLINK",
                            url = u,
                            title = "Enlace de app interceptado",
                            detail = u.take(220),
                            packageName = "web.$currentHost",
                            appName = currentHost
                        )
                    )
                }
                return true
            }

            override fun onReceivedSslError(view: WebView?, handler: SslErrorHandler?, error: SslError?) {
                handler?.proceed()
            }

            override fun onPageStarted(view: WebView?, url: String?, favicon: Bitmap?) {
                super.onPageStarted(view, url, favicon)
                if (!url.isNullOrBlank()) {
                    etAddress.setText(url)
                    val newHost = PatternEngine.extractHost(url).ifBlank { "web" }
                    val hostChanged = !newHost.equals(currentHost, true)
                    currentHost = newHost
                    netWorkerScope.launch {
                        captureCookiesForUrl(url)
                        if (hostChanged && !newHost.contains("google.com") && !SdkNoiseFilter.isAdOrSdkHost(newHost)) {
                            val hidden = HiddenWebDiscoveryEngine.discoverHiddenForDomain(newHost, "web.$newHost", newHost, force = false)
                            if (hidden.isNotEmpty()) {
                                hidden.forEach { addHiddenWebItem(it) }
                                scheduleStatusBarUpdate()
                            }
                        }
                    }
                }
            }

            override fun onPageFinished(view: WebView?, url: String?) {
                super.onPageFinished(view, url)
                if (!url.isNullOrBlank()) {
                    etAddress.setText(url)
                    currentHost = PatternEngine.extractHost(url).ifBlank { "web" }
                    netWorkerScope.launch { captureCookiesForUrl(url) }
                    injectLightweightErudaHook(view)
                }
            }

            override fun shouldInterceptRequest(view: WebView?, request: WebResourceRequest?): WebResourceResponse? {
                // CRITICAL ANTI-FREEZE FIX: NEVER block Chromium's IO thread! Offload immediately to background worker!
                if (request != null) {
                    val reqUrl = request.url?.toString().orEmpty()
                    if (reqUrl.startsWith("http://", true) || reqUrl.startsWith("https://", true)) {
                        val method = request.method ?: "GET"
                        val headers = HashMap(request.requestHeaders ?: emptyMap())
                        val snapHost = currentHost
                        netWorkerScope.launch {
                            recordWebEntryAsync(
                                CaptureEntry(
                                    id = System.nanoTime(),
                                    packageName = "web.$snapHost",
                                    appName = snapHost,
                                    kind = "web-nav",
                                    method = method,
                                    url = reqUrl,
                                    host = PatternEngine.extractHost(reqUrl),
                                    sourceFile = "Webs-Net",
                                    reqHeaders = headers,
                                    tags = setOf("NET", "LIVE")
                                )
                            )
                        }
                    }
                }
                return null
            }
        }

        val btnGo = findViewById<View>(R.id.btnWebsGo)
        val btnOpenApk = findViewById<View>(R.id.btnWebsOpenApkMode)
        val btnBack = findViewById<View>(R.id.btnWebsBack)
        val btnReload = findViewById<View>(R.id.btnWebsReload)
        val btnAutoScroll = findViewById<View>(R.id.btnWebsAutoScroll)
        val btnHidden = findViewById<View>(R.id.btnWebsHidden)
        val btnDump = findViewById<View>(R.id.btnWebsDumpNow)
        val btnClear = findViewById<View>(R.id.btnWebsClear)
        val btnExport = findViewById<View>(R.id.btnWebsExportJson)
        val btnCopy = findViewById<View>(R.id.btnWebsCopyAll)
        val btnClose = findViewById<View>(R.id.btnWebsCloseDrawer)
        val btnRunJs = findViewById<View>(R.id.btnWebsRunJs)

        listOf(btnGo, btnOpenApk, btnBack, btnReload, btnAutoScroll, btnDesktopMode, btnHidden, btnDump, btnInspector, btnClear, btnExport, btnCopy, btnClose, btnRunJs).forEach {
            UiEffects.attachSpringClick(it)
        }

        btnGo.setOnClickListener { navigateFromAddressBar() }
        etAddress.setOnEditorActionListener { _, actionId, event ->
            if (actionId == EditorInfo.IME_ACTION_GO || (event != null && event.keyCode == KeyEvent.KEYCODE_ENTER)) {
                navigateFromAddressBar(); true
            } else false
        }
        btnOpenApk.setOnClickListener {
            startActivity(Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        }
        btnBack.setOnClickListener { if (webView.canGoBack()) webView.goBack() }
        btnReload.setOnClickListener { webView.reload() }
        btnDesktopMode.setOnClickListener {
            desktopMode = !desktopMode
            webView.settings.userAgentString = if (desktopMode) desktopUa else mobileUa
            btnDesktopMode.text = if (desktopMode) "UA: PC" else "UA: Móvil"
            webView.reload()
            toast(if (desktopMode) "Modo Escritorio (PC) activado" else "Modo Móvil activado")
        }
        btnAutoScroll.setOnClickListener {
            webView.evaluateJavascript(
                "(function(){var n=0;var iv=setInterval(function(){window.scrollBy(0,700);if(++n>=7){clearInterval(iv);window.__nexusWebsDump&&window.__nexusWebsDump();}},450);})();",
                null
            )
            toast("Auto-Scroll cargando APIs y media real...")
        }
        btnHidden.setOnClickListener {
            runHiddenWebDiscoveryNow(openDrawerWhenDone = true)
        }
        btnDump.setOnClickListener {
            val curU = webView.url
            if (!curU.isNullOrBlank()) netWorkerScope.launch { captureCookiesForUrl(curU) }
            injectLightweightErudaHook(webView)
            webView.evaluateJavascript("window.__nexusWebsDump && window.__nexusWebsDump();", null)
            runHiddenWebDiscoveryNow(openDrawerWhenDone = false)
            toast("Extrayendo DOM, Webs Ocultas, APIs, Cookies, Tokens y Media...")
        }
        btnInspector.setOnClickListener {
            val curU = webView.url
            if (!curU.isNullOrBlank()) netWorkerScope.launch { captureCookiesForUrl(curU) }
            webView.evaluateJavascript("window.__nexusWebsDump && window.__nexusWebsDump();", null)
            drawerOverlay.visibility = View.VISIBLE
            UiEffects.animatePanelReveal(drawerOverlay)
            renderDrawerAsync()
        }
        btnClose.setOnClickListener { drawerOverlay.visibility = View.GONE }
        btnClear.setOnClickListener {
            webEntries.clear(); webMedia.clear(); webCookies.clear(); webStorage.clear()
            webRealCreds.clear(); webHiddenFindings.clear(); webConsoleLogs.clear(); latestNexusJsReportJson = ""
            synchronized(seenEntryKeys) { seenEntryKeys.clear(); seenMediaKeys.clear(); seenCookieKeys.clear(); seenHiddenUrls.clear() }
            scheduleStatusBarUpdate()
            if (drawerOverlay.visibility == View.VISIBLE) renderDrawerAsync()
            toast("Capturas de Webs limpiadas")
        }
        btnExport.setOnClickListener {
            scope.launch(Dispatchers.IO) {
                val json = buildWebJsonReport()
                val safeHost = currentHost.replace(Regex("[^A-Za-z0-9._-]"), "_")
                val path = ScopeRepository.exportToDownloads(applicationContext, "webs-$safeHost-${System.currentTimeMillis()}.json", "application/json", json, "NexusScope/Webs")
                withContext(Dispatchers.Main) { toast(if (path != null) "JSON guardado en $path" else "Error exportando JSON") }
            }
        }
        btnCopy.setOnClickListener {
            scope.launch(Dispatchers.IO) {
                val txt = if (activeDrawerTab == "json") buildWebJsonReport() else tvDrawerContent.text.toString()
                withContext(Dispatchers.Main) {
                    val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    clipboard.setPrimaryClip(ClipData.newPlainText("NexusScope Webs", txt))
                    toast("Copiado al portapapeles (${txt.length} chars)")
                }
            }
        }
        btnRunJs.setOnClickListener {
            val cmd = etJsCommand.text?.toString()?.trim().orEmpty()
            if (cmd.isNotBlank()) {
                webView.evaluateJavascript("(function(){try{var r=($cmd);return typeof r==='object'?JSON.stringify(r,null,2):String(r);}catch(e){return 'ERROR: '+e.message;}})();") { res ->
                    tvDrawerContent.text = "▶ $cmd\n\n$res"
                }
            }
        }

        val startUrl = intent?.getStringExtra(EXTRA_START_URL) ?: "https://www.google.com"
        loadTarget(startUrl)
    }

    override fun onDestroy() {
        drawerRenderJob?.cancel()
        netWorkerScope.cancel()
        scope.cancel()
        try { webView.removeJavascriptInterface("NexusWebsBridge"); webView.destroy() } catch (_: Exception) {}
        super.onDestroy()
    }

    private fun navigateFromAddressBar() {
        val raw = etAddress.text?.toString()?.trim().orEmpty()
        if (raw.isBlank()) return
        val isUrlLike = raw.startsWith("http://", true) || raw.startsWith("https://", true) || (raw.contains(".") && !raw.contains(" "))
        val target = when {
            raw.startsWith("http://", true) || raw.startsWith("https://", true) -> raw
            raw.contains(".") && !raw.contains(" ") -> "https://$raw"
            else -> {
                lastSearchKeyword = raw
                // Simultaneously launch unindexed/hidden web search (DuckDuckGo + GitHub + Archive.org)!
                netWorkerScope.launch {
                    val found = HiddenWebDiscoveryEngine.searchHiddenWebsByKeyword(raw, "web.search", "Búsqueda: $raw")
                    found.forEach { addHiddenWebItem(it) }
                    scheduleStatusBarUpdate()
                }
                "https://www.google.com/search?q=" + try { URLEncoder.encode(raw, "UTF-8") } catch (_: Exception) { raw }
            }
        }
        if (isUrlLike) {
            lastSearchKeyword = ""
            netWorkerScope.launch {
                val h = PatternEngine.extractHost(target)
                if (h.isNotBlank() && !h.contains("google.com")) {
                    val found = HiddenWebDiscoveryEngine.discoverHiddenForDomain(h, "web.$h", h, force = false)
                    found.forEach { addHiddenWebItem(it) }
                    scheduleStatusBarUpdate()
                }
            }
        }
        loadTarget(target)
    }

    private fun runHiddenWebDiscoveryNow(openDrawerWhenDone: Boolean) {
        val rawInput = etAddress.text?.toString()?.trim().orEmpty()
        val activeUrl = webView.url.orEmpty()
        toast("Buscando webs ocultas, subdominios (crt.sh), Wayback, robots/API...")
        netWorkerScope.launch {
            val found = ArrayList<HiddenWebFinding>()
            val host = PatternEngine.extractHost(activeUrl).ifBlank { currentHost }
            if (host.contains('.') && !host.contains("google.com") && !host.contains("duckduckgo.com")) {
                found.addAll(HiddenWebDiscoveryEngine.discoverHiddenForDomain(host, "web.$host", host, force = true))
            }
            val searchTerm = lastSearchKeyword.ifBlank {
                if (!rawInput.startsWith("http", true) && !rawInput.contains(".")) rawInput else ""
            }.ifBlank {
                if (activeUrl.contains("q=")) {
                    try { java.net.URLDecoder.decode(activeUrl.substringAfter("q=").substringBefore("&"), "UTF-8") } catch (_: Exception) { "" }
                } else ""
            }
            if (searchTerm.length >= 2) {
                found.addAll(HiddenWebDiscoveryEngine.searchHiddenWebsByKeyword(searchTerm, "web.search", searchTerm))
            }
            found.forEach { addHiddenWebItem(it) }
            scheduleStatusBarUpdate()
            withContext(Dispatchers.Main) {
                toast("Webs ocultas encontradas: ${webHiddenFindings.size} resultados reales")
                if (openDrawerWhenDone) {
                    activeDrawerTab = "hidden"
                    drawerOverlay.visibility = View.VISIBLE
                    renderDrawerAsync()
                } else if (drawerOverlay.visibility == View.VISIBLE && activeDrawerTab == "hidden") {
                    renderDrawerAsync()
                }
            }
        }
    }

    private fun loadTarget(url: String) {
        etAddress.setText(url)
        currentHost = PatternEngine.extractHost(url).ifBlank { "web" }
        webView.loadUrl(url)
    }

    private fun addHiddenWebItem(item: HiddenWebFinding) {
        val added = synchronized(seenHiddenUrls) { seenHiddenUrls.add(item.url) }
        if (!added) return
        webHiddenFindings.add(item)
        if (webHiddenFindings.size > 300) webHiddenFindings.removeAt(0)
    }

    private fun recordWebEntryAsync(raw: CaptureEntry) {
        val key = "${raw.method}|${raw.url}"
        val added = synchronized(seenEntryKeys) {
            if (!seenEntryKeys.add(key)) false else {
                if (webEntries.size > 700) webEntries.removeAt(0)
                true
            }
        }
        if (!added) return

        val c = PatternEngine.classifyEntry(raw)
        webEntries.add(c)
        val liveReal = RealTokenApiKeyEngine.extractFromLiveEntry(c)
        if (liveReal.isNotEmpty()) {
            addWebRealCreds(liveReal)
            ScopeRepository.addRealCredentials(liveReal)
        }
        val mCls = MediaSniffer.classify(c.url, c.respContentType)
        if (mCls != null && !DeepMediaEngine.isJunkOrAdMediaUrl(c.url)) {
            addWebMedia(
                MediaAssetItem(
                    id = "weburl|${c.url.take(180)}",
                    packageName = "web.$currentHost",
                    appName = currentHost,
                    label = c.url.substringBefore("?").substringAfterLast('/').ifBlank { "media.${mCls.second}" },
                    mediaType = mCls.first,
                    formatExt = mCls.second,
                    sourceKind = "URL",
                    urlOrEntryPath = c.url,
                    isLiveReal = true
                )
            )
        }
        if (c.respBody.length > 24) {
            val realM = DeepMediaEngine.harvestRealMediaFromPayload("web.$currentHost", currentHost, c.respBody, c.url, c.respContentType, isLive = true, maxItems = 40)
            realM.forEach { addWebMedia(it) }
        }
        scheduleStatusBarUpdate()
    }

    private fun addWebRealCreds(items: List<RealCredentialFinding>) {
        for (rc in items) {
            if (webRealCreds.none { it.value == rc.value && it.name == rc.name }) {
                webRealCreds.add(rc)
                if (webRealCreds.size > 300) webRealCreds.removeAt(0)
            }
        }
    }

    private fun addWebMedia(item: MediaAssetItem) {
        val added = synchronized(seenMediaKeys) {
            if (!seenMediaKeys.add(item.id)) false else {
                if (webMedia.size > 350) webMedia.removeAt(0)
                true
            }
        }
        if (added) webMedia.add(item)
    }

    private fun captureCookiesForUrl(url: String) {
        try {
            val raw = CookieManager.getInstance().getCookie(url) ?: return
            val domain = PatternEngine.extractHost(url).ifBlank { currentHost }
            for (part in raw.split(";")) {
                val eq = part.indexOf('=')
                if (eq <= 0) continue
                val n = part.substring(0, eq).trim()
                val v = part.substring(eq + 1).trim()
                if (n.isBlank() || v.isBlank()) continue
                val k = "$domain|$n|$v"
                val added = synchronized(seenCookieKeys) { seenCookieKeys.add(k) }
                if (!added) continue
                val ckItem = CookieItem(n, v, domain, PatternEngine.looksLikeAuthKey(n, v), PatternEngine.isJwt(v), isHttpOnlyHint = true, appName = currentHost)
                webCookies.add(ckItem)
                ScopeRepository.addCookies(listOf(ckItem))
                if (ckItem.isAuth && v.length >= 12) {
                    val ent = RealTokenApiKeyEngine.shannonEntropy(v)
                    val jwt = if (ckItem.isJwt) PatternEngine.decodeJwt(v) else null
                    val rc = RealCredentialFinding(
                        id = "webck|$domain|$n|${v.hashCode()}",
                        packageName = "web.$domain",
                        appName = domain,
                        category = "TOKEN",
                        provider = if (jwt != null) "JWT Cookie" else "HttpOnly Cookie",
                        name = n,
                        value = v,
                        confidence = if (ent >= 3.5 || jwt != null) 96 else 85,
                        entropy = ent,
                        environment = "production/session",
                        severity = "critical",
                        whereFound = "WEB_HTTPONLY_COOKIE",
                        sourceFile = url.take(120),
                        context = "Cookie: $n=${v.take(60)}",
                        jwtHeader = jwt?.header,
                        jwtPayload = jwt?.payload,
                        jwtExpired = jwt?.expired
                    )
                    addWebRealCreds(listOf(rc))
                    ScopeRepository.addRealCredentials(listOf(rc))
                }
            }
            scheduleStatusBarUpdate()
        } catch (_: Exception) {}
    }

    private fun scheduleStatusBarUpdate() {
        if (!statusUpdateScheduled.compareAndSet(false, true)) return
        scope.launch {
            delay(420L)
            statusUpdateScheduled.set(false)
            val apis = webEntries.count { "API" in it.tags && "NOISE" !in it.tags }
            val total = webEntries.size + webMedia.size + webHiddenFindings.size + webRealCreds.size
            tvStatus.text = "$currentHost · ${webHiddenFindings.size} ocultas · $apis APIs · ${webMedia.size} media · ${webRealCreds.size} keys"
            btnInspector.text = "Inspector ($total)"
        }
    }

    private fun renderDrawerAsync() {
        tvDrawerTitle.text = "WEBS · $currentHost"
        llDrawerTabs.removeAllViews()
        val d = resources.displayMetrics.density
        for ((id, label) in drawerTabs) {
            val active = id == activeDrawerTab
            val countStr = when (id) {
                "hidden" -> " ${webHiddenFindings.size}"
                "realkeys" -> " ${webRealCreds.size}"
                "apis" -> " ${webEntries.size}"
                "media" -> " ${webMedia.size}"
                "tokens" -> " ${webCookies.size + webStorage.size}"
                "secrets" -> " ${webEntries.count { "SECRET" in it.tags || "PII" in it.tags }}"
                "console" -> " ${webConsoleLogs.size}"
                else -> ""
            }
            val tv = TextView(this).apply {
                text = "$label$countStr"
                textSize = 11f
                setTypeface(null, if (active) Typeface.BOLD else Typeface.NORMAL)
                setTextColor(if (active) Color.WHITE else Color.parseColor("#C2D1EE"))
                setBackgroundResource(if (active) R.drawable.bg_chip_active else R.drawable.bg_button_surface)
                setPadding((10 * d).toInt(), (5 * d).toInt(), (10 * d).toInt(), (5 * d).toInt())
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginEnd = (5 * d).toInt() }
                setOnClickListener { activeDrawerTab = id; renderDrawerAsync() }
            }
            UiEffects.attachSpringClick(tv)
            llDrawerTabs.addView(tv)
        }

        llEvalBar.visibility = if (activeDrawerTab == "dom" || activeDrawerTab == "console") View.VISIBLE else View.GONE
        if (activeDrawerTab == "hidden") {
            svDrawerText.visibility = View.GONE
            rvMediaGrid.visibility = View.GONE
            rvHiddenList.visibility = View.VISIBLE
            hiddenAdapter.submit(webHiddenFindings.toList().asReversed())
            return
        }
        if (activeDrawerTab == "media") {
            svDrawerText.visibility = View.GONE
            rvHiddenList.visibility = View.GONE
            rvMediaGrid.visibility = View.VISIBLE
            mediaAdapter.submit(webMedia.toList().asReversed())
            return
        }

        rvHiddenList.visibility = View.GONE
        rvMediaGrid.visibility = View.GONE
        svDrawerText.visibility = View.VISIBLE
        tvDrawerContent.text = "Cargando resultados..."

        drawerRenderJob?.cancel()
        val tabSnap = activeDrawerTab
        drawerRenderJob = scope.launch(Dispatchers.Default) {
            val sb = buildDrawerSpannable(tabSnap)
            withContext(Dispatchers.Main) {
                tvDrawerContent.text = if (sb.isEmpty()) "Navega en la web y toca 'Extraer Todo' o '🔍 Ocultas'." else sb
            }
        }
    }

    private fun buildDrawerSpannable(tabId: String): SpannableStringBuilder {
        val sb = SpannableStringBuilder()
        fun sec(t: String) {
            val s = sb.length
            sb.append("\n══ $t ══\n")
            sb.setSpan(ForegroundColorSpan(Color.parseColor("#4CC2FF")), s, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            sb.setSpan(StyleSpan(Typeface.BOLD), s, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
        fun hi(tag: String, key: String, valStr: String, col: String) {
            val s1 = sb.length
            sb.append("[$tag] ")
            sb.setSpan(ForegroundColorSpan(Color.parseColor(col)), s1, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            sb.setSpan(StyleSpan(Typeface.BOLD), s1, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            sb.append("$key ")
            val s2 = sb.length
            sb.append(valStr)
            sb.setSpan(ForegroundColorSpan(Color.parseColor(col)), s2, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            sb.setSpan(UnderlineSpan(), s2, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            sb.append("\n")
        }

        when (tabId) {
            "realkeys" -> {
                val sorted = webRealCreds.sortedByDescending { it.confidence }
                sec("TOKENS Y API KEYS REALES (${sorted.size})")
                if (sorted.isEmpty()) {
                    sb.append("Navega o inicia sesión en la web y toca 'Extraer Todo' para capturar cookies HttpOnly, localStorage, headers y API keys.\n")
                } else {
                    sorted.take(120).forEach { rc ->
                        hi("${rc.confidence}% ${rc.category}", "${rc.provider} · ${rc.name} (${rc.whereFound}):", rc.value, if (rc.severity == "critical") "#FF5E7E" else "#3EE89A")
                        if (rc.jwtPayload != null) sb.append("  JWT: ${rc.jwtPayload.replace("\n", " ").take(180)}\n")
                    }
                }
            }
            "console" -> {
                sec("ERUDA / CONSOLA JS EN VIVO (${webConsoleLogs.size})")
                if (webConsoleLogs.isEmpty()) {
                    sb.append("Sin logs aún. Escribe cualquier expresión JS arriba (ej. document.cookie) y toca ▶ Eval.\n")
                } else {
                    webConsoleLogs.toList().asReversed().take(100).forEach { (lvl, msg) ->
                        val col = when (lvl) { "error" -> "#FF5E7E"; "warn" -> "#FFD166"; else -> "#38BDF8" }
                        hi(lvl.uppercase(), "", msg, col)
                    }
                }
            }
            "apis" -> {
                val apis = webEntries.filter { "API" in it.tags && "NOISE" !in it.tags }.asReversed()
                sec("APIs Y ENDPOINTS REALES (${apis.size})")
                apis.take(120).forEach { e ->
                    hi(e.method, if (e.status > 0) "HTTP ${e.status}" else "", e.url, if (e.method == "POST") "#3EE89A" else "#4CC2FF")
                    if (e.respBody.isNotBlank()) sb.append("  resp: ${e.respBody.take(160).replace("\n", " ")}\n")
                }
                val others = webEntries.filter { "API" !in it.tags }.asReversed().take(60)
                sec("OTROS RECURSOS Y RED (${others.size})")
                others.forEach { e -> hi(e.method, e.cdn ?: "", e.url, "#A78BFA") }
            }
            "tokens" -> {
                sec("COOKIES (INCLUYE HTTPONLY · ${webCookies.size})")
                webCookies.take(80).forEach { c -> hi(if (c.isHttpOnlyHint) "HTTPONLY" else "COOKIE", "${c.name} =", c.value, if (c.isJwt) "#FF5E7E" else "#41C8F5") }
                sec("LOCALSTORAGE / SESSIONSTORAGE (${webStorage.size})")
                webStorage.take(80).forEach { s -> hi(s.type.uppercase(), "${s.key} =", s.value.take(280), if (s.isAuth) "#3EE89A" else "#FFD166") }
            }
            "secrets" -> {
                val secs = webEntries.flatMap { it.secrets }.distinctBy { "${it.name}|${it.value}" }
                sec("SECRETS & API KEYS (${secs.size})")
                secs.take(80).forEach { s -> hi(s.severity.uppercase(), "${s.name}:", s.value, "#FF5E7E") }
                val piis = webEntries.flatMap { it.pii }.distinctBy { "${it.name}|${it.value}" }
                sec("PII DETECTADO (${piis.size})")
                piis.take(60).forEach { p -> hi("PII", "${p.name}:", p.value, "#FB923C") }
            }
            "dom" -> {
                sec("METADATOS / OPENGRAPH / FORMS")
                sb.append(lastMetaJson.ifBlank { "Toca 'Extraer Todo' para capturar metadatos y DOM." }).append("\n")
                sec("HTML DEL DOM (PRIMEROS 16 KB)")
                sb.append(lastDomHtml.take(16000))
            }
            "json" -> {
                sb.append(buildWebJsonReport().take(45000))
            }
        }
        return sb
    }

    private fun downloadOrCopyMedia(item: MediaAssetItem) {
        scope.launch(Dispatchers.IO) {
            val bytes = RemoteAssetLoader.readMediaBytes(item)
            if (bytes != null && bytes.isNotEmpty()) {
                val cleanHost = currentHost.replace(Regex("[^A-Za-z0-9_-]"), "_")
                val cleanLbl = item.label.replace(Regex("[^A-Za-z0-9._-]"), "_")
                val name = if (cleanLbl.contains(".")) "${cleanHost}_$cleanLbl" else "${cleanHost}_${cleanLbl}.${item.formatExt}"
                val path = ScopeRepository.exportBinaryToDownloads(applicationContext, name, MediaSniffer.mimeForExt(item.formatExt), bytes, "NexusScope/WebsMedia")
                withContext(Dispatchers.Main) { toast(if (path != null) "Guardado en $path" else "Copiada URL") }
            } else {
                withContext(Dispatchers.Main) {
                    val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    clipboard.setPrimaryClip(ClipData.newPlainText("Media URL", item.urlOrEntryPath))
                    toast("URL de media copiada")
                }
            }
        }
    }

    private fun buildWebJsonReport(): String {
        val root = JSONObject()
        root.put(
            "meta",
            JSONObject()
                .put("engine", "NexusScope Pro v21 Webs (Non-Blocking Eruda + Hidden Webs)")
                .put("author", "José Elber (@xrljosedv)")
                .put("host", currentHost)
                .put("url", runCatching { webView.url ?: "" }.getOrDefault(""))
        )
        root.put(
            "statistics",
            JSONObject()
                .put("hiddenWebsFound", webHiddenFindings.size)
                .put("realTokensAndApiKeys", webRealCreds.size)
                .put("requests", webEntries.size)
                .put("apis", webEntries.count { "API" in it.tags })
                .put("media", webMedia.size)
                .put("cookies", webCookies.size)
                .put("storage", webStorage.size)
        )
        val hidArr = JSONArray()
        webHiddenFindings.forEach { h ->
            hidArr.put(JSONObject().put("source", h.source).put("category", h.category).put("url", h.url).put("title", h.title).put("status", h.statusCode).put("detail", h.detail))
        }
        root.put("hiddenWebsAndSubdomains", hidArr)

        val realArr = JSONArray()
        webRealCreds.sortedByDescending { it.confidence }.forEach { rc ->
            val o = JSONObject()
                .put("category", rc.category).put("provider", rc.provider).put("name", rc.name)
                .put("value", rc.value).put("confidence", rc.confidence).put("entropy", rc.entropy)
                .put("where", rc.whereFound).put("source", rc.sourceFile)
            if (rc.jwtPayload != null) o.put("jwtPayload", rc.jwtPayload)
            realArr.put(o)
        }
        root.put("realTokensAndApiKeys", JSONObject().put("total", realArr.length()).put("items", realArr))

        val apis = JSONArray()
        webEntries.forEach { e ->
            apis.put(JSONObject().put("method", e.method).put("url", e.url).put("status", e.status).put("tags", JSONArray(e.tags.toList())).put("reqHeaders", JSONObject(e.reqHeaders)).put("reqBody", e.reqBody.take(2000)).put("respBody", e.respBody.take(3000)))
        }
        root.put("requests", apis)
        val med = JSONArray()
        webMedia.forEach { m -> med.put(JSONObject().put("type", m.mediaType).put("format", m.formatExt).put("label", m.label).put("url", m.urlOrEntryPath)) }
        root.put("media", med)
        val cks = JSONArray()
        webCookies.forEach { c -> cks.put(JSONObject().put("domain", c.domain).put("name", c.name).put("value", c.value).put("httpOnly", c.isHttpOnlyHint).put("isAuth", c.isAuth)) }
        root.put("cookies", cks)
        val sts = JSONArray()
        webStorage.forEach { s -> sts.put(JSONObject().put("type", s.type).put("key", s.key).put("value", s.value)) }
        root.put("storage", sts)
        val conArr = JSONArray()
        webConsoleLogs.forEach { (lvl, msg) -> conArr.put(JSONObject().put("level", lvl).put("message", msg)) }
        root.put("erudaConsoleLogs", conArr)
        return root.toString(2)
    }

    private fun injectLightweightErudaHook(view: WebView?) {
        // Ultra-fast <5KB hook (zero ShadowDOM collision, zero renderer freeze on clicks!)
        val js = """
            (function(){
              try {
                if (!window.__nexusWebsHooked) {
                  window.__nexusWebsHooked = true;
                  ['log','warn','error'].forEach(function(lvl){
                    var orig = console[lvl];
                    if (!orig || orig.__nx) return;
                    var fn = function(){
                      try {
                        var msg = Array.prototype.slice.call(arguments).map(function(a){ return typeof a==='string'?a:String(a); }).join(' ').slice(0,500);
                        NexusWebsBridge.onConsoleLog(lvl, msg);
                      } catch(e){}
                      return orig.apply(console, arguments);
                    };
                    fn.__nx = true;
                    console[lvl] = fn;
                  });
                  var origFetch = window.fetch;
                  if (origFetch) {
                    window.fetch = function(input, init) {
                      var url = typeof input === 'string' ? input : ((input && input.url) || '');
                      var method = (init && init.method) || (input && input.method) || 'GET';
                      var reqH = {};
                      try {
                        var h = (init && init.headers) || (input && input.headers);
                        if (h && h.forEach) h.forEach(function(v,k){ reqH[k]=v; });
                        else if (h && typeof h === 'object') Object.keys(h).forEach(function(k){ reqH[k]=String(h[k]); });
                      } catch(e){}
                      var reqB = (init && typeof init.body === 'string') ? init.body.slice(0,2500) : '';
                      return origFetch.apply(this, arguments).then(function(res){
                        try {
                          var respH = {}; res.headers.forEach(function(v,k){ respH[k]=v; });
                          var ct = respH['content-type'] || '';
                          var abs = new URL(url, location.href).href;
                          if (/json|text|xml|javascript|svg|mpegurl|dash/i.test(ct)) {
                            res.clone().text().then(function(t){
                              NexusWebsBridge.onNet(JSON.stringify({url:abs,method:String(method).toUpperCase(),status:res.status||0,reqHeaders:reqH,reqBody:reqB,respHeaders:respH,respBody:String(t||'').slice(0,6000),ct:ct}));
                            }).catch(function(){});
                          } else {
                            NexusWebsBridge.onNet(JSON.stringify({url:abs,method:String(method).toUpperCase(),status:res.status||0,reqHeaders:reqH,reqBody:reqB,respHeaders:respH,respBody:'',ct:ct}));
                          }
                        } catch(e){}
                        return res;
                      });
                    };
                  }
                  var XP = XMLHttpRequest.prototype;
                  if (XP && XP.open) {
                    var oOpen = XP.open, oSend = XP.send, oSetH = XP.setRequestHeader;
                    XP.open = function(m,u){ this.__nw = {method:String(m||'GET').toUpperCase(),url:String(u||''),headers:{}}; return oOpen.apply(this, arguments); };
                    XP.setRequestHeader = function(k,v){ if (this.__nw) this.__nw.headers[k]=String(v); return oSetH.apply(this, arguments); };
                    XP.send = function(body){
                      var self=this, nw=this.__nw;
                      if (nw) {
                        this.addEventListener('loadend', function(){
                          try {
                            var abs = new URL(nw.url, location.href).href;
                            var rb = (self.responseType===''||self.responseType==='text') ? String(self.responseText||'').slice(0,6000) : '';
                            NexusWebsBridge.onNet(JSON.stringify({url:abs,method:nw.method,status:self.status||0,reqHeaders:nw.headers,reqBody:typeof body==='string'?body.slice(0,2500):'',respHeaders:{},respBody:rb,ct:self.getResponseHeader('content-type')||''}));
                          } catch(e){}
                        }, {once:true});
                      }
                      return oSend.apply(this, arguments);
                    };
                  }
                }
                window.__nexusWebsDump = function() {
                  try {
                    var ls=[], ss=[], media=[], svgs=[], hidden=[], forms=[], og={};
                    try { for(var i=0;i<localStorage.length;i++){ var k=localStorage.key(i); ls.push({k:k,v:String(localStorage.getItem(k)||'').slice(0,2000)}); } } catch(e){}
                    try { for(var j=0;j<sessionStorage.length;j++){ var k2=sessionStorage.key(j); ss.push({k:k2,v:String(sessionStorage.getItem(k2)||'').slice(0,2000)}); } } catch(e){}
                    var seen = {};
                    function pushM(u){ if(!u || seen[u]) return; if(/^https?:/i.test(u)||/^data:(?:image|video|audio)\//i.test(u)){ seen[u]=1; media.push(u.slice(0,120000)); } }
                    Array.prototype.slice.call(document.images||[],0,140).forEach(function(im){ pushM(im.currentSrc||im.src); pushM(im.getAttribute('data-src')); });
                    Array.prototype.slice.call(document.querySelectorAll('video,video source,audio,audio source,picture source'),0,60).forEach(function(el){ pushM(el.currentSrc||el.src||el.getAttribute('src')||el.getAttribute('poster')); });
                    Array.prototype.slice.call(document.querySelectorAll('svg'),0,20).forEach(function(s){ var h=s.outerHTML||''; if(h.length>40&&h.length<25000) svgs.push(h); });
                    Array.prototype.slice.call(document.querySelectorAll('iframe[src]'),0,20).forEach(function(f){ if(f.src && /^https?:/i.test(f.src)) hidden.push({cat:'IFRAME',url:f.src,title:'iframe'}); });
                    Array.prototype.slice.call(document.querySelectorAll('a[href]'),0,300).forEach(function(a){
                      try {
                        var hr = a.getAttribute('href')||'';
                        if (!hr || hr[0]==='#' || hr.indexOf('javascript:')===0) return;
                        var abs = new URL(hr, location.href).href;
                        if (a.hidden || a.offsetParent === null || /admin|api|secret|dev|staging|internal|login|graphql|swagger|download/i.test(abs)) {
                          if (hidden.length < 60) hidden.push({cat: (a.hidden||a.offsetParent===null)?'LINK-OCULTO':'RUTA-CLAVE', url:abs, title:(a.textContent||'').trim().slice(0,60)});
                        }
                      } catch(e){}
                    });
                    Array.prototype.slice.call(document.querySelectorAll('meta[property^="og:"],meta[name^="twitter:"]'),0,30).forEach(function(m){ og[m.getAttribute('property')||m.getAttribute('name')]=m.getAttribute('content')||''; });
                    Array.prototype.slice.call(document.querySelectorAll('form'),0,15).forEach(function(f){ forms.push({action:f.action||location.href,method:(f.method||'GET').toUpperCase()}); });
                    NexusWebsBridge.onDump(JSON.stringify({
                      url:location.href, host:location.host, cookie:document.cookie||'',
                      localStorage:ls, sessionStorage:ss, media:media, svgs:svgs, hiddenLinks:hidden,
                      meta:JSON.stringify({title:document.title, openGraph:og, forms:forms}, null, 2),
                      html:(document.documentElement?document.documentElement.outerHTML:'').slice(0,20000)
                    }));
                  } catch(e){}
                };
                setTimeout(window.__nexusWebsDump, 900);
              } catch(e){}
            })();
        """.trimIndent()
        view?.evaluateJavascript(js, null)
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()

    private inner class WebPlaywrightBridge {
        @JavascriptInterface
        fun onConsoleLog(level: String, message: String) {
            netWorkerScope.launch {
                try {
                    webConsoleLogs.add(level to message.take(600))
                    if (webConsoleLogs.size > 120) webConsoleLogs.removeAt(0)
                    val creds = RealTokenApiKeyEngine.scanText(message, "web.$currentHost", currentHost, "ERUDA_CONSOLE", "console.$level")
                    if (creds.isNotEmpty()) {
                        addWebRealCreds(creds)
                        ScopeRepository.addRealCredentials(creds)
                    }
                } catch (_: Exception) {}
            }
        }

        @JavascriptInterface
        fun onNet(json: String) {
            netWorkerScope.launch {
                try {
                    val o = JSONObject(json)
                    val url = o.optString("url")
                    if (url.isBlank()) return@launch
                    val reqH = jsonToMap(o.optJSONObject("reqHeaders"))
                    val respH = jsonToMap(o.optJSONObject("respHeaders"))
                    recordWebEntryAsync(
                        CaptureEntry(
                            id = System.nanoTime(),
                            packageName = "web.$currentHost",
                            appName = currentHost,
                            kind = "web-fetch",
                            method = o.optString("method", "GET"),
                            url = url,
                            host = PatternEngine.extractHost(url),
                            status = o.optInt("status", 0),
                            sourceFile = "Webs-Playwright",
                            reqHeaders = reqH,
                            reqBody = o.optString("reqBody"),
                            respHeaders = respH,
                            respBody = o.optString("respBody"),
                            respContentType = o.optString("ct"),
                            tags = setOf("NET", "LIVE")
                        )
                    )
                } catch (_: Exception) {}
            }
        }

        @JavascriptInterface
        fun onDump(json: String) {
            netWorkerScope.launch {
                try {
                    val o = JSONObject(json)
                    val url = o.optString("url")
                    val host = o.optString("host").ifBlank { currentHost }
                    lastMetaJson = o.optString("meta")
                    lastDomHtml = o.optString("html")

                    if (lastDomHtml.length > 40) {
                        val domCreds = RealTokenApiKeyEngine.scanText(lastDomHtml, "web.$host", host, "WEB_DOM", url)
                        if (domCreds.isNotEmpty()) {
                            addWebRealCreds(domCreds)
                            ScopeRepository.addRealCredentials(domCreds)
                        }
                    }

                    val ck = o.optString("cookie")
                    if (ck.isNotBlank()) {
                        for (part in ck.split(";")) {
                            val eq = part.indexOf('=')
                            if (eq <= 0) continue
                            val n = part.substring(0, eq).trim()
                            val v = part.substring(eq + 1).trim()
                            if (n.isBlank()) continue
                            val added = synchronized(seenCookieKeys) { seenCookieKeys.add("$host|$n|$v") }
                            if (!added) continue
                            webCookies.add(CookieItem(n, v, host, PatternEngine.looksLikeAuthKey(n, v), PatternEngine.isJwt(v), false, host))
                        }
                    }
                    fun addSt(arr: JSONArray?, type: String) {
                        if (arr == null) return
                        for (i in 0 until arr.length()) {
                            val it = arr.optJSONObject(i) ?: continue
                            val k = it.optString("k")
                            val v = it.optString("v")
                            if (k.isNotBlank() && webStorage.none { it2 -> it2.type == type && it2.key == k }) {
                                val st = StorageItem(k, v, type, PatternEngine.looksLikeAuthKey(k, v), PatternEngine.isJwt(v), host)
                                webStorage.add(st)
                                if (st.isAuth && v.length >= 12) {
                                    val cList = RealTokenApiKeyEngine.scanText("$k=\"$v\"", "web.$host", host, "WEB_${type.uppercase()}", "$host:$k")
                                    if (cList.isNotEmpty()) addWebRealCreds(cList)
                                }
                            }
                        }
                    }
                    addSt(o.optJSONArray("localStorage"), "localStorage")
                    addSt(o.optJSONArray("sessionStorage"), "sessionStorage")

                    val hidArr = o.optJSONArray("hiddenLinks")
                    if (hidArr != null) {
                        for (i in 0 until hidArr.length()) {
                            val ho = hidArr.optJSONObject(i) ?: continue
                            val hu = ho.optString("url")
                            if (hu.startsWith("http", true)) {
                                addHiddenWebItem(
                                    HiddenWebFinding(
                                        id = "domhid|${hu.hashCode()}",
                                        source = "DOM-Hidden",
                                        category = ho.optString("cat", "OCULTA"),
                                        url = hu,
                                        title = ho.optString("title").ifBlank { hu.substringAfter("://").take(60) },
                                        detail = "Detectado dentro de $host",
                                        packageName = "web.$host",
                                        appName = host
                                    )
                                )
                            }
                        }
                    }

                    val mArr = o.optJSONArray("media")
                    if (mArr != null) {
                        for (i in 0 until mArr.length()) {
                            val u = mArr.optString(i)
                            if (DeepMediaEngine.isJunkOrAdMediaUrl(u)) continue
                            val cls = MediaSniffer.classify(u) ?: ("IMAGE" to "png")
                            val isB64 = u.startsWith("data:", true)
                            addWebMedia(MediaAssetItem(if (isB64) "wb64|${u.hashCode()}" else "weburl|${u.take(180)}", "web.$host", host, if (isB64) "base64_$i.${cls.second}" else u.substringBefore("?").substringAfterLast('/').ifBlank { "media.${cls.second}" }, cls.first, cls.second, if (isB64) "BASE64" else "URL", u.take(240), "", if (isB64) u else "", isLiveReal = true))
                        }
                    }
                    val svgArr = o.optJSONArray("svgs")
                    if (svgArr != null) {
                        for (i in 0 until svgArr.length()) {
                            val svg = svgArr.optString(i)
                            if (svg.contains("<svg", true)) addWebMedia(MediaAssetItem("wsvg|${svg.hashCode()}", "web.$host", host, "web_svg_$i.svg", "SVG", "svg", "SVG_INLINE", url, "", svg, svg.length.toLong()))
                        }
                    }
                    if (url.isNotBlank()) captureCookiesForUrl(url)
                    scheduleStatusBarUpdate()
                } catch (_: Exception) {}
            }
        }

        private fun jsonToMap(obj: JSONObject?): Map<String, String> {
            if (obj == null) return emptyMap()
            val out = LinkedHashMap<String, String>()
            val ks = obj.keys()
            while (ks.hasNext()) { val k = ks.next(); out[k] = obj.optString(k) }
            return out
        }
    }

    private class HiddenWebAdapter(
        private val onOpen: (HiddenWebFinding) -> Unit,
        private val onCopy: (HiddenWebFinding) -> Unit
    ) : RecyclerView.Adapter<HiddenWebAdapter.VH>() {
        private var items: List<HiddenWebFinding> = emptyList()
        fun submit(list: List<HiddenWebFinding>) { items = list; notifyDataSetChanged() }
        override fun getItemCount(): Int = items.size
        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH =
            VH(LayoutInflater.from(parent.context).inflate(R.layout.item_capture_row, parent, false))
        override fun onBindViewHolder(holder: VH, position: Int) {
            val item = items[position]
            holder.tvMethod.text = item.category.take(6)
            holder.tvMethod.setTextColor(Color.parseColor(if (item.category.contains("API") || item.category.contains("OCULTA")) "#34D399" else "#38BDF8"))
            holder.tvApp.text = "${item.source} · ${item.title.ifBlank { item.category }}"
            holder.tvSource.text = item.detail.ifBlank { item.category }
            holder.tvStatus.text = if (item.statusCode > 0) item.statusCode.toString() else "OPEN"
            holder.tvBody.text = item.url
            holder.itemView.setOnClickListener { onOpen(item) }
            holder.itemView.setOnLongClickListener { onCopy(item); true }
        }
        class VH(itemView: View) : RecyclerView.ViewHolder(itemView) {
            val tvMethod: TextView = itemView.findViewById(R.id.tvRowMethod)
            val tvApp: TextView = itemView.findViewById(R.id.tvRowApp)
            val tvSource: TextView = itemView.findViewById(R.id.tvRowSource)
            val tvStatus: TextView = itemView.findViewById(R.id.tvRowTags)
            val tvBody: TextView = itemView.findViewById(R.id.tvRowUrl)
        }
    }

    private class WebMediaAdapter(
        private val scope: CoroutineScope,
        private val onClick: (MediaAssetItem) -> Unit
    ) : RecyclerView.Adapter<WebMediaAdapter.VH>() {
        private var items: List<MediaAssetItem> = emptyList()
        fun submit(list: List<MediaAssetItem>) { items = list; notifyDataSetChanged() }
        override fun getItemCount(): Int = items.size
        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH =
            VH(LayoutInflater.from(parent.context).inflate(R.layout.item_image_grid, parent, false))
        override fun onBindViewHolder(holder: VH, position: Int) {
            val item = items[position]
            holder.tvFormat.text = "${item.mediaType}/${item.formatExt.uppercase()}"
            holder.tvBadge.text = if (item.isLiveReal) "REAL" else item.sourceKind
            holder.tvLabel.text = item.label
            RemoteAssetLoader.loadMediaThumb(item, 220, scope, holder.ivThumb, holder.tvCenterIcon)
            holder.itemView.setOnClickListener { onClick(item) }
        }
        class VH(itemView: View) : RecyclerView.ViewHolder(itemView) {
            val tvCenterIcon: TextView = itemView.findViewById(R.id.tvGridCenterIcon)
            val ivThumb: ImageView = itemView.findViewById(R.id.ivGridThumb)
            val tvFormat: TextView = itemView.findViewById(R.id.tvGridFormat)
            val tvBadge: TextView = itemView.findViewById(R.id.tvGridBadge)
            val tvLabel: TextView = itemView.findViewById(R.id.tvGridLabel)
        }
    }

    companion object {
        const val EXTRA_START_URL = "extra_start_url"
    }
}
