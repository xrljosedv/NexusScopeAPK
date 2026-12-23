package com.xrljosedv.nexusscope.service

import android.animation.ObjectAnimator
import android.annotation.SuppressLint
import android.app.Notification
import android.app.PendingIntent
import android.app.Service
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.os.Build
import android.os.PowerManager
import android.os.IBinder
import android.provider.Settings
import android.text.Editable
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.TextWatcher
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import android.text.style.UnderlineSpan
import android.view.Gravity
import android.view.LayoutInflater
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.webkit.WebView
import android.widget.ArrayAdapter
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.core.app.NotificationCompat
import androidx.recyclerview.widget.GridLayoutManager
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.xrljosedv.nexusscope.NexusScopeApp
import com.xrljosedv.nexusscope.R
import com.xrljosedv.nexusscope.data.SavedSessionsStore
import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.engine.ApkExtractor
import com.xrljosedv.nexusscope.engine.CacheCleaner
import com.xrljosedv.nexusscope.engine.DeviceFilter
import com.xrljosedv.nexusscope.engine.DeviceTelemetry
import com.xrljosedv.nexusscope.engine.LocalProxyServer
import com.xrljosedv.nexusscope.engine.AppExternalOsintEngine
import com.xrljosedv.nexusscope.engine.DeepMediaEngine
import com.xrljosedv.nexusscope.engine.RealContentResolver
import com.xrljosedv.nexusscope.engine.SdkNoiseFilter
import com.xrljosedv.nexusscope.engine.HiddenWebDiscoveryEngine
import com.xrljosedv.nexusscope.engine.LiveApiProber
import com.xrljosedv.nexusscope.engine.LiveAppDeepHarvester
import com.xrljosedv.nexusscope.engine.LiveSearchReplayer
import com.xrljosedv.nexusscope.engine.MtlsKeystoreExtractor
import com.xrljosedv.nexusscope.engine.PatternEngine
import com.xrljosedv.nexusscope.engine.SmartDecoder
import com.xrljosedv.nexusscope.engine.RemoteAssetLoader
import com.xrljosedv.nexusscope.model.ApkCreatorInfo
import com.xrljosedv.nexusscope.model.ApkSourceFileItem
import com.xrljosedv.nexusscope.model.AppScanSummary
import com.xrljosedv.nexusscope.model.CaptureEntry
import com.xrljosedv.nexusscope.model.CookieItem
import com.xrljosedv.nexusscope.model.DesignAssetItem
import com.xrljosedv.nexusscope.model.HeaderFinding
import com.xrljosedv.nexusscope.model.InstalledAppInfo
import com.xrljosedv.nexusscope.model.DecodedStringFinding
import com.xrljosedv.nexusscope.model.AppEnvBundle
import com.xrljosedv.nexusscope.model.ClientKeystoreFinding
import com.xrljosedv.nexusscope.model.CryptoSslFinding
import com.xrljosedv.nexusscope.model.DexConstantFinding
import com.xrljosedv.nexusscope.model.FirstPartyApiEndpoint
import com.xrljosedv.nexusscope.model.ExternalOsintInfo
import com.xrljosedv.nexusscope.model.HiddenWebFinding
import com.xrljosedv.nexusscope.model.RealCredentialFinding
import com.xrljosedv.nexusscope.model.MtlsMethodTrace
import com.xrljosedv.nexusscope.model.MediaAssetItem
import com.xrljosedv.nexusscope.model.RecognizedAppStatus
import com.xrljosedv.nexusscope.model.MultipartUploadFinding
import com.xrljosedv.nexusscope.model.ScreenUiCapture
import com.xrljosedv.nexusscope.model.SignatureFinding
import com.xrljosedv.nexusscope.model.SearchQueryFinding
import com.xrljosedv.nexusscope.model.SessionIdFinding
import com.xrljosedv.nexusscope.model.StorageItem
import com.xrljosedv.nexusscope.model.TokenFinding
import com.xrljosedv.nexusscope.ui.GuideActivity
import com.xrljosedv.nexusscope.ui.MainActivity
import com.xrljosedv.nexusscope.ui.WebInspectorActivity
import com.xrljosedv.nexusscope.ui.UiEffects
import com.xrljosedv.nexusscope.ui.WebMailScopeActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.brotli.BrotliInterceptor
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.util.concurrent.TimeUnit
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.abs

class FloatingScopeService : Service() {

    private lateinit var windowManager: WindowManager
    private var fabView: View? = null
    private var espHudView: View? = null
    private var espHudParams: WindowManager.LayoutParams? = null
    private var espHudVisible = false
    private var tvEspHeader: TextView? = null
    private var tvEspSensors: TextView? = null
    private var tvEspCounters: TextView? = null
    private var tvEspTicker: TextView? = null
    private var btnPanelEsp: TextView? = null
    private var panelView: View? = null
    private var fabParams: WindowManager.LayoutParams? = null
    private var panelParams: WindowManager.LayoutParams? = null
    private var fabGlowAnim: ObjectAnimator? = null
    private var wifiProxyServer: LocalProxyServer? = null
    private var panelVisible = false

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var collectorJob: Job? = null
    private var watcherJob: Job? = null

    private var tvFabBadge: TextView? = null
    private var tvActiveTarget: TextView? = null
    private var vPanelScrim: View? = null
    private var llStatsBar: LinearLayout? = null
    private var llTabsBar: LinearLayout? = null
    private var llFilterToolbar: View? = null
    private var etFilter: EditText? = null
    private var cbThisAppOnly: CheckBox? = null
    private var cbLiveOnly: CheckBox? = null
    private var cbHideNoise: CheckBox? = null
    private var btnEmptyResetFilters: View? = null
    private var rvList: RecyclerView? = null
    private var btnPanelVpn: TextView? = null
    private var btnRapidSearch: View? = null
    private var btnEmptyStartVpn: View? = null
    private var mediaTabContainer: View? = null
    private var tvMediaSummary: TextView? = null
    private var btnMediaForceUrls: View? = null
    private var btnMediaFilterMode: TextView? = null
    private var clipboardManagerRef: ClipboardManager? = null
    private var clipboardListener: ClipboardManager.OnPrimaryClipChangedListener? = null
    private var lastClipboardUrl = ""
    private var btnMediaDeepScan: View? = null
    private var btnMediaDownloadAll: View? = null
    private var rvImagesGrid: RecyclerView? = null
    private var decoderContainer: View? = null
    private var etDecoderInput: EditText? = null
    private var tvDecoderOutput: TextView? = null
    private var lastFilteredMedia: List<MediaAssetItem> = emptyList()
    private var panelRefreshJob: Job? = null
    private var lastPanelRefreshAt: Long = 0L
    private var jsonViewerContainer: View? = null
    private var tvJsonViewerText: TextView? = null
    private var playgroundContainer: View? = null
    private var appPickerOverlay: View? = null
    private var etPickerSearch: EditText? = null
    private var rvAppPickerList: RecyclerView? = null
    private var emptyStateContainer: View? = null
    private var tvEmptyState: TextView? = null
    private var btnEmptyEnableSensors: TextView? = null
    private var detailOverlay: View? = null
    private var ivDetailPreview: ImageView? = null
    private var wvMediaPreview: WebView? = null
    private var tvDetailTitle: TextView? = null
    private var tvDetailBody: TextView? = null
    private var btnDetailPrimary: TextView? = null
    private var btnDetailSecondary: TextView? = null
    private var btnDetailTertiary: TextView? = null
    private var btnDetailPlayground: TextView? = null
    private var btnPause: TextView? = null

    private var spPgMethod: Spinner? = null
    private var etPgUrl: EditText? = null
    private var etPgHeaders: EditText? = null
    private var etPgBody: EditText? = null
    private var llPgTokens: LinearLayout? = null
    private var tvPgResponse: TextView? = null

    private var activeTab = "all"
    private var filterQuery = ""
    private var thisAppOnly = true
    private var liveOnly = false
    private var hideNoise = false
    private var mediaRealOnly = true
    private val playgroundClient = OkHttpClient.Builder().addInterceptor(BrotliInterceptor).connectTimeout(10, TimeUnit.SECONDS).readTimeout(12, TimeUnit.SECONDS).followRedirects(true).build()
    private var currentEntries: List<CaptureEntry> = emptyList()
    private var currentSummaries: List<AppScanSummary> = emptyList()
    private var currentMedia: List<MediaAssetItem> = emptyList()
    private var pickerAppsCache: List<InstalledAppInfo> = emptyList()

    private var detailCopyPayload: String = ""
    private var detailSecondaryAction: (() -> Unit)? = null
    private var detailTertiaryAction: (() -> Unit)? = null
    private var detailPlaygroundEntry: CaptureEntry? = null

    private val listAdapter = GenericRowAdapter { row -> handleRowClick(row) }
    private val mediaGridAdapter = MediaGridAdapter(serviceScope) { item -> openMediaDetail(item) }
    private val pickerAdapter = PickerAppAdapter { app ->
        appPickerOverlay?.visibility = View.GONE
        ScopeRepository.setActiveForegroundApp(app.packageName, app.appName)
        toast("Extrayendo APIs, imágenes, headers y JSON de ${app.appName}...")
        serviceScope.launch(Dispatchers.IO) {
            val res = ApkExtractor.scanInstalledPackage(applicationContext, app.packageName, forceRescan = true)
            withContext(Dispatchers.Main) {
                if (res != null) {
                    toast("${res.appName}: ${res.apisCount} APIs · ${res.headersCount} hdrs · ${res.mediaCount} media")
                    activeTab = "api"
                    refreshStats()
                    refreshTabsAndContent()
                } else {
                    toast("No se pudo leer el APK de ${app.appName}")
                }
            }
        }
    }

    private val tabDefs = listOf(
        "all" to "Net",
        "realkeys" to "Real Keys",
        "api" to "APIs",
        "env" to "Certs/ENV",
        "crypto" to "SSL/Crypto",
        "screen" to "Screen",
        "media" to "Media",
        "osint" to "OSINT",
        "apps" to "Reconocidas",
        "headers" to "Headers",
        "json" to "JSON",
        "tokens" to "Tokens",
        "cookie" to "Cookies",
        "ids" to "Session IDs",
        "search" to "Search",
        "uploads" to "Uploads",
        "sigs" to "Signatures",
        "decoded" to "Decoded",
        "secret" to "Secrets",
        "pii" to "PII",
        "creator" to "Creator",
        "device" to "Device",
        "design" to "Design/HTML",
        "source" to "Source",
        "play" to "Playground",
        "decoder" to "Decoder",
        "store" to "Storage",
        "res" to "Resources",
        "cdn" to "CDN",
        "tunnel" to "Tunnels",
        "download" to "Downloads",
        "ws" to "WS",
        "antibot" to "Antibot",
        "captcha" to "Captcha",
        "security" to "Security",
        "cors" to "CORS",
        "ssrf" to "SSRF",
        "atlas" to "Atlas"
    )

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        windowManager = getSystemService(Context.WINDOW_SERVICE) as WindowManager
        startClipboardLinkWatcher()
    }

    private fun startClipboardLinkWatcher() {
        try {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            clipboardManagerRef = cm
            val listener = ClipboardManager.OnPrimaryClipChangedListener {
                try {
                    val clip = cm.primaryClip ?: return@OnPrimaryClipChangedListener
                    if (clip.itemCount <= 0) return@OnPrimaryClipChangedListener
                    val txt = clip.getItemAt(0)?.coerceToText(applicationContext)?.toString()?.trim().orEmpty()
                    val urlMatch = PatternEngine.ANY_URL_RE.find(txt)?.value?.trimEnd('.', ',', ';', ')', '"', '\'', '>', '\\') ?: return@OnPrimaryClipChangedListener
                    if (urlMatch == lastClipboardUrl || SdkNoiseFilter.isAdOrSdkHost(urlMatch)) return@OnPrimaryClipChangedListener
                    lastClipboardUrl = urlMatch
                    val activePkg = ScopeRepository.activeForegroundPackage.value.ifBlank { "shared.link" }
                    val appName = ScopeRepository.activeForegroundLabel.value.ifBlank { "Enlace Compartido" }
                    serviceScope.launch(Dispatchers.IO) {
                        val found = RealContentResolver.resolveExternalUrlDeep(activePkg, appName, urlMatch, "CLIPBOARD-SHARE")
                        if (found > 0) {
                            withContext(Dispatchers.Main) {
                                toast("Enlace real extraído: $found archivos multimedia")
                                if (panelVisible) schedulePanelRefresh()
                            }
                        }
                    }
                } catch (_: Throwable) {}
            }
            clipboardListener = listener
            cm.addPrimaryClipChangedListener(listener)
        } catch (_: Throwable) {}
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_TOGGLE_PROXY -> {
                syncWifiProxyState()
                return START_STICKY
            }
            ACTION_SHOW_PANEL -> {
                startForegroundCompat()
                ScopeRepository.floatingActive.set(true)
                if (fabView == null) setupFloatingFab()
                if (espHudView == null) setupEspHud()
                if (panelView == null) setupOverlayPanel()
                if (ScopeRepository.espEnabled.get() && !panelVisible) showEspHud()
                startDataObservers()
                startForegroundAppWatcher()
                syncWifiProxyState()
                val tab = intent.getStringExtra(EXTRA_OPEN_TAB)
                val filterPkg = intent.getStringExtra(EXTRA_FILTER_PKG)
                if (!tab.isNullOrBlank()) activeTab = tab
                liveOnly = false
                hideNoise = false
                cbLiveOnly?.isChecked = false
                cbHideNoise?.isChecked = false
                if (!filterPkg.isNullOrBlank()) {
                    thisAppOnly = true
                    cbThisAppOnly?.isChecked = true
                }
                showPanel()
                return START_STICKY
            }
        }
        startForegroundCompat()
        ScopeRepository.floatingActive.set(true)
        if (fabView == null) setupFloatingFab()
        if (espHudView == null) setupEspHud()
        if (panelView == null) setupOverlayPanel()
        if (ScopeRepository.espEnabled.get() && !panelVisible) showEspHud()
        startDataObservers()
        startForegroundAppWatcher()
        syncWifiProxyState()
        serviceScope.launch(Dispatchers.IO) { DeviceTelemetry.refreshPublicIp() }
        return START_STICKY
    }

    override fun onDestroy() {
        ScopeRepository.floatingActive.set(false)
        wifiProxyServer?.stop()
        wifiProxyServer = null
        fabGlowAnim?.cancel()
        collectorJob?.cancel()
        watcherJob?.cancel()
        serviceScope.cancel()
        removeViews()
        super.onDestroy()
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        super.onTaskRemoved(rootIntent)
        try {
            if (ScopeRepository.floatingActive.get()) {
                val restartIntent = Intent(applicationContext, FloatingScopeService::class.java)
                androidx.core.content.ContextCompat.startForegroundService(applicationContext, restartIntent)
            }
        } catch (_: Throwable) {}
    }

    private fun syncWifiProxyState() {
        if (!ScopeRepository.vpnEnabled.get() && !ScopeRepository.vpnRunning.get() && ScopeRepository.wifiProxyEnabled.get()) {
            if (wifiProxyServer == null) {
                wifiProxyServer = LocalProxyServer(applicationContext, LocalProxyServer.DEFAULT_PORT).also { it.start() }
            }
        } else {
            wifiProxyServer?.stop()
            wifiProxyServer = null
        }
    }

    private fun startForegroundCompat() {
        val openIntent = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stopIntent = PendingIntent.getService(this, 1, Intent(this, FloatingScopeService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE)
        val notification: Notification = NotificationCompat.Builder(this, NexusScopeApp.CHANNEL_OVERLAY)
            .setSmallIcon(R.drawable.ic_nexus_hex)
            .setContentTitle("❄ NexusScope Pro v24 · RealURL")
            .setContentText("Playwright APK + VPN Turbo · Por José Elber")
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, "Detener", stopIntent)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun overlayType(): Int {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
        else {
            @Suppress("DEPRECATION")
            WindowManager.LayoutParams.TYPE_PHONE
        }
    }

    private fun setupFloatingFab() {
        val view = LayoutInflater.from(this).inflate(R.layout.overlay_fab, null)
        tvFabBadge = view.findViewById(R.id.tvFabBadge)
        val ivFabIcon = view.findViewById<ImageView>(R.id.ivFabIcon)
        val vGlow = view.findViewById<View>(R.id.vFabGlow)
        RemoteAssetLoader.loadCustomIcon(applicationContext, serviceScope, ivFabIcon)
        fabGlowAnim = UiEffects.startPulseGlow(vGlow)

        val metrics = resources.displayMetrics
        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.WRAP_CONTENT,
            overlayType(),
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = metrics.widthPixels - (76 * metrics.density).toInt()
            y = (metrics.heightPixels * 0.56f).toInt()
        }

        var startX = 0; var startY = 0; var touchX = 0f; var touchY = 0f; var moved = false
        view.setOnTouchListener { v, event ->
            when (event.action) {
                MotionEvent.ACTION_DOWN -> {
                    startX = params.x; startY = params.y; touchX = event.rawX; touchY = event.rawY; moved = false
                    v.animate().scaleX(0.92f).scaleY(0.92f).setDuration(80).start(); true
                }
                MotionEvent.ACTION_MOVE -> {
                    val dx = (event.rawX - touchX).toInt(); val dy = (event.rawY - touchY).toInt()
                    if (abs(dx) > 8 || abs(dy) > 8) moved = true
                    params.x = (startX + dx).coerceIn(0, metrics.widthPixels - view.width)
                    params.y = (startY + dy).coerceIn(40, metrics.heightPixels - view.height - 40)
                    try { windowManager.updateViewLayout(view, params) } catch (_: Exception) {}
                    true
                }
                MotionEvent.ACTION_UP -> {
                    v.animate().scaleX(1f).scaleY(1f).setDuration(150).start()
                    if (!moved) togglePanel()
                    true
                }
                else -> false
            }
        }

        fabView = view
        fabParams = params
        try { windowManager.addView(view, params) } catch (_: Exception) {}
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun setupEspHud() {
        try {
            val view = LayoutInflater.from(this).inflate(R.layout.overlay_esp_hud, null)
            tvEspHeader = view.findViewById(R.id.tvEspHeader)
            tvEspSensors = view.findViewById(R.id.tvEspSensors)
            tvEspCounters = view.findViewById(R.id.tvEspCounters)
            tvEspTicker = view.findViewById(R.id.tvEspTicker)

            val d = resources.displayMetrics.density
            val params = WindowManager.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.WRAP_CONTENT,
                overlayType(),
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                    WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                    WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                PixelFormat.TRANSLUCENT
            ).apply {
                gravity = Gravity.TOP or Gravity.START
                x = 0
                y = (32 * d).toInt()
            }
            espHudView = view
            espHudParams = params
            refreshEspHud()
        } catch (_: Throwable) {}
    }

    private fun showEspHud() {
        if (!ScopeRepository.espEnabled.get() || panelVisible) return
        val v = espHudView ?: return
        val p = espHudParams ?: return
        if (!espHudVisible) {
            try {
                windowManager.addView(v, p)
                espHudVisible = true
                refreshEspHud()
            } catch (_: Throwable) {}
        } else {
            refreshEspHud()
        }
    }

    private fun hideEspHud() {
        val v = espHudView ?: return
        if (espHudVisible) {
            try { windowManager.removeView(v) } catch (_: Throwable) {}
            espHudVisible = false
        }
    }

    private fun refreshEspHud() {
        if (!espHudVisible) return
        try {
            val pkg = ScopeRepository.activeForegroundPackage.value
            val label = ScopeRepository.activeForegroundLabel.value.ifBlank { "Esperando APK..." }
            val vpnOn = ScopeRepository.vpnRunning.get()
            val uiOn = ScopeRepository.screenObserverRunning.get()

            val scopedEntries = if (pkg.isBlank()) currentEntries else currentEntries.filter { it.packageName.equals(pkg, true) }
            val apiCount = scopedEntries.count { "API" in it.tags && "NOISE" !in it.tags }
            val ok200 = scopedEntries.count { it.status in 200..299 }
            val realMedia = currentMedia.count { (pkg.isBlank() || it.packageName.equals(pkg, true)) && DeepMediaEngine.isRealExternalMedia(it) }
            val keysCnt = ScopeRepository.realCredentials.value.count { pkg.isBlank() || it.packageName.equals(pkg, true) }
            val osintCnt = ScopeRepository.externalOsint.value.count { pkg.isBlank() || it.packageName.equals(pkg, true) }
            val hidCnt = ScopeRepository.hiddenWebFindings.value.count { pkg.isBlank() || it.packageName.equals(pkg, true) }

            tvEspHeader?.text = "⬡ ESP LIVE · ${label.take(18)}${if (pkg.isNotBlank()) " (${pkg.take(26)})" else ""}"
            tvEspSensors?.text = "VPN:${if (vpnOn) "ON" else "OFF"} · UI:${if (uiOn) "ON" else "OFF"}"
            tvEspSensors?.setTextColor(Color.parseColor(if (vpnOn && uiOn) "#34D399" else "#FBBF24"))
            tvEspCounters?.text = "APIs:$apiCount (✓200:$ok200) · Media:$realMedia · Keys:$keysCnt · OSINT:$osintCnt · Ocultas:$hidCnt"

            val feed = ScopeRepository.espFeed.value.takeLast(4).asReversed()
            tvEspTicker?.text = if (feed.isEmpty()) {
                "• Navega en cualquier APK (Google Play, Stickers, Pinterest...) para capturar todo en vivo"
            } else {
                feed.joinToString("\n")
            }
        } catch (_: Throwable) {}
    }

    private fun setupOverlayPanel() {
        val view = LayoutInflater.from(this).inflate(R.layout.overlay_panel, null)

        val ivWallpaper = view.findViewById<ImageView>(R.id.ivPanelWallpaper)
        val ivLogo = view.findViewById<ImageView>(R.id.ivPanelLogo)
        RemoteAssetLoader.loadCustomWallpaper(applicationContext, serviceScope, ivWallpaper)
        RemoteAssetLoader.loadCustomIcon(applicationContext, serviceScope, ivLogo)

        vPanelScrim = view.findViewById(R.id.vPanelScrim)
        tvActiveTarget = view.findViewById(R.id.tvActiveTarget)
        llStatsBar = view.findViewById(R.id.llStatsBar)
        llTabsBar = view.findViewById(R.id.llTabsBar)
        llFilterToolbar = view.findViewById(R.id.llFilterToolbar)
        etFilter = view.findViewById(R.id.etPanelFilter)
        cbThisAppOnly = view.findViewById(R.id.cbThisAppOnly)
        cbLiveOnly = view.findViewById(R.id.cbLiveOnly)
        cbHideNoise = view.findViewById(R.id.cbHideNoise)
        btnEmptyResetFilters = view.findViewById(R.id.btnEmptyResetFilters)
        rvList = view.findViewById(R.id.rvPanelList)
        btnPanelVpn = view.findViewById(R.id.btnPanelVpn)
        btnRapidSearch = view.findViewById(R.id.btnRapidSearch)
        btnEmptyStartVpn = view.findViewById(R.id.btnEmptyStartVpn)
        mediaTabContainer = view.findViewById(R.id.mediaTabContainer)
        tvMediaSummary = view.findViewById(R.id.tvMediaSummary)
        btnMediaForceUrls = view.findViewById(R.id.btnMediaForceUrls)
        btnMediaFilterMode = view.findViewById(R.id.btnMediaFilterMode)
        btnMediaDeepScan = view.findViewById(R.id.btnMediaDeepScan)
        btnMediaDownloadAll = view.findViewById(R.id.btnMediaDownloadAll)
        rvImagesGrid = view.findViewById(R.id.rvImagesGrid)
        decoderContainer = view.findViewById(R.id.decoderContainer)
        etDecoderInput = view.findViewById(R.id.etDecoderInput)
        tvDecoderOutput = view.findViewById(R.id.tvDecoderOutput)
        jsonViewerContainer = view.findViewById(R.id.jsonViewerContainer)
        tvJsonViewerText = view.findViewById(R.id.tvJsonViewerText)
        playgroundContainer = view.findViewById(R.id.playgroundContainer)
        appPickerOverlay = view.findViewById(R.id.appPickerOverlay)
        etPickerSearch = view.findViewById(R.id.etPickerSearch)
        rvAppPickerList = view.findViewById(R.id.rvAppPickerList)
        emptyStateContainer = view.findViewById(R.id.emptyStateContainer)
        tvEmptyState = view.findViewById(R.id.tvEmptyState)
        btnEmptyEnableSensors = view.findViewById(R.id.btnEmptyEnableSensors)
        detailOverlay = view.findViewById(R.id.detailOverlayContainer)
        ivDetailPreview = view.findViewById(R.id.ivDetailPreview)
        wvMediaPreview = view.findViewById(R.id.wvMediaPreview)
        tvDetailTitle = view.findViewById(R.id.tvDetailTitle)
        tvDetailBody = view.findViewById(R.id.tvDetailBody)
        btnDetailPrimary = view.findViewById(R.id.btnDetailPrimaryAction)
        btnDetailSecondary = view.findViewById(R.id.btnDetailSecondaryAction)
        btnDetailTertiary = view.findViewById(R.id.btnDetailTertiaryAction)
        btnDetailPlayground = view.findViewById(R.id.btnDetailPlayground)
        btnPause = view.findViewById(R.id.btnPanelPause)

        wvMediaPreview?.settings?.apply {
            javaScriptEnabled = false
            mediaPlaybackRequiresUserGesture = false
            loadsImagesAutomatically = true
        }
        wvMediaPreview?.setBackgroundColor(Color.TRANSPARENT)

        spPgMethod = view.findViewById(R.id.spPgMethod)
        etPgUrl = view.findViewById(R.id.etPgUrl)
        etPgHeaders = view.findViewById(R.id.etPgHeaders)
        etPgBody = view.findViewById(R.id.etPgBody)
        llPgTokens = view.findViewById(R.id.llPgTokens)
        tvPgResponse = view.findViewById(R.id.tvPgResponse)

        spPgMethod?.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, listOf("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"))

        rvList?.layoutManager = LinearLayoutManager(this)
        rvList?.adapter = listAdapter

        rvImagesGrid?.layoutManager = GridLayoutManager(this, 3)
        rvImagesGrid?.adapter = mediaGridAdapter

        rvAppPickerList?.layoutManager = LinearLayoutManager(this)
        rvAppPickerList?.adapter = pickerAdapter

        val btnPickApp = view.findViewById<View>(R.id.btnPanelPickApp)
        val btnEmptyPick = view.findViewById<View>(R.id.btnEmptyPickApk)
        val btnScanNow = view.findViewById<View>(R.id.btnPanelScanNow)
        val btnTestAll = view.findViewById<View>(R.id.btnPanelTestAll)
        val btnEsp = view.findViewById<TextView>(R.id.btnPanelEsp)
        btnPanelEsp = btnEsp
        val btnMail = view.findViewById<View>(R.id.btnPanelMail)
        val btnJson = view.findViewById<View>(R.id.btnPanelJson)
        val btnHtml = view.findViewById<View>(R.id.btnPanelHtml)
        val btnMd = view.findViewById<View>(R.id.btnPanelMd)
        val btnTheme = view.findViewById<View>(R.id.btnPanelTheme)
        val btnCache = view.findViewById<View>(R.id.btnPanelCache)
        val btnClear = view.findViewById<View>(R.id.btnPanelClear)
        val btnClose = view.findViewById<View>(R.id.btnPanelClose)
        val btnPgSend = view.findViewById<View>(R.id.btnPgSend)
        val btnJsonCopy = view.findViewById<View>(R.id.btnJsonCopyLive)
        val btnJsonSave = view.findViewById<View>(R.id.btnJsonSaveLive)

        listOf(btnPickApp, btnEmptyPick, btnScanNow, btnTestAll, btnEsp, btnMail, btnJson, btnHtml, btnMd, btnTheme, btnCache, btnClear, btnClose, btnPgSend, btnJsonCopy, btnJsonSave).forEach {
            UiEffects.attachSpringClick(it)
        }

        btnPgSend.setOnClickListener { runPlaygroundRequest() }
        btnClose.setOnClickListener { hidePanel() }
        btnCache.setOnClickListener {
            serviceScope.launch(Dispatchers.IO) {
                val resClean = CacheCleaner.cleanAllCaches(applicationContext, trimMemory = true)
                withContext(Dispatchers.Main) {
                    toast("Caché liberada: ${resClean.formattedFreed()}")
                    refreshStats()
                    refreshTabsAndContent()
                }
            }
        }
        btnClear.setOnClickListener { ScopeRepository.clearAll(); toast("Capturas limpiadas") }
        btnTheme.setOnClickListener {
            val next = !ScopeRepository.lightTheme.get()
            ScopeRepository.lightTheme.set(next)
            vPanelScrim?.setBackgroundResource(if (next) R.drawable.bg_panel_scrim_light else R.drawable.bg_panel_scrim)
        }
        btnMail.setOnClickListener {
            hidePanel()
            startActivity(Intent(this, WebInspectorActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        }
        btnPickApp.setOnClickListener { openAppPickerModal() }
        tvActiveTarget?.setOnClickListener { openAppPickerModal() }

        val startVpnFromOverlay = {
            if (ScopeRepository.vpnRunning.get()) {
                startService(Intent(this, NexusVpnService::class.java).setAction(NexusVpnService.ACTION_STOP))
                toast("VPN detenida")
            } else {
                val prep = android.net.VpnService.prepare(this)
                if (prep == null) {
                    ScopeRepository.vpnEnabled.set(true)
                    ScopeRepository.mitmHttpsEnabled.set(true)
                    androidx.core.content.ContextCompat.startForegroundService(this, Intent(this, NexusVpnService::class.java))
                    toast("VPN Turbo encendida ✓")
                } else {
                    hidePanel()
                    startActivity(
                        Intent(this, MainActivity::class.java)
                            .putExtra(MainActivity.EXTRA_START_VPN, true)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    )
                }
            }
        }
        btnPanelVpn?.setOnClickListener { startVpnFromOverlay() }
        btnEmptyStartVpn?.setOnClickListener { startVpnFromOverlay() }

        btnRapidSearch?.setOnClickListener {
            val kw = etFilter?.text?.toString()?.trim().orEmpty()
            val pkg = ScopeRepository.activeForegroundPackage.value
            val label = ScopeRepository.activeForegroundLabel.value
            if (kw.length < 2) {
                toast("Escribe un término en la barra (ej. memes) y toca ▶API")
            } else if (pkg.isBlank()) {
                toast("Primero abre un APK o elige uno para buscar en sus APIs")
            } else {
                toast("Consultando APIs de $label para '$kw'...")
                serviceScope.launch(Dispatchers.IO) {
                    LiveSearchReplayer.replaySearchForApp(pkg, label, kw)
                    withContext(Dispatchers.Main) {
                        activeTab = "api"
                        refreshStats()
                        refreshTabsAndContent()
                    }
                }
            }
        }

        btnMediaForceUrls?.setOnClickListener {
            serviceScope.launch(Dispatchers.IO) {
                var pkg = ScopeRepository.activeForegroundPackage.value
                if (pkg.isBlank() || pkg == packageName) pkg = queryForegroundPackageSmart().orEmpty()
                if (pkg.isBlank()) {
                    withContext(Dispatchers.Main) { openAppPickerModal() }
                    return@launch
                }
                val label = ScopeRepository.activeForegroundLabel.value.ifBlank { pkg }
                withContext(Dispatchers.Main) { toast("⚡ Buscando URLs reales de $label (APIs, Firebase, SSL SAN, CDNs)...") }
                val (newMedia, okApis) = LiveAppDeepHarvester.forceHarvestRealMediaAndApis(pkg, label)
                withContext(Dispatchers.Main) {
                    activeTab = "media"
                    mediaRealOnly = true
                    btnMediaFilterMode?.text = "Solo Reales"
                    btnMediaFilterMode?.setBackgroundResource(R.drawable.bg_button_primary)
                    refreshStats()
                    refreshTabsAndContent()
                    toast("Extracción real lista: +$newMedia URLs reales · $okApis APIs HTTP 200")
                }
            }
        }

        btnMediaFilterMode?.setOnClickListener {
            mediaRealOnly = !mediaRealOnly
            btnMediaFilterMode?.text = if (mediaRealOnly) "Solo Reales" else "+ Interno"
            btnMediaFilterMode?.setBackgroundResource(if (mediaRealOnly) R.drawable.bg_button_primary else R.drawable.bg_button_surface)
            refreshTabsAndContent()
        }

        btnMediaDeepScan?.setOnClickListener {
            val targets = lastFilteredMedia.filter { it.sourceKind == "URL" || it.sourceKind == "LIVE_BIN" }.take(20)
            if (targets.isEmpty()) {
                toast("No hay URLs reales de media para analizar. Navega o busca dentro del APK.")
            } else {
                toast("Analizando en profundidad ${targets.size} archivos reales (HTTP, WxH, CDN, SHA256)...")
                serviceScope.launch(Dispatchers.IO) {
                    val analyzed = DeepMediaEngine.analyzeBatchDeep(targets, maxCount = 20)
                    withContext(Dispatchers.Main) {
                        toast("Análisis profundo listo: ${analyzed.size} archivos verificados")
                        refreshStats()
                        refreshTabsAndContent()
                    }
                }
            }
        }

        btnMediaDownloadAll?.setOnClickListener {
            val toSave = lastFilteredMedia.take(20)
            if (toSave.isEmpty()) {
                toast("No hay archivos multimedia para guardar")
            } else {
                toast("Guardando ${toSave.size} archivos en Downloads/NexusScope/Media...")
                serviceScope.launch(Dispatchers.IO) {
                    var okCount = 0
                    for (item in toSave) {
                        val bytes = RemoteAssetLoader.readMediaBytes(item) ?: continue
                        if (bytes.isEmpty()) continue
                        val cleanApp = item.appName.replace(Regex("[^A-Za-z0-9_-]"), "_")
                        val cleanLbl = item.label.replace(Regex("[^A-Za-z0-9._-]"), "_")
                        val finalName = if (cleanLbl.contains(".")) "${cleanApp}_$cleanLbl" else "${cleanApp}_${cleanLbl}.${item.formatExt}"
                        val path = ScopeRepository.exportBinaryToDownloads(applicationContext, finalName, RemoteAssetLoader.mimeForExt(item.formatExt), bytes, "NexusScope/Media/$cleanApp")
                        if (path != null) okCount++
                    }
                    withContext(Dispatchers.Main) { toast("Guardados $okCount/${toSave.size} archivos en Downloads/NexusScope/Media") }
                }
            }
        }

        view.findViewById<View>(R.id.btnDecoderRun)?.setOnClickListener {
            val raw = etDecoderInput?.text?.toString().orEmpty()
            val results = SmartDecoder.smartDecode(raw)
            tvDecoderOutput?.text = if (results.isEmpty()) {
                "No se detectó Base64, JWT, Hex, URL-encoded ni JSON válido."
            } else {
                results.joinToString("\n\n══════════════════\n\n") { "[${it.method}]\n${it.output}" }
            }
        }
        view.findViewById<View>(R.id.btnDecoderCopy)?.setOnClickListener {
            val out = tvDecoderOutput?.text?.toString().orEmpty()
            if (out.isNotBlank()) { copyToClipboard("NexusScope Decoder", out); toast("Resultado copiado") }
        }
        btnEmptyPick.setOnClickListener { openAppPickerModal() }
        btnEmptyEnableSensors?.setOnClickListener {
            hidePanel()
            if (!ScopeRepository.screenObserverRunning.get()) {
                toast("Activa \"NexusScope Pro (Detector Pantalla/APK)\" para detectar APKs y búsquedas automáticamente")
                startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            } else {
                startActivity(Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            }
        }
        btnEmptyResetFilters?.setOnClickListener {
            thisAppOnly = false; liveOnly = false; hideNoise = false; mediaRealOnly = false; filterQuery = ""; btnMediaFilterMode?.text = "+ Interno"
            cbThisAppOnly?.isChecked = false; cbLiveOnly?.isChecked = false; cbHideNoise?.isChecked = false
            etFilter?.setText("")
            activeTab = "all"
            refreshTabsAndContent()
        }
        view.findViewById<View>(R.id.btnCloseAppPicker).setOnClickListener { appPickerOverlay?.visibility = View.GONE }

        etPickerSearch?.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) { filterPickerList(s?.toString().orEmpty()) }
            override fun afterTextChanged(s: Editable?) {}
        })

        view.findViewById<View>(R.id.btnPanelPause).setOnClickListener {
            val next = !ScopeRepository.isPaused.get()
            ScopeRepository.isPaused.set(next)
            btnPause?.text = if (next) "▶" else "⏸"
            btnPause?.setTextColor(if (next) Color.parseColor("#FFD166") else Color.parseColor("#EEF4FF"))
            toast(if (next) "Captura pausada" else "Captura reanudada")
        }

        btnTestAll.setOnClickListener {
            serviceScope.launch(Dispatchers.IO) {
                var pkg = ScopeRepository.activeForegroundPackage.value
                if (pkg.isBlank() || pkg == packageName) pkg = queryForegroundPackageSmart().orEmpty()
                if (pkg.isBlank()) {
                    withContext(Dispatchers.Main) { openAppPickerModal() }
                    return@launch
                }
                val appLabel = ScopeRepository.activeForegroundLabel.value.ifBlank { pkg }
                withContext(Dispatchers.Main) { toast("⚡ Probando TODOS los endpoints de $appLabel (hasta 120)...") }
                if (!ScopeRepository.isAlreadyScanned(pkg)) {
                    ApkExtractor.scanInstalledPackage(applicationContext, pkg, forceRescan = false)
                }
                val summary = LiveApiProber.testAllEndpointsForApp(pkg, appLabel, forceRetest = true)
                AppExternalOsintEngine.enrichAppFromPlayStoreAndWeb(pkg, appLabel, force = false)
                withContext(Dispatchers.Main) {
                    toast("Test completo: ${summary.tested} probados · ✓200: ${summary.ok2xx} · Auth: ${summary.auth4xx} · Media: ${summary.mediaFound}")
                    activeTab = "api"
                    refreshStats()
                    refreshTabsAndContent()
                }
            }
        }

        btnEsp.setOnClickListener {
            val next = !ScopeRepository.espEnabled.get()
            ScopeRepository.espEnabled.set(next)
            btnEsp.text = if (next) "ESP ON" else "ESP OFF"
            btnEsp.setBackgroundResource(if (next) R.drawable.bg_button_primary else R.drawable.bg_button_surface)
            if (!next) hideEspHud()
            toast(if (next) "ESP en vivo SIEMPRE ACTIVO al navegar ✓" else "ESP ocultado")
        }

        btnScanNow.setOnClickListener {
            serviceScope.launch(Dispatchers.IO) {
                var pkg = ScopeRepository.activeForegroundPackage.value
                if (pkg.isBlank() || pkg == packageName) pkg = queryForegroundPackageSmart().orEmpty()
                if (pkg.isBlank() || pkg == packageName) {
                    withContext(Dispatchers.Main) { openAppPickerModal() }
                } else {
                    withContext(Dispatchers.Main) { toast("Turbo Scan completo en $pkg (APIs, Keys, Firebase, OSINT, Ocultas)...") }
                    val res = ApkExtractor.scanInstalledPackage(applicationContext, pkg, forceRescan = true)
                    val appLabel = res?.appName ?: ScopeRepository.activeForegroundLabel.value.ifBlank { pkg }
                    AppExternalOsintEngine.enrichAppFromPlayStoreAndWeb(pkg, appLabel, force = true)
                    val firstHost = ScopeRepository.firstPartyEndpoints.value
                        .firstOrNull { it.packageName == pkg && !SdkNoiseFilter.isAdOrSdkHost(it.host) }?.host
                        ?: ScopeRepository.entries.value
                            .firstOrNull { it.packageName == pkg && it.host.contains('.') && !SdkNoiseFilter.isAdOrSdkHost(it.host) }?.host
                    if (!firstHost.isNullOrBlank()) {
                        HiddenWebDiscoveryEngine.discoverHiddenForDomain(firstHost, pkg, appLabel, force = true)
                    }
                    NexusScreenObserverService.activeInstance?.forceInspectUnderlyingApp()
                    ScopeRepository.flushNow()
                    withContext(Dispatchers.Main) {
                        if (res != null) {
                            val realKeys = ScopeRepository.realCredentials.value.count { it.packageName == pkg }
                            val uiFlag = if (ScopeRepository.screenObserverRunning.get()) "UI:ON" else "UI:OFF (activa Accesibilidad)"
                            toast("${res.appName}: ${res.apisCount} APIs · $realKeys Keys · $uiFlag")
                            refreshStats()
                            refreshTabsAndContent()
                        } else {
                            openAppPickerModal()
                        }
                    }
                }
            }
        }

        fun activeExportPkg(): String? = if (thisAppOnly) ScopeRepository.activeForegroundPackage.value.takeIf { it.isNotBlank() } else null
        fun activeExportSlug(): String = ScopeRepository.activeForegroundLabel.value.replace(Regex("[^A-Za-z0-9_-]"), "_").take(24).ifBlank { "android" }

        val exportJsonAction = {
            serviceScope.launch(Dispatchers.IO) {
                val filterPkg = activeExportPkg()
                val path = ScopeRepository.exportToDownloads(applicationContext, "nexusscope-${activeExportSlug()}-${System.currentTimeMillis()}.json", "application/json", ScopeRepository.buildJsonReport(filterPkg))
                withContext(Dispatchers.Main) { toast(if (path != null) "JSON guardado en $path" else "Error exportando JSON") }
            }
        }
        btnJson.setOnClickListener { exportJsonAction() }
        btnJsonSave.setOnClickListener { exportJsonAction() }
        btnJsonCopy.setOnClickListener {
            serviceScope.launch(Dispatchers.IO) {
                val full = ScopeRepository.buildJsonReport(activeExportPkg())
                withContext(Dispatchers.Main) {
                    copyToClipboard("NexusScope JSON", full)
                    toast("JSON copiado (${full.length} chars)")
                }
            }
        }
        btnHtml.setOnClickListener {
            serviceScope.launch(Dispatchers.IO) {
                val path = ScopeRepository.exportToDownloads(applicationContext, "nexusscope-${activeExportSlug()}-${System.currentTimeMillis()}.html", "text/html", ScopeRepository.buildHtmlReport(activeExportPkg()))
                withContext(Dispatchers.Main) { toast(if (path != null) "HTML guardado en $path" else "Error exportando HTML") }
            }
        }
        btnMd.setOnClickListener {
            serviceScope.launch(Dispatchers.IO) {
                val path = ScopeRepository.exportToDownloads(applicationContext, "nexusscope-${activeExportSlug()}-${System.currentTimeMillis()}.md", "text/markdown", ScopeRepository.buildMarkdownReport(activeExportPkg()))
                withContext(Dispatchers.Main) { toast(if (path != null) "MD guardado en $path" else "Error exportando MD") }
            }
        }

        view.findViewById<View>(R.id.btnDetailBack).setOnClickListener {
            detailOverlay?.visibility = View.GONE
            ivDetailPreview?.visibility = View.GONE
            wvMediaPreview?.loadUrl("about:blank")
            wvMediaPreview?.visibility = View.GONE
            detailPlaygroundEntry = null
        }
        btnDetailPrimary?.setOnClickListener {
            if (detailCopyPayload.isNotEmpty()) { copyToClipboard("NexusScope", detailCopyPayload); toast("Copiado al portapapeles") }
        }
        btnDetailSecondary?.setOnClickListener { detailSecondaryAction?.invoke() }
        btnDetailTertiary?.setOnClickListener { detailTertiaryAction?.invoke() }
        btnDetailPlayground?.setOnClickListener {
            detailPlaygroundEntry?.let { entry -> detailOverlay?.visibility = View.GONE; loadIntoPlayground(entry) }
        }

        etFilter?.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) { filterQuery = s?.toString()?.trim() ?: ""; refreshTabsAndContent() }
            override fun afterTextChanged(s: Editable?) {}
        })
        cbThisAppOnly?.setOnCheckedChangeListener { _, isChecked -> thisAppOnly = isChecked; updateFabBadge(); refreshStats(); refreshTabsAndContent() }
        cbLiveOnly?.setOnCheckedChangeListener { _, isChecked -> liveOnly = isChecked; refreshTabsAndContent() }
        cbHideNoise?.setOnCheckedChangeListener { _, isChecked -> hideNoise = isChecked; refreshTabsAndContent() }

        val metrics = resources.displayMetrics
        val panelHeight = (metrics.heightPixels * 0.75f).toInt()
        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT,
            panelHeight,
            overlayType(),
            WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or WindowManager.LayoutParams.FLAG_WATCH_OUTSIDE_TOUCH,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.BOTTOM
            softInputMode = WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE
        }

        panelView = view
        panelParams = params
    }

    private fun openAppPickerModal() {
        appPickerOverlay?.visibility = View.VISIBLE
        appPickerOverlay?.let { UiEffects.animatePanelReveal(it) }
        if (pickerAppsCache.isEmpty()) {
            serviceScope.launch(Dispatchers.IO) {
                val pm = packageManager
                val pkgs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0))
                else { @Suppress("DEPRECATION") pm.getInstalledPackages(0) }
                val list = pkgs.mapNotNull { pi ->
                    val ai = pi.applicationInfo ?: return@mapNotNull null
                    if (pi.packageName == packageName) return@mapNotNull null
                    val isSys = DeviceFilter.isDeviceOrSystemPackage(pi.packageName, ai)
                    InstalledAppInfo(pi.packageName, pm.getApplicationLabel(ai)?.toString()?.ifBlank { pi.packageName } ?: pi.packageName, pi.versionName ?: "1.0", ai.publicSourceDir ?: ai.sourceDir ?: "", isSys, try { pm.getApplicationIcon(ai) } catch (_: Exception) { null })
                }.sortedWith(compareBy<InstalledAppInfo> { it.isSystem }.thenBy { it.appName.lowercase() })
                withContext(Dispatchers.Main) {
                    pickerAppsCache = list
                    filterPickerList(etPickerSearch?.text?.toString().orEmpty())
                }
            }
        } else {
            filterPickerList(etPickerSearch?.text?.toString().orEmpty())
        }
    }

    private fun filterPickerList(query: String) {
        val q = query.trim().lowercase()
        val onlyUser = ScopeRepository.onlyUserApps.get()
        val filtered = pickerAppsCache.filter { app ->
            if (onlyUser && app.isSystem && q.isEmpty()) return@filter false
            q.isEmpty() || app.appName.lowercase().contains(q) || app.packageName.lowercase().contains(q)
        }
        pickerAdapter.submit(filtered)
    }

    private fun togglePanel() { if (panelVisible) hidePanel() else showPanel() }

    private fun showPanel() {
        val pv = panelView ?: return
        val pp = panelParams ?: return
        if (!panelVisible) {
            try {
                hideEspHud()
                windowManager.addView(pv, pp)
                panelVisible = true
                ScopeRepository.overlayPanelOpen.set(true)
                UiEffects.animatePanelReveal(pv)
                updateVpnChip(ScopeRepository.vpnRunning.get())
                triggerInstantUnderlyingCapture()
                refreshStats()
                refreshTabsAndContent()
            } catch (_: Exception) {}
        } else {
            triggerInstantUnderlyingCapture()
            refreshStats()
            refreshTabsAndContent()
        }
    }

    private fun triggerInstantUnderlyingCapture() {
        NexusScreenObserverService.activeInstance?.forceInspectUnderlyingApp()
        serviceScope.launch(Dispatchers.IO) {
            val fgPkg = queryForegroundPackageSmart()
            if (!fgPkg.isNullOrBlank() && fgPkg != packageName) {
                val allowed = DeviceFilter.isUserTargetApp(applicationContext, fgPkg, allowSystem = !ScopeRepository.onlyUserApps.get())
                if (allowed) {
                    val label = try {
                        val ai = packageManager.getApplicationInfo(fgPkg, 0)
                        packageManager.getApplicationLabel(ai)?.toString()?.ifBlank { fgPkg } ?: fgPkg
                    } catch (_: Exception) { fgPkg }
                    if (ScopeRepository.activeForegroundPackage.value != fgPkg) {
                        ScopeRepository.setActiveForegroundApp(fgPkg, label)
                    }
                    if (ScopeRepository.autoScanApps.get() && !ScopeRepository.isAlreadyScanned(fgPkg)) {
                        ApkExtractor.scanInstalledPackage(applicationContext, fgPkg, forceRescan = false)
                        withContext(Dispatchers.Main) {
                            if (panelVisible) {
                                refreshStats()
                                refreshTabsAndContent()
                            }
                        }
                    }
                }
            }
        }
    }

    private fun hidePanel() {
        val pv = panelView ?: return
        if (panelVisible) {
            try { windowManager.removeView(pv) } catch (_: Exception) {}
            panelVisible = false
            ScopeRepository.overlayPanelOpen.set(false)
            detailOverlay?.visibility = View.GONE
            appPickerOverlay?.visibility = View.GONE
            wvMediaPreview?.loadUrl("about:blank")
            if (ScopeRepository.espEnabled.get()) showEspHud()
        }
    }

    private fun removeViews() {
        hidePanel()
        hideEspHud()
        espHudView = null
        fabView?.let { try { windowManager.removeView(it) } catch (_: Exception) {} }
        fabView = null
        panelView = null
    }

    private fun startDataObservers() {
        collectorJob?.cancel()
        collectorJob = serviceScope.launch {
            launch {
                ScopeRepository.entries.collectLatest { list ->
                    currentEntries = list
                    updateFabBadge()
                    refreshEspHud()
                    if (panelVisible && activeTab != "play" && activeTab != "json" && activeTab != "decoder") {
                        schedulePanelRefresh()
                    }
                }
            }
            launch {
                ScopeRepository.recognizedApps.collectLatest {
                    if (panelVisible && activeTab == "apps") schedulePanelRefresh()
                }
            }
            launch {
                ScopeRepository.cryptoSslFindings.collectLatest {
                    if (panelVisible && activeTab == "crypto") schedulePanelRefresh()
                }
            }
            launch {
                ScopeRepository.clientKeystores.collectLatest {
                    if (panelVisible && (activeTab == "env" || activeTab == "crypto")) schedulePanelRefresh()
                }
            }
            launch {
                ScopeRepository.realCredentials.collectLatest {
                    if (panelVisible && (activeTab == "realkeys" || activeTab == "env")) schedulePanelRefresh()
                }
            }
            launch {
                ScopeRepository.externalOsint.collectLatest {
                    if (panelVisible && activeTab == "osint") schedulePanelRefresh()
                }
            }
            launch {
                ScopeRepository.hiddenWebFindings.collectLatest {
                    refreshEspHud()
                    if (panelVisible && activeTab == "osint") schedulePanelRefresh()
                }
            }
            launch {
                ScopeRepository.espFeed.collectLatest {
                    refreshEspHud()
                }
            }
            launch {
                ScopeRepository.summaries.collectLatest { list ->
                    currentSummaries = list
                    if (panelVisible && activeTab != "play") {
                        refreshStats()
                        if (activeTab == "apps" || activeTab == "creator") refreshTabsAndContent()
                    }
                }
            }
            launch {
                ScopeRepository.media.collectLatest { list ->
                    currentMedia = list
                    updateFabBadge()
                    if (panelVisible && (activeTab == "media" || activeTab == "res")) schedulePanelRefresh()
                }
            }
            launch {
                ScopeRepository.cookies.collectLatest {
                    updateFabBadge()
                    if (panelVisible && (activeTab == "cookie" || activeTab == "tokens" || activeTab == "ids")) schedulePanelRefresh()
                }
            }
            launch {
                ScopeRepository.activeForegroundPackage.collectLatest {
                    updateFabBadge()
                    if (panelVisible && thisAppOnly) {
                        refreshStats()
                        refreshTabsAndContent()
                    }
                }
            }
            launch {
                ScopeRepository.activeForegroundLabel.collectLatest { label ->
                    tvActiveTarget?.text = "📍 ${label.take(16)}"
                    refreshEspHud()
                }
            }
            launch {
                ScopeRepository.vpnRunningFlow.collectLatest { running ->
                    updateVpnChip(running)
                    refreshEspHud()
                }
            }
            launch {
                ScopeRepository.screenCaptures.collectLatest {
                    updateFabBadge()
                    if (panelVisible && activeTab == "screen") schedulePanelRefresh()
                }
            }
        }
    }

    private fun schedulePanelRefresh() {
        val now = System.currentTimeMillis()
        if (now - lastPanelRefreshAt >= 650L) {
            lastPanelRefreshAt = now
            try {
                refreshStats()
                refreshTabsAndContent()
            } catch (_: Throwable) {}
            return
        }
        if (panelRefreshJob?.isActive == true) return
        panelRefreshJob = serviceScope.launch {
            delay(650L)
            lastPanelRefreshAt = System.currentTimeMillis()
            if (panelVisible && activeTab != "play" && activeTab != "json" && activeTab != "decoder") {
                try {
                    refreshStats()
                    refreshTabsAndContent()
                } catch (_: Throwable) {}
            }
        }
    }

    private fun updateVpnChip(running: Boolean) {
        btnPanelVpn?.text = if (running) "VPN ON" else "VPN OFF"
        btnPanelVpn?.setBackgroundResource(if (running) R.drawable.bg_button_mail else R.drawable.bg_button_warn)
        btnPanelVpn?.setTextColor(Color.parseColor(if (running) "#041926" else "#FFFFFF"))
    }

    private fun updateFabBadge() {
        val entriesCnt = if (thisAppOnly) currentEntries.count { matchesActiveApp(it.packageName) } else currentEntries.size
        val mediaCnt = if (thisAppOnly) currentMedia.count { matchesActiveApp(it.packageName) } else currentMedia.size
        val screenCnt = if (thisAppOnly) ScopeRepository.screenCaptures.value.count { matchesActiveApp(it.packageName) } else ScopeRepository.screenCaptures.value.size
        val total = entriesCnt + mediaCnt + screenCnt
        tvFabBadge?.text = if (total > 999) "999+" else total.toString()
    }

    private fun startForegroundAppWatcher() {
        watcherJob?.cancel()
        watcherJob = serviceScope.launch(Dispatchers.IO) {
            var lastSeenPkg = ""
            val powerMgr = getSystemService(Context.POWER_SERVICE) as? PowerManager
            while (isActive) {
                val screenOn = try { powerMgr?.isInteractive != false } catch (_: Throwable) { true }
                if (!screenOn) {
                    delay(12_000L)
                    continue
                }
                try {
                    val fgPkg = queryForegroundPackageSmart()
                    if (!fgPkg.isNullOrBlank() && fgPkg != packageName && fgPkg != lastSeenPkg) {
                        val allowed = DeviceFilter.isUserTargetApp(applicationContext, fgPkg, allowSystem = !ScopeRepository.onlyUserApps.get())
                        if (allowed) {
                            val prevPkg = lastSeenPkg
                            lastSeenPkg = fgPkg
                            if (prevPkg.isNotBlank() && prevPkg != fgPkg) {
                                SavedSessionsStore.savePackageSnapshot(applicationContext, prevPkg)
                                ScopeRepository.refreshSavedApksIndex(applicationContext)
                            }
                            val label = try {
                                val ai = packageManager.getApplicationInfo(fgPkg, 0)
                                packageManager.getApplicationLabel(ai)?.toString() ?: fgPkg
                            } catch (_: Exception) { fgPkg }
                            ScopeRepository.setActiveForegroundApp(fgPkg, label)
                            if (ScopeRepository.autoScanApps.get() && !ScopeRepository.isPaused.get()) {
                                ApkExtractor.scanInstalledPackage(applicationContext, fgPkg, forceRescan = false)
                            }
                        }
                    }
                } catch (_: Exception) {}
                delay(3800L)
            }
        }
    }

    private fun queryForegroundPackageSmart(): String? {
        val usm = getSystemService(Context.USAGE_STATS_SERVICE) as? UsageStatsManager ?: return null
        val end = System.currentTimeMillis()
        val events = usm.queryEvents(end - 300_000L, end)
        var lastPkg: String? = null
        if (events != null) {
            val event = UsageEvents.Event()
            while (events.hasNextEvent()) {
                events.getNextEvent(event)
                if (event.eventType == UsageEvents.Event.ACTIVITY_RESUMED || event.eventType == UsageEvents.Event.MOVE_TO_FOREGROUND) {
                    val p = event.packageName
                    if (!p.isNullOrBlank() && p != packageName && !p.startsWith("com.android.systemui") && !p.contains("launcher")) lastPkg = p
                }
            }
        }
        if (!lastPkg.isNullOrBlank()) return lastPkg
        val stats = usm.queryUsageStats(UsageStatsManager.INTERVAL_BEST, end - 3_600_000L, end)
        return stats?.filter {
            it.packageName != packageName && !DeviceFilter.isDeviceOrSystemPackage(it.packageName, null)
        }?.maxByOrNull {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) maxOf(it.lastTimeVisible, it.lastTimeUsed) else it.lastTimeUsed
        }?.packageName
    }

    private fun refreshStats() {
        val container = llStatsBar ?: return
        container.removeAllViews()
        val pkgF = if (thisAppOnly) ScopeRepository.activeForegroundPackage.value.takeIf { it.isNotBlank() } else null
        val scopedEntries = if (pkgF == null) currentEntries else currentEntries.filter { it.packageName.equals(pkgF, true) }
        val apis = scopedEntries.count { "API" in it.tags && "NOISE" !in it.tags }
        val liveCnt = scopedEntries.count { "LIVE" in it.tags }
        val headers = ScopeRepository.headers.value.count { matchesActiveApp(it.packageName) }
        val tokens = ScopeRepository.collectAllTokens(pkgF).size
        val secrets = scopedEntries.count { "SECRET" in it.tags }
        val mediaCnt = currentMedia.count { matchesActiveApp(it.packageName) }
        val screenCnt = ScopeRepository.screenCaptures.value.count { matchesActiveApp(it.packageName) }
        val searchCnt = ScopeRepository.searchQueries.value.count { matchesActiveApp(it.packageName) }

        val stats = listOf(
            "${scopedEntries.size} reqs" to "#F4F8FF",
            "$liveCnt live" to "#3EE89A",
            "$apis APIs" to "#4CC2FF",
            "$screenCnt ui" to "#22D3EE",
            "$mediaCnt media" to "#F472B6",
            "$headers hdrs" to "#60A5FA",
            "$tokens tok" to "#3EE89A",
            "$searchCnt srch" to "#A78BFA",
            "$secrets keys" to "#FF5E7E"
        )
        val density = resources.displayMetrics.density
        for ((text, colorHex) in stats) {
            val tv = TextView(this).apply {
                this.text = text
                textSize = 10.5f
                setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
                setTextColor(Color.parseColor(colorHex))
                setBackgroundResource(R.drawable.bg_stat)
                setPadding((8 * density).toInt(), (4 * density).toInt(), (8 * density).toInt(), (4 * density).toInt())
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginEnd = (5 * density).toInt() }
            }
            container.addView(tv)
        }
    }

    private fun matchesActiveApp(pkg: String): Boolean {
        if (!thisAppOnly) return true
        val active = ScopeRepository.activeForegroundPackage.value
        if (active.isBlank()) return true
        return pkg.equals(active, true)
    }

    private fun entryPassesGlobalFilters(e: CaptureEntry): Boolean {
        if (!matchesActiveApp(e.packageName)) return false
        if (liveOnly && "LIVE" !in e.tags) return false
        if (hideNoise && "NOISE" in e.tags && "SECRET" !in e.tags) return false
        return true
    }

    private fun countForTab(tabId: String): Int {
        return when (tabId) {
            "all" -> currentEntries.count { entryPassesGlobalFilters(it) }
            "api" -> currentEntries.count { entryPassesGlobalFilters(it) && "API" in it.tags && "NOISE" !in it.tags }
            "realkeys" -> ScopeRepository.realCredentials.value.count { matchesActiveApp(it.packageName) }
            "env" -> ScopeRepository.clientKeystores.value.count { matchesActiveApp(it.packageName) } + 1
            "crypto" -> ScopeRepository.cryptoSslFindings.value.count { matchesActiveApp(it.packageName) }
            "screen" -> ScopeRepository.screenCaptures.value.count { matchesActiveApp(it.packageName) }
            "uploads" -> ScopeRepository.uploads.value.count { matchesActiveApp(it.packageName) }
            "sigs" -> ScopeRepository.signatures.value.count { matchesActiveApp(it.packageName) }
            "decoded" -> ScopeRepository.decodedStrings.value.count { matchesActiveApp(it.packageName) }
            "media" -> currentMedia.count { matchesActiveApp(it.packageName) && (!mediaRealOnly || DeepMediaEngine.isRealExternalMedia(it)) && (!liveOnly || it.sourceKind == "LIVE_BIN" || it.sourceKind == "URL") }
            "headers" -> ScopeRepository.headers.value.count { matchesActiveApp(it.packageName) }
            "search" -> ScopeRepository.searchQueries.value.count { matchesActiveApp(it.packageName) }
            "tokens" -> ScopeRepository.collectAllTokens().count { it.packageName.isBlank() || matchesActiveApp(it.packageName) }
            "cookie" -> ScopeRepository.cookies.value.size
            "ids" -> ScopeRepository.sessionIds.value.count { matchesActiveApp(it.packageName) }
            "store" -> ScopeRepository.storage.value.size
            "secret" -> currentEntries.count { entryPassesGlobalFilters(it) && "SECRET" in it.tags }
            "pii" -> currentEntries.count { entryPassesGlobalFilters(it) && "PII" in it.tags }
            "creator" -> ScopeRepository.creators.value.size
            "design" -> ScopeRepository.designAssets.value.count { matchesActiveApp(it.packageName) }
            "source" -> ScopeRepository.sourceFiles.value.count { matchesActiveApp(it.packageName) }
            "res" -> currentEntries.count { entryPassesGlobalFilters(it) && ("SECRET" in it.tags || "TUNNEL" in it.tags || "CAPTCHA" in it.tags || "ANTIBOT" in it.tags) }
            "cdn" -> currentEntries.count { entryPassesGlobalFilters(it) && "CDN" in it.tags }
            "tunnel" -> currentEntries.count { entryPassesGlobalFilters(it) && "TUNNEL" in it.tags }
            "download" -> currentEntries.count { entryPassesGlobalFilters(it) && "DOWNLOAD" in it.tags }
            "ws" -> currentEntries.count { entryPassesGlobalFilters(it) && "WS" in it.tags }
            "antibot" -> currentEntries.count { entryPassesGlobalFilters(it) && "ANTIBOT" in it.tags }
            "captcha" -> currentEntries.count { entryPassesGlobalFilters(it) && "CAPTCHA" in it.tags }
            "security" -> ScopeRepository.securityAudits.value.count { matchesActiveApp(it.packageName) }
            "cors" -> ScopeRepository.corsFindings.value.size
            "ssrf" -> ScopeRepository.ssrfFindings.value.size
            "atlas" -> ScopeRepository.atlasItems.value.count { matchesActiveApp(it.packageName) }
            "osint" -> ScopeRepository.externalOsint.value.count { matchesActiveApp(it.packageName) } + ScopeRepository.hiddenWebFindings.value.count { matchesActiveApp(it.packageName) }
            "apps" -> maxOf(ScopeRepository.recognizedApps.value.size, currentSummaries.size)
            else -> 0
        }
    }

    private fun refreshTabsAndContent() {
        val tabsBar = llTabsBar ?: return
        tabsBar.removeAllViews()
        val density = resources.displayMetrics.density
        for ((id, label) in tabDefs) {
            val cnt = countForTab(id)
            val active = id == activeTab
            val textLabel = if (id in setOf("play", "device", "json", "decoder")) label else "$label $cnt"
            val tv = TextView(this).apply {
                text = textLabel
                textSize = 11f
                setTypeface(null, if (active) Typeface.BOLD else Typeface.NORMAL)
                setTextColor(if (active) Color.parseColor("#FFFFFF") else Color.parseColor("#C2D1EE"))
                setBackgroundResource(if (active) R.drawable.bg_chip_active else R.drawable.bg_button_surface)
                setPadding((10 * density).toInt(), (5 * density).toInt(), (10 * density).toInt(), (5 * density).toInt())
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginEnd = (5 * density).toInt() }
                setOnClickListener { activeTab = id; refreshTabsAndContent() }
            }
            UiEffects.attachSpringClick(tv)
            tabsBar.addView(tv)
        }

        if (activeTab == "play") {
            llFilterToolbar?.visibility = View.GONE
            rvList?.visibility = View.GONE
            mediaTabContainer?.visibility = View.GONE
            decoderContainer?.visibility = View.GONE
            jsonViewerContainer?.visibility = View.GONE
            emptyStateContainer?.visibility = View.GONE
            playgroundContainer?.visibility = View.VISIBLE
            refreshPlaygroundTokenChips()
            return
        }

        if (activeTab == "decoder") {
            llFilterToolbar?.visibility = View.GONE
            rvList?.visibility = View.GONE
            mediaTabContainer?.visibility = View.GONE
            jsonViewerContainer?.visibility = View.GONE
            playgroundContainer?.visibility = View.GONE
            emptyStateContainer?.visibility = View.GONE
            decoderContainer?.visibility = View.VISIBLE
            return
        }

        if (activeTab == "json") {
            llFilterToolbar?.visibility = View.GONE
            rvList?.visibility = View.GONE
            mediaTabContainer?.visibility = View.GONE
            decoderContainer?.visibility = View.GONE
            playgroundContainer?.visibility = View.GONE
            emptyStateContainer?.visibility = View.GONE
            jsonViewerContainer?.visibility = View.VISIBLE
            tvJsonViewerText?.text = "Generando JSON completo estilo NexusScope Pro..."
            serviceScope.launch(Dispatchers.IO) {
                val pkgF = if (thisAppOnly) ScopeRepository.activeForegroundPackage.value.takeIf { it.isNotBlank() } else null
                val jsonText = ScopeRepository.buildJsonReport(pkgF)
                withContext(Dispatchers.Main) {
                    tvJsonViewerText?.text = if (jsonText.length > 45000) {
                        jsonText.take(45000) + "\n\n... [Mostrando primeros 45 KB · Usa 'Copiar JSON Completo' o 'Guardar .JSON' para los ${jsonText.length} bytes completos]"
                    } else jsonText
                }
            }
            return
        }

        llFilterToolbar?.visibility = View.VISIBLE
        playgroundContainer?.visibility = View.GONE
        decoderContainer?.visibility = View.GONE
        jsonViewerContainer?.visibility = View.GONE
        val q = filterQuery.lowercase()

        if (activeTab == "media") {
            rvList?.visibility = View.GONE
            val filteredMedia = currentMedia.asReversed().filter {
                if (!matchesActiveApp(it.packageName)) return@filter false
                if (mediaRealOnly && !DeepMediaEngine.isRealExternalMedia(it)) return@filter false
                if (liveOnly && it.sourceKind != "LIVE_BIN" && it.sourceKind != "URL") return@filter false
                q.isEmpty() || it.label.lowercase().contains(q) || it.appName.lowercase().contains(q) ||
                    it.mediaType.lowercase().contains(q) || it.formatExt.lowercase().contains(q) ||
                    it.urlOrEntryPath.lowercase().contains(q) || it.contextTitle.lowercase().contains(q) ||
                    it.cdnProvider.lowercase().contains(q)
            }.sortedBy { m ->
                when {
                    m.sourceKind == "LIVE_BIN" -> 0
                    m.sourceKind == "URL" && m.isLiveReal && !m.id.startsWith("playshot|") -> 1
                    m.sourceKind == "URL" && m.isLiveReal -> 2
                    m.sourceKind == "URL" -> 3
                    m.sourceKind == "BASE64" -> 4
                    m.sourceKind == "SVG_INLINE" -> 5
                    else -> 6
                }
            }.take(320)
            lastFilteredMedia = filteredMedia
            val realCnt = filteredMedia.count { DeepMediaEngine.isRealExternalMedia(it) }
            tvMediaSummary?.text = "${filteredMedia.size} media ($realCnt reales)"
            mediaGridAdapter.submit(filteredMedia)
            mediaTabContainer?.visibility = View.VISIBLE
            rvImagesGrid?.visibility = if (filteredMedia.isEmpty()) View.GONE else View.VISIBLE
            emptyStateContainer?.visibility = if (filteredMedia.isEmpty()) View.VISIBLE else View.GONE
            val hasHiddenMedia = (liveOnly || thisAppOnly || mediaRealOnly || filterQuery.isNotEmpty()) && currentMedia.isNotEmpty()
            btnEmptyResetFilters?.visibility = if (filteredMedia.isEmpty() && hasHiddenMedia) View.VISIBLE else View.GONE
            if (filteredMedia.isEmpty()) updateEmptyDiagnostics(hasHiddenMedia)
            return
        }

        mediaTabContainer?.visibility = View.GONE
        val rows = buildRowsForTab(activeTab, q)
        listAdapter.submit(rows)
        rvList?.visibility = if (rows.isEmpty()) View.GONE else View.VISIBLE
        emptyStateContainer?.visibility = if (rows.isEmpty()) View.VISIBLE else View.GONE
        val hasHiddenData = (liveOnly || thisAppOnly || hideNoise || filterQuery.isNotEmpty()) && currentEntries.isNotEmpty()
        btnEmptyResetFilters?.visibility = if (rows.isEmpty() && hasHiddenData) View.VISIBLE else View.GONE
        if (rows.isEmpty()) {
            updateEmptyDiagnostics(hasHiddenData)
        }
    }

    private fun updateEmptyDiagnostics(hasHiddenData: Boolean) {
        val vpnOn = ScopeRepository.vpnRunning.get()
        val screenOn = ScopeRepository.screenObserverRunning.get()
        val activeApp = ScopeRepository.activeForegroundLabel.value
        val activePkg = ScopeRepository.activeForegroundPackage.value

        val msg = when {
            hasHiddenData -> "Hay datos capturados ocultos por tus filtros activos (App / Live / búsqueda). Toca 'MOSTRAR TODO'."
            !screenOn && !vpnOn -> "Sensores en vivo apagados (VPN: OFF · Pantalla: OFF).\nActiva 'Pantalla' en Accesibilidad y 'VPN MITM' en el inicio para detectar automáticamente el APK que estás usando."
            !screenOn -> "VPN activa, pero falta activar 'Pantalla' (Accesibilidad) para detectar automáticamente búsquedas y el cambio de APK al instante."
            activePkg.isNotBlank() -> "Detectado: $activeApp ($activePkg)\nExtrayendo datos en segundo plano… navega o busca dentro de la app."
            else -> "Entra a cualquier APK (ej. Sticker.ly) y navega o busca algo.\nNexusScope detectará la app automáticamente."
        }
        tvEmptyState?.text = msg
        btnEmptyStartVpn?.visibility = if (!vpnOn) View.VISIBLE else View.GONE
        btnEmptyEnableSensors?.visibility = if (!screenOn) View.VISIBLE else View.GONE
    }

    private fun buildRowsForTab(tabId: String, q: String): List<DisplayRow> {
        fun hit(vararg fields: String): Boolean = q.isEmpty() || fields.any { it.lowercase().contains(q) }

        return when (tabId) {
            "realkeys" -> ScopeRepository.realCredentials.value.sortedByDescending { it.confidence }.filter {
                matchesActiveApp(it.packageName) && hit(it.provider, it.name, it.value, it.whereFound, it.sourceFile, it.appName)
            }.take(240).map { rc ->
                val col = when {
                    rc.severity == "critical" -> "#FF5E7E"
                    rc.category == "API_KEY" -> "#FBBF24"
                    rc.category == "TOKEN" -> "#34D399"
                    else -> "#38BDF8"
                }
                val badge = "${rc.confidence}%"
                DisplayRow(rc.category.take(6), col, rc.appName, "${rc.provider} · ${rc.whereFound}", badge, styledFullReveal("${rc.name} = ", rc.value.take(220), col), rc)
            }
            "env" -> {
                val pkgF = if (thisAppOnly) ScopeRepository.activeForegroundPackage.value.takeIf { it.isNotBlank() } else null
                val bundle = ScopeRepository.buildAppEnvBundle(pkgF)
                val out = ArrayList<DisplayRow>()
                out.add(
                    DisplayRow(
                        "ENV",
                        "#FBBF24",
                        bundle.appName,
                        "Node.js / .env (${bundle.envPrefix}_*)",
                        if (bundle.pfxPass.isNotBlank()) "PFX+PASS" else "COPIAR",
                        styledFullReveal("apiPath / authToken / pfxPath / pfxPass\n", bundle.jsObjectSnippet, "#34D399"),
                        bundle
                    )
                )
                ScopeRepository.clientKeystores.value.asReversed().filter {
                    matchesActiveApp(it.packageName) && hit(it.entryPath, it.fileName, it.format, it.verifiedPassword.orEmpty(), it.certSubject, it.appName)
                }.forEach { ks ->
                    val unlocked = ks.verifiedPassword != null
                    val col = if (ks.privateKeyUnlocked) "#34D399" else if (unlocked) "#FBBF24" else "#FB7185"
                    val tag = when {
                        ks.privateKeyUnlocked -> "✓ KEY UNLOCKED"
                        unlocked -> "✓ STORE OPEN"
                        else -> ks.format
                    }
                    val info = if (unlocked) {
                        "PFX_PATH: ${ks.exportedPath.ifBlank { ks.entryPath }}\nPFX_PASS: ${ks.verifiedPassword} (${ks.crackSource})\nSubject: ${ks.certSubject.take(70)}"
                    } else {
                        "PFX_PATH: ${ks.exportedPath.ifBlank { ks.entryPath }}\n${ks.crackSource} · Top: ${ks.candidatePasswords.take(4).joinToString(", ")}"
                    }
                    out.add(DisplayRow(ks.format.take(6), col, ks.appName, "${ks.sizeBytes / 1024} KB · ${ks.fileName}", tag, styledFullReveal("${ks.fileName}\n", info, col), ks))
                }
                ScopeRepository.firstPartyEndpoints.value.asReversed().filter {
                    matchesActiveApp(it.packageName) && hit(it.host, it.path, it.fullUrl, it.className, it.appName)
                }.take(40).forEach { ep ->
                    out.add(DisplayRow("1P-API", "#34D399", ep.appName, "${ep.method} · ${ep.className.substringAfterLast('.')}", ep.host.take(18), styledFullReveal("${ep.fullUrl}\n", "Keys: ${ep.bodyKeys.take(6).joinToString(", ")}", "#34D399"), ep))
                }
                ScopeRepository.mtlsMethodTraces.value.asReversed().filter {
                    matchesActiveApp(it.packageName) && hit(it.className, it.methodName, it.referencedStrings.joinToString(" "), it.appName)
                }.take(30).forEach { tr ->
                    out.add(DisplayRow("mTLS", "#38BDF8", tr.appName, "${tr.className.substringAfterLast('.')}.${tr.methodName}", tr.sourceDex.substringAfterLast('/'), styledFullReveal("Strings en método (${tr.referencedStrings.size}):\n", tr.referencedStrings.take(6).joinToString(" | "), "#38BDF8"), tr))
                }
                ScopeRepository.dexConstants.value.asReversed().filter {
                    matchesActiveApp(it.packageName) && hit(it.className, it.fieldName, it.value, it.appName)
                }.take(40).forEach { dc ->
                    out.add(DisplayRow("CONST", "#C084FC", dc.appName, dc.className.substringAfterLast('.'), dc.sourceDex, styledFullReveal("${dc.fieldName} = ", dc.value.take(180), "#C084FC"), dc))
                }
                out
            }
            "crypto" -> ScopeRepository.cryptoSslFindings.value.asReversed().filter {
                matchesActiveApp(it.packageName) && hit(it.title, it.category, it.hostOrSource, it.ja3Hash, it.cipherSummary, it.certSha256Pin, it.detail)
            }.take(260).map { c ->
                val col = when (c.category) {
                    "LIVE-CERT" -> "#3EE89A"
                    "LIVE-TLS" -> "#4CC2FF"
                    "SSL-PIN" -> "#FF5E7E"
                    "CRYPTO" -> "#FFD166"
                    else -> "#A78BFA"
                }
                val sub = when {
                    c.ja3Hash.isNotBlank() -> "JA3: ${c.ja3Hash}\n${c.cipherSummary}"
                    c.certSha256Pin.isNotBlank() -> "PIN: ${c.certSha256Pin}\n${c.cipherSummary}"
                    else -> c.detail.take(180)
                }
                DisplayRow(c.category.take(6), col, c.appName, c.hostOrSource.take(26), c.tlsVersion.ifBlank { c.category }, styledFullReveal("${c.title}\n", sub, col), c)
            }
            "screen" -> ScopeRepository.screenCaptures.value.asReversed().filter { matchesActiveApp(it.packageName) && hit(it.text, it.viewId, it.eventKind, it.appName) }.take(260).map { sc ->
                val col = when (sc.eventKind) { "INPUT/SEARCH", "SEARCH_BAR" -> "#3EE89A"; "TAP" -> "#F472B6"; else -> "#22D3EE" }
                DisplayRow(sc.eventKind.take(5), col, sc.appName, sc.viewId.take(24), sc.className.take(12), styledFullReveal("[${sc.eventKind}] ", sc.text, col), sc)
            }
            "uploads" -> ScopeRepository.uploads.value.asReversed().filter { matchesActiveApp(it.packageName) && hit(it.url, it.appName, it.fileFields.joinToString(" ")) }.map { u ->
                DisplayRow("UPL", "#F472B6", u.appName, u.source, "${u.fileFields.size} files", styledFullReveal("${u.method} ${u.url}\n", "Files: ${u.fileFields.joinToString(", ")}", "#F472B6"), u)
            }
            "sigs" -> ScopeRepository.signatures.value.asReversed().filter { matchesActiveApp(it.packageName) && hit(it.name, it.sample, it.url, it.appName) }.map { s ->
                DisplayRow("SIG", "#FFD166", s.appName, "${s.kind}:${s.name}", s.method, styledFullReveal("${s.name} = ", "${s.sample}\n${s.url}", "#FFD166"), s)
            }
            "decoded" -> ScopeRepository.decodedStrings.value.asReversed().filter { matchesActiveApp(it.packageName) && hit(it.decodedValue, it.method, it.source, it.appName) }.map { d ->
                DisplayRow("DEC", "#3EE89A", d.appName, "${d.method} · ${d.source}", "DECODED", styledFullReveal("[${d.method}] ", d.decodedValue.take(220), "#3EE89A"), d)
            }
            "headers" -> ScopeRepository.headers.value.asReversed().filter { matchesActiveApp(it.packageName) && hit(it.name, it.value, it.appName, it.source) }.take(260).map { h ->
                DisplayRow("HDR", "#22D3EE", h.appName, h.source, h.name.take(14), styledFullReveal("'${h.name}': ", "'${h.value}'", "#22D3EE"), h)
            }
            "search" -> ScopeRepository.searchQueries.value.asReversed().filter { matchesActiveApp(it.packageName) && hit(it.paramName, it.value, it.url, it.appName) }.map { sq ->
                DisplayRow("SRCH", "#A78BFA", sq.appName, "${sq.method} · ${sq.paramName}", "SEARCH", styledFullReveal("${sq.paramName}=${sq.value}\n", sq.url, "#A78BFA"), sq)
            }
            "tokens" -> ScopeRepository.collectAllTokens(if (thisAppOnly) ScopeRepository.activeForegroundPackage.value.takeIf { it.isNotBlank() } else null).filter { hit(it.name, it.value, it.type, it.where, it.appName) }.map { t ->
                val color = when { t.type.contains("JWT") -> "#FF5E7E"; t.type.contains("COOKIE", true) -> "#41C8F5"; t.type.contains("Bearer", true) -> "#A78BFA"; else -> "#3EE89A" }
                DisplayRow(if (t.type.contains("JWT")) "JWT" else "TOK", color, t.appName.ifBlank { "Sesión" }, t.where, if (t.expired == true) "EXPIRADO" else t.type.take(18), styledFullReveal("[${t.type}] ${t.name} = ", t.value, color), t)
            }
            "cookie" -> ScopeRepository.cookies.value.asReversed().filter { hit(it.name, it.value, it.domain, it.appName) }.map { c ->
                val color = if (c.isJwt) "#FF5E7E" else if (c.isAuth) "#41C8F5" else "#FFD166"
                val tagStr = buildString { if (c.isHttpOnlyHint) append("HttpOnly "); if (c.isJwt) append("JWT "); if (c.isAuth) append("AUTH") }.trim()
                DisplayRow("CK", color, c.appName, c.domain, tagStr, styledFullReveal("${c.name} = ", c.value, color), c)
            }
            "ids" -> ScopeRepository.sessionIds.value.asReversed().filter { matchesActiveApp(it.packageName) && hit(it.name, it.value, it.appName, it.source, it.kind) }.map { item ->
                val color = if (item.kind.contains("SESSION", true)) "#FF5E7E" else "#FFD166"
                DisplayRow("SID", color, item.appName, item.source, item.kind.take(16), styledFullReveal("[${item.kind}] ${item.name} = ", item.value, color), item)
            }
            "store" -> ScopeRepository.storage.value.asReversed().filter { hit(it.key, it.value, it.type, it.appName) }.map { s ->
                val color = if (s.isJwt) "#FF5E7E" else if (s.isAuth) "#3EE89A" else "#FFD166"
                DisplayRow(if (s.type == "localStorage") "LS" else "SS", color, s.appName, s.type, if (s.isAuth) "AUTH" else "${s.value.length}ch", styledFullReveal("${s.key} = ", s.value, color), s)
            }
            "creator" -> {
                val out = ArrayList<DisplayRow>()
                out.add(DisplayRow("DEV", "#F472B6", "❄ NexusScope Pro v24 RealURL+SSL", "github.com/xrljosedv/NexusScopeAPK", "CREADOR", styledFullReveal("Aplicación creada por ", "José Elber (@xrljosedv)", "#F472B6"), "Aplicación creada por José Elber (@xrljosedv)"))
                ScopeRepository.creators.value.filter { hit(it.appName, it.packageName, it.certOrganization, it.certSubject) }.forEach { c ->
                    out.add(DisplayRow("CERT", "#3EE89A", c.appName, "v${c.versionName} · SDK ${c.targetSdk}", "${c.permissions.size} perms", styledFullReveal("Creador/Org: ", "${c.certOrganization}\n${c.packageName}\nUA: ${c.userAgentTemplate}", "#3EE89A"), c))
                }
                out
            }
            "device" -> {
                val info = DeviceTelemetry.collectSnapshot(applicationContext)
                listOf(
                    DisplayRow("OS", "#3EE89A", "${info.manufacturer} ${info.model}", "Marca: ${info.brand} · ${info.device}", "API ${info.sdkInt}", styledFullReveal("Android ${info.androidVersion} · ", "Patch ${info.securityPatch} · ABI: ${info.abis}", "#3EE89A"), info.defaultUserAgent),
                    DisplayRow("VPN", "#4CC2FF", "Red: ${info.networkType}", "MITM HTTPS :8889 · Dec: ${ScopeRepository.mitmDecryptedCount.get()}", if (ScopeRepository.vpnRunning.get()) "VPN ON" else "VPN OFF", styledFullReveal("IP Local: ${info.localIp} · ", "IP Pública: ${info.publicIp}\nPinned hosts: ${ScopeRepository.getPinnedHosts().size}", "#4CC2FF"), "Local: ${info.localIp} | Publica: ${info.publicIp}"),
                    DisplayRow("BAT", "#FFD166", "Batería ${info.batteryLevel}%", "${info.batteryStatus} (${info.batteryPlugType})", "${info.batteryTempC}°C", styledFullReveal("Nivel: ${info.batteryLevel}% · ", "${info.batteryVoltageMv} mV · ${info.batteryTempC}°C", "#FFD166"), "${info.batteryLevel}% ${info.batteryStatus}"),
                    DisplayRow("HW", "#A78BFA", "CPU ${info.cpuCores} cores", info.screenSpec, info.locale, styledFullReveal("RAM: ${info.ramSummary}\n", "TZ: ${info.timezone}\nUA: ${info.defaultUserAgent}", "#A78BFA"), info.defaultUserAgent)
                )
            }
            "design" -> ScopeRepository.designAssets.value.asReversed().filter { matchesActiveApp(it.packageName) && hit(it.title, it.kind, it.appName, it.content) }.map { d ->
                DisplayRow(d.kind.take(5), "#F472B6", d.appName, d.sourceFile, d.kind, SpannableStringBuilder("${d.title}\n${d.content.take(140)}"), d)
            }
            "source" -> ScopeRepository.sourceFiles.value.filter { matchesActiveApp(it.packageName) && hit(it.entryPath, it.appName, it.group) }.take(250).map { sf ->
                DisplayRow(sf.group.take(5), "#FFD166", sf.appName, "${sf.sizeBytes / 1024} KB", "VER", SpannableStringBuilder(sf.entryPath), sf)
            }
            "security" -> ScopeRepository.securityAudits.value.asReversed().filter { matchesActiveApp(it.packageName) && hit(it.label, it.detail, it.appName, it.target) }.map { s ->
                val color = when (s.severity) { "critical" -> "#FF5E7E"; "high" -> "#FB923C"; else -> "#FFD166" }
                DisplayRow(s.severity.take(4).uppercase(), color, s.appName, s.label, "SEC", SpannableStringBuilder("${s.detail}\n${s.target}"), s)
            }
            "cors" -> ScopeRepository.corsFindings.value.asReversed().filter { hit(it.url, it.acao, it.appName) }.map { c ->
                DisplayRow("CORS", if (c.danger) "#FF5E7E" else "#4CC2FF", c.appName, "ACAO: ${c.acao}", if (c.danger) "PELIGRO" else "*", SpannableStringBuilder(c.url), c)
            }
            "ssrf" -> ScopeRepository.ssrfFindings.value.asReversed().filter { hit(it.url, it.param, it.value, it.appName) }.map { s ->
                DisplayRow("SSRF", "#FF5E7E", s.appName, "${s.param}=${s.value.take(36)}", "REDIR", SpannableStringBuilder(s.url), s)
            }
            "atlas" -> ScopeRepository.atlasItems.value.filter { matchesActiveApp(it.packageName) && hit(it.group, it.name, it.appName, it.detail) }.map { a ->
                DisplayRow("TECH", "#3EE89A", a.appName, a.group, "✓", SpannableStringBuilder("${a.name} — ${a.detail}"), a)
            }
            "osint" -> {
                val out = ArrayList<DisplayRow>()
                ScopeRepository.externalOsint.value.filter { matchesActiveApp(it.packageName) && hit(it.appName, it.packageName, it.playStoreUrl, it.developerName, it.developerWebsite, it.developerEmail, it.discoveredCreatorProfiles.joinToString(" ")) }.forEach { os ->
                    out.add(
                        DisplayRow(
                            "PLAY",
                            "#34D399",
                            os.storeTitle.ifBlank { os.appName },
                            "${os.developerName.ifBlank { os.packageName }} · ★${os.ratingText.ifBlank { "-" }} · ${os.downloadsText}",
                            "${os.screenshotUrls.size} shots",
                            styledFullReveal("Google Play Store · ", "${os.playStoreUrl}\nWeb: ${os.developerWebsite.ifBlank { "-" }}\nEmail: ${os.developerEmail.ifBlank { "-" }}", "#34D399"),
                            os
                        )
                    )
                    os.discoveredCreatorProfiles.forEach { prof ->
                        out.add(DisplayRow("USER", "#F472B6", os.appName, "Perfil Creador Real", "URL", styledFullReveal("Perfil: ", prof, "#F472B6"), prof))
                    }
                    os.discoveredSocialUrls.take(12).forEach { soc ->
                        out.add(DisplayRow("SOC", "#38BDF8", os.appName, "Red Social / Web", "LINK", styledFullReveal("", soc, "#38BDF8"), soc))
                    }
                    if (os.privacyPolicyUrl.isNotBlank()) {
                        out.add(DisplayRow("PRIV", "#FBBF24", os.appName, "Política de Privacidad", "WEB", styledFullReveal("", os.privacyPolicyUrl, "#FBBF24"), os.privacyPolicyUrl))
                    }
                }
                ScopeRepository.hiddenWebFindings.value.asReversed().filter {
                    matchesActiveApp(it.packageName) && hit(it.source, it.category, it.url, it.title, it.detail, it.appName)
                }.take(60).forEach { hw ->
                    val col = if (hw.category.contains("API") || hw.category.contains("OCULTA")) "#34D399" else "#38BDF8"
                    out.add(DisplayRow(hw.category.take(6), col, hw.appName, "${hw.source} · ${hw.title.take(36)}", if (hw.statusCode > 0) hw.statusCode.toString() else "HIDE", styledFullReveal("${hw.category}: ", hw.url, col), hw))
                }
                if (out.isEmpty()) {
                    val activePkg = ScopeRepository.activeForegroundPackage.value
                    val activeLbl = ScopeRepository.activeForegroundLabel.value
                    if (activePkg.isNotBlank()) {
                        serviceScope.launch(Dispatchers.IO) { AppExternalOsintEngine.enrichAppFromPlayStoreAndWeb(activePkg, activeLbl, force = true) }
                    }
                }
                out
            }
            "apps" -> {
                val out = ArrayList<DisplayRow>()
                val seenPkgs = HashSet<String>()
                ScopeRepository.recognizedApps.value.filter { hit(it.appName, it.packageName) }.forEach { ra ->
                    seenPkgs.add(ra.packageName)
                    val col = if (ra.isOnScreen) "#3EE89A" else "#4CC2FF"
                    val badge = if (ra.isOnScreen) "ACTIVA" else "RECON"
                    val statusTag = if (ra.isOnScreen) "📍 EN PANTALLA" else "${ra.liveCount} live"
                    out.add(
                        DisplayRow(
                            badge,
                            col,
                            ra.appName,
                            ra.packageName,
                            statusTag,
                            styledFullReveal(if (ra.isOnScreen) "En foco actual · " else "Toca para enfocar · ", "${ra.totalCount} capturas (${ra.liveCount} en vivo)", col),
                            ra
                        )
                    )
                }
                currentSummaries.filter { it.packageName !in seenPkgs && hit(it.appName, it.packageName) }.forEach { app ->
                    out.add(DisplayRow("APK", "#A78BFA", app.appName, "${app.dexFilesScanned} DEX · v${app.versionName}", "${app.apisCount} API · ${app.mediaCount} MED", SpannableStringBuilder("${app.packageName} (${app.totalFindings} hallazgos)"), app))
                }
                out
            }
            else -> currentEntries.asReversed().filter { e ->
                val tabOk = when (tabId) {
                    "all" -> true
                    "res" -> "SECRET" in e.tags || "TUNNEL" in e.tags || "CAPTCHA" in e.tags || "ANTIBOT" in e.tags || "PII" in e.tags || "MEDIA" in e.tags
                    "api" -> "API" in e.tags && "NOISE" !in e.tags
                    "secret" -> "SECRET" in e.tags
                    "pii" -> "PII" in e.tags
                    "antibot" -> "ANTIBOT" in e.tags
                    "download" -> "DOWNLOAD" in e.tags
                    "tunnel" -> "TUNNEL" in e.tags
                    "ws" -> "WS" in e.tags
                    "cdn" -> "CDN" in e.tags
                    "captcha" -> "CAPTCHA" in e.tags
                    else -> true
                }
                if (!tabOk || !entryPassesGlobalFilters(e)) return@filter false
                hit(e.url, e.packageName, e.appName, e.method, e.sourceFile, e.tags.joinToString(" "))
            }.take(300).map { e ->
                val color = when (e.method) {
                    "POST" -> "#3EE89A"
                    "KEY", "DELETE" -> "#FF5E7E"
                    "TLS", "B64", "DNS" -> "#A78BFA"
                    "PINNED" -> "#FB923C"
                    "DEX", "MFST", "ARSC", "ASSET" -> "#FFD166"
                    else -> "#4CC2FF"
                }
                val statusPrefix = if (e.status > 0) "[HTTP ${e.status}] " else ""
                val bodySpan = if ("SECRET" in e.tags || "TOKEN" in e.tags) {
                    styledFullReveal(statusPrefix, e.url, if ("SECRET" in e.tags) "#FF5E7E" else "#3EE89A")
                } else {
                    SpannableStringBuilder(statusPrefix + e.url)
                }
                DisplayRow(e.method, color, e.appName, e.sourceFile.ifEmpty { e.kind }, e.tags.filter { it != "NOISE" || e.tags.size == 1 }.take(3).joinToString(" "), bodySpan, e)
            }
        }
    }

    private fun styledFullReveal(prefix: String, highlightValue: String, hexColor: String): SpannableStringBuilder {
        val sb = SpannableStringBuilder()
        if (prefix.isNotEmpty()) sb.append(prefix)
        val start = sb.length
        sb.append(highlightValue)
        sb.setSpan(ForegroundColorSpan(Color.parseColor(hexColor)), start, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        sb.setSpan(UnderlineSpan(), start, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        sb.setSpan(StyleSpan(Typeface.BOLD), start, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        return sb
    }

    private fun handleRowClick(row: DisplayRow) {
        when (val p = row.payload) {
            is CaptureEntry -> openEntryDetail(p)
            is TokenFinding -> openTokenDetail(p)
            is CookieItem -> openCookieDetail(p)
            is StorageItem -> openStorageDetail(p)
            is HeaderFinding -> openHeaderDetail(p)
            is ApkCreatorInfo -> openCreatorDetail(p)
            is DesignAssetItem -> openDesignDetail(p)
            is ApkSourceFileItem -> openSourceFileDetail(p)
            is SessionIdFinding -> openSimpleHighlightDetail("[${p.kind}] ${p.name}", p.value, "APP: ${p.appName}\nORIGEN: ${p.source}", "#FF5E7E")
            is SearchQueryFinding -> openSimpleHighlightDetail("SEARCH · ${p.paramName}", p.url, "APP: ${p.appName}\nPARAM: ${p.paramName} = ${p.value}\nMETODO: ${p.method}", "#A78BFA")
            is ScreenUiCapture -> openSimpleHighlightDetail("SCREEN · ${p.eventKind}", p.text, "APP: ${p.appName} (${p.packageName})\nVIEW ID: ${p.viewId}\nCLASE: ${p.className}", "#22D3EE")
            is MultipartUploadFinding -> openSimpleHighlightDetail("UPLOAD · ${p.method}", p.url, "APP: ${p.appName}\nORIGEN: ${p.source}\nARCHIVOS: ${p.fileFields.joinToString(", ")}\nCAMPOS: ${p.textFields}", "#F472B6")
            is SignatureFinding -> openSimpleHighlightDetail("SIG · ${p.name}", p.sample, "APP: ${p.appName}\nTIPO: ${p.kind}\nURL: ${p.url}", "#FFD166")
            is DecodedStringFinding -> openSimpleHighlightDetail("DECODED · ${p.method}", p.decodedValue, "APP: ${p.appName}\nORIGEN: ${p.source}\nENCODED: ${p.encodedPreview}", "#3EE89A")
            is AppEnvBundle -> openEnvBundleDetail(p)
            is ClientKeystoreFinding -> openClientKeystoreDetail(p)
            is HiddenWebFinding -> {
                openSimpleHighlightDetail("${p.category} · ${p.source}", p.url, "APP: ${p.appName}\nORIGEN: ${p.source}\nCATEGORIA: ${p.category}\nHTTP: ${p.statusCode}\nTITULO: ${p.title}\nDETALLE: ${p.detail}", "#38BDF8")
                btnDetailSecondary?.visibility = View.VISIBLE
                btnDetailSecondary?.text = "Abrir Webs"
                detailSecondaryAction = {
                    hidePanel()
                    startActivity(Intent(this, WebInspectorActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK).putExtra(WebInspectorActivity.EXTRA_START_URL, p.url))
                }
            }
            is ExternalOsintInfo -> openSimpleHighlightDetail("OSINT · ${p.storeTitle.ifBlank { p.appName }}", p.playStoreUrl, "PAQUETE: ${p.packageName}\nPLAY STORE: ${p.playStoreUrl}\nDESARROLLADOR: ${p.developerName}\nEMAIL: ${p.developerEmail}\nWEB OFICIAL: ${p.developerWebsite}\nPRIVACIDAD: ${p.privacyPolicyUrl}\nCATEGORIA: ${p.category}\nRATING: ${p.ratingText} · DESCARGAS: ${p.downloadsText}\n\nDESCRIPCION:\n${p.shortDescription}\n\nPERFILES CREADOR (${p.discoveredCreatorProfiles.size}):\n${p.discoveredCreatorProfiles.joinToString("\n")}\n\nREDES SOCIALES (${p.discoveredSocialUrls.size}):\n${p.discoveredSocialUrls.joinToString("\n")}\n\nCAPTURAS PLAY STORE (${p.screenshotUrls.size}):\n${p.screenshotUrls.joinToString("\n")}", "#34D399")
            is RealCredentialFinding -> openSimpleHighlightDetail("${rcBadge(p)} · ${p.provider}", p.value, "APP: ${p.appName} (${p.packageName})\nNOMBRE: ${p.name}\nCATEGORIA: ${p.category}\nCONFIANZA: ${p.confidence}% · ENTROPIA: ${p.entropy}\nENTORNO: ${p.environment}\nDONDE: ${p.whereFound}\nORIGEN: ${p.sourceFile}\nCONTEXTO: ${p.context}${if (p.jwtPayload != null) "\n\nJWT HEADER:\n${p.jwtHeader}\n\nJWT PAYLOAD:\n${p.jwtPayload}\nEXPIRADO: ${p.jwtExpired}" else ""}", "#34D399")
            is FirstPartyApiEndpoint -> openSimpleHighlightDetail("1P-API · ${p.method}", p.fullUrl, "APP: ${p.appName}\nHOST: ${p.host}\nRUTA: ${p.path}\nCLASE: ${p.className}.${p.methodName}\nHEADERS: ${p.headers.joinToString(", ")}\nBODY KEYS: ${p.bodyKeys.joinToString(", ")}\nDEX: ${p.sourceDex}", "#34D399")
            is MtlsMethodTrace -> openSimpleHighlightDetail("mTLS · ${p.methodName}", p.disassembly.joinToString("\n").ifBlank { p.referencedStrings.joinToString("\n") }, "APP: ${p.appName}\nCLASE: ${p.className}\nMETODO: ${p.methodName}\nORIGEN: ${p.sourceDex}\n\nLLAMADAS:\n${p.calledMethods.take(15).joinToString("\n")}\n\nDECODED (${p.decodedPayloads.size}):\n${p.decodedPayloads.joinToString("\n")}\n\nSTRINGS (${p.referencedStrings.size}):\n${p.referencedStrings.take(30).joinToString("\n")}", "#38BDF8")
            is DexConstantFinding -> openSimpleHighlightDetail("CONST · ${p.fieldName}", p.value, "APP: ${p.appName}\nCLASE: ${p.className}\nCAMPO: ${p.fieldName}\nDEX: ${p.sourceDex}", "#C084FC")
            is CryptoSslFinding -> openSimpleHighlightDetail("${p.category} · ${p.title}", p.certSha256Pin.ifBlank { p.ja3Hash.ifBlank { p.cipherSummary.ifBlank { p.detail } } }, "APP: ${p.appName}\nORIGEN/HOST: ${p.hostOrSource}\nTLS: ${p.tlsVersion}\nJA3: ${p.ja3Hash}\nCIPHER: ${p.cipherSummary}\nSUBJECT: ${p.certSubject}\nISSUER: ${p.certIssuer}\nPIN: ${p.certSha256Pin}\n\nDETALLE:\n${p.detail}", "#4CC2FF")
            is RecognizedAppStatus -> {
                ScopeRepository.setActiveForegroundApp(p.packageName, p.appName)
                thisAppOnly = true
                cbThisAppOnly?.isChecked = true
                activeTab = "all"
                toast("Enfocado en ${p.appName}")
                if (!ScopeRepository.isAlreadyScanned(p.packageName)) {
                    serviceScope.launch(Dispatchers.IO) { ApkExtractor.scanInstalledPackage(applicationContext, p.packageName, forceRescan = false) }
                }
                updateFabBadge(); refreshStats(); refreshTabsAndContent()
            }
            is AppScanSummary -> {
                ScopeRepository.setActiveForegroundApp(p.packageName, p.appName)
                thisAppOnly = true
                cbThisAppOnly?.isChecked = true
                activeTab = "api"
                updateFabBadge(); refreshStats(); refreshTabsAndContent()
            }
            else -> { copyToClipboard("NexusScope", row.body.toString()); toast("Copiado al portapapeles") }
        }
    }

    private fun resetDetailMediaViews() {
        ivDetailPreview?.visibility = View.GONE
        wvMediaPreview?.loadUrl("about:blank")
        wvMediaPreview?.visibility = View.GONE
    }

    private fun openSimpleHighlightDetail(title: String, copyValue: String, meta: String, colorHex: String) {
        resetDetailMediaViews()
        detailPlaygroundEntry = null
        btnDetailPlayground?.visibility = View.GONE
        btnDetailSecondary?.visibility = View.GONE
        btnDetailTertiary?.visibility = View.GONE
        btnDetailPrimary?.text = "Copiar"
        detailCopyPayload = copyValue
        tvDetailTitle?.text = title
        val sb = SpannableStringBuilder()
        sb.append(meta).append("\n\nVALOR RESALTADO:\n").append(styledFullReveal("", copyValue, colorHex))
        tvDetailBody?.text = sb
        detailOverlay?.visibility = View.VISIBLE
        detailOverlay?.let { UiEffects.animatePanelReveal(it) }
    }

    private fun rcBadge(rc: RealCredentialFinding): String = "${rc.category} ${rc.confidence}%"

    private fun openEnvBundleDetail(b: AppEnvBundle) {
        resetDetailMediaViews()
        detailPlaygroundEntry = null
        btnDetailPlayground?.visibility = View.GONE
        btnDetailPrimary?.text = "JS Obj"
        btnDetailSecondary?.visibility = View.VISIBLE
        btnDetailSecondary?.text = "Const JS"
        btnDetailTertiary?.visibility = View.VISIBLE
        btnDetailTertiary?.text = ".env"
        detailCopyPayload = b.jsObjectSnippet
        detailSecondaryAction = {
            copyToClipboard("NexusScope Const JS", b.nodeJsSnippet)
            toast("Constantes JS copiadas")
        }
        detailTertiaryAction = {
            copyToClipboard("NexusScope .env", b.dotenvSnippet)
            toast("Archivo .env copiado")
        }
        tvDetailTitle?.text = "ENV · ${b.appName}"
        val sb = SpannableStringBuilder()
        sb.append("══ CONFIG OBJETO (apiPath/authToken/pfxPath/pfxPass) ══\n")
        sb.append(styledFullReveal("", b.jsObjectSnippet, "#34D399")).append("\n\n")
        sb.append("══ CONSTANTES NODE.JS ══\n").append(b.nodeJsSnippet).append("\n\n")
        sb.append("══ FORMATO .ENV ══\n").append(b.dotenvSnippet).append("\n\n")
        if (b.allApiPaths.isNotEmpty()) sb.append("══ TODOS LOS API_PATH (${b.allApiPaths.size}) ══\n").append(b.allApiPaths.take(30).joinToString("\n")).append("\n\n")
        if (b.allAuthTokens.isNotEmpty()) sb.append("══ TODOS LOS AUTH_TOKEN (${b.allAuthTokens.size}) ══\n").append(b.allAuthTokens.take(20).joinToString("\n")).append("\n\n")
        if (b.allPfxPaths.isNotEmpty()) sb.append("══ CERTIFICADOS PFX/KEYSTORE (${b.allPfxPaths.size}) ══\n").append(b.allPfxPaths.joinToString("\n")).append("\n\n")
        if (b.allPfxPasswords.isNotEmpty()) sb.append("══ PFX_PASS DETECTADAS / CANDIDATAS (${b.allPfxPasswords.size}) ══\n").append(b.allPfxPasswords.take(25).joinToString("\n"))
        tvDetailBody?.text = sb
        detailOverlay?.visibility = View.VISIBLE
        detailOverlay?.let { UiEffects.animatePanelReveal(it) }
    }

    private fun openClientKeystoreDetail(ks: ClientKeystoreFinding) {
        resetDetailMediaViews()
        detailPlaygroundEntry = null
        btnDetailPlayground?.visibility = View.GONE
        btnDetailTertiary?.visibility = View.GONE
        btnDetailPrimary?.text = "Copiar Info"
        btnDetailSecondary?.visibility = View.VISIBLE
        btnDetailSecondary?.text = "Descargar ${ks.fileName.substringAfterLast('.', "pfx").uppercase()}"

        val passLine = if (ks.verifiedPassword != null) ks.verifiedPassword else ks.candidatePasswords.firstOrNull().orEmpty()
        detailCopyPayload = "PFX_PATH=${ks.entryPath}\nPFX_PASS=$passLine\nFORMAT=${ks.format}\nSUBJECT=${ks.certSubject}\nSHA256=${ks.certSha256}"

        detailSecondaryAction = {
            serviceScope.launch(Dispatchers.IO) {
                val bytes = MtlsKeystoreExtractor.readKeystoreBytesFromApk(ks.apkPath, ks.entryPath)
                if (bytes != null && bytes.isNotEmpty()) {
                    val cleanApp = ks.appName.replace(Regex("[^A-Za-z0-9_-]"), "_")
                    val cleanName = ks.fileName.replace(Regex("[^A-Za-z0-9._-]"), "_")
                    val path = ScopeRepository.exportBinaryToDownloads(
                        applicationContext,
                        "${cleanApp}_$cleanName",
                        "application/x-pkcs12",
                        bytes,
                        "NexusScope/Certs"
                    )
                    withContext(Dispatchers.Main) {
                        toast(if (path != null) "Certificado guardado en $path" else "Error guardando certificado")
                    }
                } else {
                    withContext(Dispatchers.Main) { toast("No se pudo extraer el archivo del APK") }
                }
            }
        }

        tvDetailTitle?.text = "${ks.format} · ${ks.fileName}"
        val sb = SpannableStringBuilder()
        sb.append("APP: ${ks.appName} (${ks.packageName})\n")
        sb.append("FORMATO: ${ks.format} · ${ks.sizeBytes} bytes\n")
        sb.append("PFX_PATH (en APK):\n").append(styledFullReveal("", ks.entryPath, "#38BDF8")).append("\n")
        if (ks.exportedPath.isNotBlank()) sb.append("PFX_EXPORTADO (auto):\n").append(styledFullReveal("", ks.exportedPath, "#FBBF24")).append("\n")
        sb.append("CRACK SOURCE: ${ks.crackSource}\nPRIVATE KEY UNLOCKED: ${ks.privateKeyUnlocked}\n\n")
        if (ks.verifiedPassword != null) {
            sb.append("PFX_PASS (VERIFICADA Y DESBLOQUEADA ✓):\n").append(styledFullReveal("", ks.verifiedPassword, "#34D399")).append("\n\n")
        } else {
            sb.append("PFX_PASS CANDIDATAS (${ks.candidatePasswords.size}):\n")
            sb.append(ks.candidatePasswords.take(20).joinToString("\n").ifBlank { "No encontrada en texto plano" }).append("\n\n")
        }
        if (ks.aliases.isNotEmpty()) sb.append("ALIASES: ${ks.aliases.joinToString(", ")}\n")
        sb.append("TIENE CLAVE PRIVADA (mTLS): ${if (ks.hasPrivateKey) "SÍ" else "No"}\n")
        if (ks.certSubject.isNotBlank()) sb.append("SUBJECT: ${ks.certSubject}\n")
        if (ks.certIssuer.isNotBlank()) sb.append("ISSUER: ${ks.certIssuer}\n")
        if (ks.validUntil.isNotBlank()) sb.append("VÁLIDO HASTA: ${ks.validUntil}\n")
        if (ks.certSha256.isNotBlank()) sb.append("SHA-256: ${ks.certSha256}\n")
        if (ks.base64Content.isNotBlank()) sb.append("\nBASE64 PREVIEW:\n${ks.base64Content.take(600)}...")

        tvDetailBody?.text = sb
        detailOverlay?.visibility = View.VISIBLE
        detailOverlay?.let { UiEffects.animatePanelReveal(it) }
    }

    private fun openHeaderDetail(h: HeaderFinding) {
        openSimpleHighlightDetail("HEADER · ${h.name}", "'${h.name}': '${h.value}'", "APP: ${h.appName}\nORIGEN: ${h.source}\nENDPOINT: ${h.endpointHint.ifBlank { "Global APK" }}", "#22D3EE")
    }

    private fun openCreatorDetail(c: ApkCreatorInfo) {
        resetDetailMediaViews()
        detailPlaygroundEntry = null
        btnDetailPlayground?.visibility = View.GONE
        btnDetailSecondary?.visibility = View.GONE
        btnDetailTertiary?.visibility = View.GONE
        btnDetailPrimary?.text = "Copiar"
        val df = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
        val sb = SpannableStringBuilder()
        sb.append("══ CREADOR, CERTIFICADO Y MANIFEST ══\n\n")
        sb.append("APP: ${c.appName}\nPACKAGE: ${c.packageName}\nVERSION: ${c.versionName} (${c.versionCode})\n")
        sb.append("ANDROID SDK: min ${c.minSdk} / target ${c.targetSdk}\nTAMAÑO: ${c.apkSizeBytes / (1024 * 1024)} MB\n")
        sb.append("INSTALADO: ${df.format(Date(c.firstInstallTime))}\nACTUALIZADO: ${df.format(Date(c.lastUpdateTime))}\n\n")
        sb.append("ORGANIZACION:\n").append(styledFullReveal("", c.certOrganization, "#3EE89A")).append("\n\n")
        sb.append("SUBJECT:\n${c.certSubject}\n\nSHA-256:\n${c.certSha256}\n\nSHA-1:\n${c.certSha1}\n\n")
        sb.append("USER-AGENT:\n").append(styledFullReveal("", c.userAgentTemplate, "#22D3EE")).append("\n\n")
        if (c.permissions.isNotEmpty()) sb.append("PERMISOS (${c.permissions.size}):\n${c.permissions.take(25).joinToString("\n")}\n\n")
        if (c.activities.isNotEmpty()) sb.append("ACTIVITIES (${c.activities.size}):\n${c.activities.take(20).joinToString("\n")}\n\n")
        if (c.deepLinks.isNotEmpty()) sb.append("DEEP LINKS (${c.deepLinks.size}):\n${c.deepLinks.take(20).joinToString("\n")}\n\n")
        sb.append("PLAY STORE:\n${c.playStoreUrl}")

        detailCopyPayload = sb.toString()
        tvDetailTitle?.text = "CREATOR · ${c.appName}"
        tvDetailBody?.text = sb
        detailOverlay?.visibility = View.VISIBLE
        detailOverlay?.let { UiEffects.animatePanelReveal(it) }
    }

    private fun openDesignDetail(d: DesignAssetItem) {
        openSimpleHighlightDetail("${d.kind} · ${d.title}", d.content, "APP: ${d.appName}\nARCHIVO: ${d.sourceFile}", "#F472B6")
    }

    private fun openEntryDetail(entry: CaptureEntry) {
        resetDetailMediaViews()
        detailPlaygroundEntry = entry
        btnDetailPlayground?.visibility = if (entry.url.startsWith("http", true)) View.VISIBLE else View.GONE
        btnDetailPrimary?.text = "Copiar"
        btnDetailSecondary?.visibility = View.VISIBLE
        btnDetailSecondary?.text = "Axios"
        btnDetailTertiary?.visibility = View.VISIBLE
        btnDetailTertiary?.text = "cURL"
        detailCopyPayload = entry.url
        val axiosCode = PatternEngine.buildAxiosSnippet(entry)
        val curlCode = PatternEngine.buildCurlSnippet(entry)
        detailSecondaryAction = { copyToClipboard("NexusScope Axios", axiosCode); toast("Código Axios copiado") }
        detailTertiaryAction = { copyToClipboard("NexusScope cURL", curlCode); toast("cURL copiado") }

        tvDetailTitle?.text = "${entry.method} · ${entry.appName}"
        val sb = SpannableStringBuilder()
        sb.append("URL / ENDPOINT:\n").append(styledFullReveal("", entry.url, "#4CC2FF")).append("\n\n")
        sb.append("APP: ${entry.appName} (${entry.packageName})\nORIGEN: ${entry.sourceFile.ifEmpty { entry.kind }}")
        if (entry.status > 0) sb.append(" · HTTP ${entry.status}")
        if (entry.durationMs > 0) sb.append(" · ${entry.durationMs}ms")
        if (!entry.apiType.isNullOrBlank()) sb.append(" · Tipo: ${entry.apiType}")
        if (!entry.cdn.isNullOrBlank()) sb.append(" · CDN: ${entry.cdn}")
        if (entry.tags.isNotEmpty()) sb.append("\nTAGS: ${entry.tags.joinToString(", ")}")
        sb.append("\n")

        if (entry.secrets.isNotEmpty()) {
            sb.append("\n══ SECRETS (${entry.secrets.size}) ══\n")
            entry.secrets.forEach { s -> sb.append("[${s.severity.uppercase()}] ${s.name}\n").append(styledFullReveal("", s.value, "#FF5E7E")).append("\n\n") }
        }
        if (entry.tokens.isNotEmpty()) {
            sb.append("\n══ TOKENS (${entry.tokens.size}) ══\n")
            entry.tokens.forEach { t ->
                sb.append("[${t.type}] ${t.name} (${t.where}):\n").append(styledFullReveal("", t.value, if (t.type.contains("JWT")) "#FF5E7E" else "#3EE89A")).append("\n")
                if (t.jwtHeader != null && t.jwtPayload != null) sb.append("JWT HEADER:\n${t.jwtHeader}\nJWT PAYLOAD:\n${t.jwtPayload}\n")
                sb.append("\n")
            }
        }
        if (entry.reqHeaders.isNotEmpty()) {
            sb.append("\n══ HEADERS ANDROID / APK ══\n")
            entry.reqHeaders.forEach { (k, v) -> sb.append(styledFullReveal("'$k': ", "'$v'", "#22D3EE")).append("\n") }
        }
        if (entry.url.startsWith("http", true)) {
            sb.append("\n══ AXIOS (NODE.JS) ══\n").append(axiosCode).append("\n")
            sb.append("\n══ FETCH (JS) ══\n").append(PatternEngine.buildFetchSnippet(entry)).append("\n")
            sb.append("\n══ PYTHON (REQUESTS) ══\n").append(PatternEngine.buildPythonSnippet(entry)).append("\n")
        }
        if (entry.reqBody.isNotEmpty()) sb.append("\n══ REQUEST BODY ══\n").append(entry.reqBody.take(4000)).append("\n")
        if (entry.respHeaders.isNotEmpty()) {
            sb.append("\n══ RESPONSE HEADERS (VIVO) ══\n")
            entry.respHeaders.forEach { (k, v) -> sb.append("$k: $v\n") }
        }
        if (entry.respBody.isNotEmpty()) sb.append("\n══ RESPONSE BODY ══\n").append(entry.respBody.take(7000)).append("\n")

        tvDetailBody?.text = sb
        detailOverlay?.visibility = View.VISIBLE
        detailOverlay?.let { UiEffects.animatePanelReveal(it) }
    }

    private fun openTokenDetail(t: TokenFinding) {
        resetDetailMediaViews()
        detailPlaygroundEntry = null
        btnDetailPlayground?.visibility = View.GONE
        btnDetailPrimary?.text = "Copiar"
        btnDetailSecondary?.visibility = View.VISIBLE
        btnDetailSecondary?.text = "Header"
        btnDetailTertiary?.visibility = View.GONE
        detailCopyPayload = t.value
        val headerStr = formatTokenAsHeader(t)
        detailSecondaryAction = { copyToClipboard("Header", headerStr); toast("Header copiado") }
        tvDetailTitle?.text = "${t.type} · ${t.appName}"
        val sb = SpannableStringBuilder()
        sb.append("TIPO: ${t.type}\nNOMBRE: ${t.name}\nORIGEN: ${t.where}\nLONGITUD: ${t.value.length} chars\n\nVALOR:\n")
        sb.append(styledFullReveal("", t.value, if (t.type.contains("JWT")) "#FF5E7E" else "#3EE89A"))
        sb.append("\n\nHEADER:\n").append(headerStr)
        if (t.jwtHeader != null && t.jwtPayload != null) sb.append("\n\n══ JWT ══\nHEADER:\n${t.jwtHeader}\n\nPAYLOAD:\n${t.jwtPayload}")
        tvDetailBody?.text = sb
        detailOverlay?.visibility = View.VISIBLE
        detailOverlay?.let { UiEffects.animatePanelReveal(it) }
    }

    private fun openCookieDetail(c: CookieItem) {
        resetDetailMediaViews()
        detailPlaygroundEntry = null
        btnDetailPlayground?.visibility = View.GONE
        btnDetailPrimary?.text = "Copiar"
        btnDetailSecondary?.visibility = View.VISIBLE
        btnDetailSecondary?.text = "Cookie:"
        btnDetailTertiary?.visibility = View.GONE
        detailCopyPayload = c.value
        detailSecondaryAction = { copyToClipboard("Cookie", "Cookie: ${c.name}=${c.value}"); toast("Cookie copiada") }
        tvDetailTitle?.text = "Cookie · ${c.name}"
        val sb = SpannableStringBuilder()
        sb.append("DOMINIO: ${c.domain}\nAPP: ${c.appName}\nHTTPONLY: ${if (c.isHttpOnlyHint) "Sí" else "No"}\n\nVALOR:\n")
        sb.append(styledFullReveal("", c.value, if (c.isJwt) "#FF5E7E" else "#41C8F5"))
        tvDetailBody?.text = sb
        detailOverlay?.visibility = View.VISIBLE
        detailOverlay?.let { UiEffects.animatePanelReveal(it) }
    }

    private fun openStorageDetail(s: StorageItem) {
        openSimpleHighlightDetail("${s.type} · ${s.key}", s.value, "APP: ${s.appName}\nTIPO: ${s.type}", if (s.isAuth) "#3EE89A" else "#FFD166")
    }

    private fun openMediaDetail(item: MediaAssetItem) {
        resetDetailMediaViews()
        detailPlaygroundEntry = null
        btnDetailPlayground?.visibility = View.GONE
        val webTargetUrl = item.shareUrl.ifBlank { item.finalUrl.ifBlank { item.urlOrEntryPath } }
        if (webTargetUrl.startsWith("http://", true) || webTargetUrl.startsWith("https://", true)) {
            btnDetailTertiary?.visibility = View.VISIBLE
            btnDetailTertiary?.text = "Webs"
            detailTertiaryAction = {
                hidePanel()
                startActivity(Intent(this, WebInspectorActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK).putExtra(WebInspectorActivity.EXTRA_START_URL, webTargetUrl))
            }
        } else {
            btnDetailTertiary?.visibility = View.GONE
        }
        btnDetailPrimary?.text = "Copiar"
        btnDetailSecondary?.visibility = View.VISIBLE
        btnDetailSecondary?.text = "Descargar"
        detailCopyPayload = if (item.sourceKind == "BASE64" || item.sourceKind == "SVG_INLINE") item.inlineData else item.urlOrEntryPath

        detailSecondaryAction = {
            serviceScope.launch(Dispatchers.IO) {
                val bytes = RemoteAssetLoader.readMediaBytes(item)
                if (bytes != null && bytes.isNotEmpty()) {
                    val cleanApp = item.appName.replace(Regex("[^A-Za-z0-9_-]"), "_")
                    val cleanLbl = item.label.replace(Regex("[^A-Za-z0-9._-]"), "_")
                    val finalName = if (cleanLbl.contains(".")) "${cleanApp}_$cleanLbl" else "${cleanApp}_${cleanLbl}.${item.formatExt}"
                    val mime = RemoteAssetLoader.mimeForExt(item.formatExt)
                    val path = ScopeRepository.exportBinaryToDownloads(applicationContext, finalName, mime, bytes, "NexusScope/Media")
                    withContext(Dispatchers.Main) { toast(if (path != null) "Guardado en $path" else "Error guardando archivo") }
                } else {
                    withContext(Dispatchers.Main) { toast("No se pudo descargar el recurso") }
                }
            }
        }

        fun formatMediaInfo(m: MediaAssetItem): SpannableStringBuilder {
            val sb = SpannableStringBuilder()
            sb.append("APP: ${m.appName} (${m.packageName})\n")
            sb.append("TIPO: ${m.mediaType} (${m.formatExt.uppercase()})${if (m.isAnimated) " · ANIMADO" else ""}\n")
            sb.append("ORIGEN: ${m.sourceKind}${if (m.isLiveReal) " · REAL EN VIVO" else ""}\n")
            if (m.httpStatus > 0) sb.append("HTTP STATUS: ${m.httpStatus}\n")
            if (m.width > 0 && m.height > 0) sb.append("RESOLUCION: ${m.width} x ${m.height} px\n")
            if (m.sizeBytes > 0) sb.append("TAMAÑO: ${if (m.sizeBytes >= 1024) "${m.sizeBytes / 1024} KB" else "${m.sizeBytes} B"} (${m.sizeBytes} bytes)\n")
            if (m.mimeType.isNotBlank()) sb.append("MIME REAL: ${m.mimeType}\n")
            if (m.cdnProvider.isNotBlank()) sb.append("CDN: ${m.cdnProvider}\n")
            if (m.contextTitle.isNotBlank()) sb.append("TITULO / PACK: ${m.contextTitle}\n")
            if (m.authorOrSource.isNotBlank()) sb.append("AUTOR / ORIGEN: ${m.authorOrSource}\n")
            if (m.shareUrl.isNotBlank()) sb.append("ENLACE DIRECTO: ").append(styledFullReveal("", m.shareUrl, "#34D399")).append("\n")
            if (m.serverHeader.isNotBlank()) sb.append("SERVER: ${m.serverHeader}\n")
            if (m.cacheControl.isNotBlank()) sb.append("CACHE: ${m.cacheControl}\n")
            if (m.sha256.isNotBlank()) sb.append("SHA-256: ${m.sha256}\n")
            sb.append("\nURL REAL:\n").append(styledFullReveal("", m.finalUrl.ifBlank { m.urlOrEntryPath }.take(600), "#4CC2FF"))
            if (m.sourceKind == "SVG_INLINE" || m.sourceKind == "BASE64") sb.append("\n\nDATA PREVIEW:\n").append(m.inlineData.take(1600))
            return sb
        }

        tvDetailTitle?.text = "${item.mediaType} · ${item.label}"
        tvDetailBody?.text = formatMediaInfo(item)
        if ((item.sourceKind == "URL" || item.sourceKind == "LIVE_BIN") && !item.analyzedDeep) {
            serviceScope.launch(Dispatchers.IO) {
                val enriched = DeepMediaEngine.analyzeMediaDeep(item)
                ScopeRepository.upsertMediaAnalyzed(listOf(enriched))
                withContext(Dispatchers.Main) {
                    if (detailOverlay?.visibility == View.VISIBLE) {
                        tvDetailBody?.text = formatMediaInfo(enriched)
                    }
                }
            }
        }
        detailOverlay?.visibility = View.VISIBLE
        detailOverlay?.let { UiEffects.animatePanelReveal(it) }

        val useWebPreview = item.mediaType in setOf("GIF", "SVG", "VIDEO", "AUDIO", "BASE64") || item.sourceKind == "SVG_INLINE"
        if (useWebPreview) {
            wvMediaPreview?.visibility = View.VISIBLE
            serviceScope.launch(Dispatchers.IO) {
                val bytes = if (item.sourceKind == "APK" && item.sizeBytes < 6 * 1024 * 1024) RemoteAssetLoader.readMediaBytes(item) else null
                val html = RemoteAssetLoader.buildPreviewHtml(item, bytes)
                withContext(Dispatchers.Main) { wvMediaPreview?.loadDataWithBaseURL(null, html, "text/html", "UTF-8", null) }
            }
        } else {
            ivDetailPreview?.let { iv ->
                iv.visibility = View.VISIBLE
                RemoteAssetLoader.loadMediaThumb(item, 800, serviceScope, iv, null)
            }
        }
    }

    private fun openSourceFileDetail(sf: ApkSourceFileItem) {
        resetDetailMediaViews()
        detailPlaygroundEntry = null
        btnDetailPlayground?.visibility = View.GONE
        btnDetailTertiary?.visibility = View.GONE
        btnDetailPrimary?.text = "Copiar"
        btnDetailSecondary?.visibility = View.VISIBLE
        btnDetailSecondary?.text = "Guardar"
        tvDetailTitle?.text = "${sf.group} · ${sf.entryPath.substringAfterLast('/')}"
        tvDetailBody?.text = "Leyendo ${sf.entryPath}..."
        detailOverlay?.visibility = View.VISIBLE

        detailSecondaryAction = {
            serviceScope.launch(Dispatchers.IO) {
                val bytes = ApkExtractor.readApkSourceRawBytes(sf.apkPath, sf.entryPath)
                if (bytes != null) {
                    val path = ScopeRepository.exportBinaryToDownloads(applicationContext, sf.entryPath.replace("/", "_"), "application/octet-stream", bytes, "NexusScope/Sources")
                    withContext(Dispatchers.Main) { toast(if (path != null) "Guardado en $path" else "Error exportando") }
                }
            }
        }
        serviceScope.launch(Dispatchers.IO) {
            val preview = ApkExtractor.readApkSourceEntryText(sf.apkPath, sf.entryPath)
            withContext(Dispatchers.Main) { detailCopyPayload = preview; tvDetailBody?.text = preview }
        }
    }

    private fun loadIntoPlayground(entry: CaptureEntry) {
        activeTab = "play"
        etPgUrl?.setText(entry.url)
        val hdrs = if (entry.reqHeaders.isNotEmpty()) entry.reqHeaders else DeviceTelemetry.buildSuggestedAndroidHeaders(entry.packageName, entry.packageName.substringAfterLast('.'), "1.0.0")
        etPgHeaders?.setText(hdrs.entries.joinToString("\n") { "${it.key}: ${it.value}" })
        if (entry.reqBody.isNotBlank()) etPgBody?.setText(entry.reqBody)
        val methodIdx = listOf("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD").indexOf(entry.method.uppercase())
        if (methodIdx >= 0) spPgMethod?.setSelection(methodIdx)
        refreshTabsAndContent()
    }

    private fun refreshPlaygroundTokenChips() {
        val bar = llPgTokens ?: return
        bar.removeAllViews()
        val tokens = ScopeRepository.collectAllTokens().take(12)
        val density = resources.displayMetrics.density
        if (tokens.isEmpty()) {
            bar.addView(TextView(this).apply { text = "Sin tokens capturados aún"; textSize = 11f; setTextColor(Color.parseColor("#8FA2C7")) })
            return
        }
        tokens.forEach { t ->
            val chip = TextView(this).apply {
                text = "+ ${t.name.take(18)}"
                textSize = 10.5f
                setTextColor(Color.parseColor("#FFD166"))
                setBackgroundResource(R.drawable.bg_stat)
                setPadding((8 * density).toInt(), (4 * density).toInt(), (8 * density).toInt(), (4 * density).toInt())
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginEnd = (6 * density).toInt() }
                setOnClickListener {
                    val cur = etPgHeaders?.text?.toString().orEmpty().trimEnd()
                    val line = formatTokenAsHeader(t)
                    etPgHeaders?.setText(if (cur.isEmpty()) line else "$cur\n$line")
                }
            }
            bar.addView(chip)
        }
    }

    private fun formatTokenAsHeader(t: TokenFinding): String {
        val v = t.value
        return when {
            v.startsWith("Bearer ", true) -> "Authorization: $v"
            v.startsWith("Basic ", true) -> "Authorization: $v"
            t.where.startsWith("cookie:") -> "Cookie: ${t.name}=$v"
            t.type.contains("CSRF", true) -> "X-CSRF-Token: $v"
            t.type.contains("API Key", true) -> "X-API-Key: $v"
            else -> "Authorization: Bearer $v"
        }
    }

    private fun runPlaygroundRequest() {
        val urlStr = etPgUrl?.text?.toString()?.trim().orEmpty()
        if (!urlStr.startsWith("http://", true) && !urlStr.startsWith("https://", true)) {
            tvPgResponse?.text = "Ingresa una URL válida (http:// o https://)"
            return
        }
        val method = spPgMethod?.selectedItem?.toString() ?: "GET"
        val headersRaw = etPgHeaders?.text?.toString().orEmpty()
        val bodyStr = etPgBody?.text?.toString().orEmpty()
        tvPgResponse?.text = "Enviando $method $urlStr por Wi-Fi/Internet..."

        serviceScope.launch(Dispatchers.IO) {
            val t0 = System.currentTimeMillis()
            try {
                val rb = Request.Builder().url(urlStr)
                val reqHeaders = LinkedHashMap<String, String>()
                var contentTypeHdr = "application/json; charset=utf-8"
                headersRaw.lines().forEach { line ->
                    val idx = line.indexOf(':')
                    if (idx > 0) {
                        val k = line.substring(0, idx).trim(); val v = line.substring(idx + 1).trim()
                        if (k.isNotEmpty()) {
                            reqHeaders[k] = v
                            if (k.equals("content-type", true)) contentTypeHdr = v
                            if (!k.equals("accept-encoding", true)) {
                                try { rb.header(k, v) } catch (_: Exception) {}
                            }
                        }
                    }
                }
                val reqBodyObj = if (method in setOf("POST", "PUT", "PATCH")) {
                    bodyStr.toRequestBody(contentTypeHdr.toMediaTypeOrNull())
                } else null
                rb.method(method, reqBodyObj)

                playgroundClient.newCall(rb.build()).execute().use { resp ->
                    val code = resp.code
                    val rawResp = try { resp.body?.string().orEmpty() } catch (_: Exception) { "" }
                    val elapsed = System.currentTimeMillis() - t0
                    val respHeaders = LinkedHashMap<String, String>()
                    for (i in 0 until resp.headers.size) respHeaders[resp.headers.name(i)] = resp.headers.value(i)
                    val prettyBody = try {
                        val trimmed = rawResp.trim()
                        when { trimmed.startsWith("{") -> JSONObject(trimmed).toString(2); trimmed.startsWith("[") -> JSONArray(trimmed).toString(2); else -> rawResp }
                    } catch (_: Exception) { rawResp }
                    ScopeRepository.addEntry(
                        CaptureEntry(0L, "playground", "Playground", "playground", method, urlStr, status = code, durationMs = elapsed, sourceFile = "Playground-OkHttp", reqHeaders = reqHeaders, reqBody = bodyStr, respHeaders = respHeaders, respBody = prettyBody.take(12000), respContentType = resp.header("Content-Type").orEmpty(), tags = setOf("NET", "LIVE")),
                        deduplicate = false
                    )
                    val outText = buildString {
                        append("HTTP $code (${resp.protocol}) · ${elapsed}ms · ${rawResp.length} bytes\n\n── RESPONSE HEADERS ──\n")
                        respHeaders.forEach { (k, v) -> append("$k: $v\n") }
                        append("\n── BODY ──\n").append(prettyBody.take(12000))
                    }
                    withContext(Dispatchers.Main) { tvPgResponse?.text = outText }
                }
            } catch (ex: Exception) {
                withContext(Dispatchers.Main) { tvPgResponse?.text = "Error: ${ex.message}" }
            }
        }
    }

    private fun copyToClipboard(label: String, text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
    }

    private fun toast(msg: String) { Toast.makeText(applicationContext, msg, Toast.LENGTH_SHORT).show() }

    private data class DisplayRow(val badge: String, val badgeColor: String, val app: String, val source: String, val tags: String, val body: CharSequence, val payload: Any)

    private class GenericRowAdapter(private val onClick: (DisplayRow) -> Unit) : RecyclerView.Adapter<GenericRowAdapter.VH>() {
        private var items: List<DisplayRow> = emptyList()
        fun submit(list: List<DisplayRow>) { items = list; notifyDataSetChanged() }
        override fun getItemCount(): Int = items.size
        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH = VH(LayoutInflater.from(parent.context).inflate(R.layout.item_capture_row, parent, false))
        override fun onBindViewHolder(holder: VH, position: Int) {
            val row = items[position]
            holder.tvMethod.text = row.badge
            holder.tvMethod.setTextColor(Color.parseColor(row.badgeColor))
            holder.tvApp.text = row.app
            holder.tvSource.text = row.source
            holder.tvTags.text = row.tags
            holder.tvUrl.text = row.body
            holder.itemView.setOnClickListener { onClick(row) }
            UiEffects.animateRowAppear(holder.itemView)
        }
        class VH(itemView: View) : RecyclerView.ViewHolder(itemView) {
            val tvMethod: TextView = itemView.findViewById(R.id.tvRowMethod)
            val tvApp: TextView = itemView.findViewById(R.id.tvRowApp)
            val tvSource: TextView = itemView.findViewById(R.id.tvRowSource)
            val tvTags: TextView = itemView.findViewById(R.id.tvRowTags)
            val tvUrl: TextView = itemView.findViewById(R.id.tvRowUrl)
        }
    }

    private class MediaGridAdapter(private val scope: CoroutineScope, private val onClick: (MediaAssetItem) -> Unit) : RecyclerView.Adapter<MediaGridAdapter.VH>() {
        private var items: List<MediaAssetItem> = emptyList()
        fun submit(list: List<MediaAssetItem>) { items = list; notifyDataSetChanged() }
        override fun getItemCount(): Int = items.size
        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH = VH(LayoutInflater.from(parent.context).inflate(R.layout.item_image_grid, parent, false))
        override fun onBindViewHolder(holder: VH, position: Int) {
            val item = items[position]
            holder.tvFormat.text = "${item.mediaType}/${item.formatExt.uppercase()}"
            holder.tvBadge.text = "${item.sourceKind} · ${item.appName}"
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

    private class PickerAppAdapter(private val onPick: (InstalledAppInfo) -> Unit) : RecyclerView.Adapter<PickerAppAdapter.VH>() {
        private var items: List<InstalledAppInfo> = emptyList()
        fun submit(list: List<InstalledAppInfo>) { items = list; notifyDataSetChanged() }
        override fun getItemCount(): Int = items.size
        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH = VH(LayoutInflater.from(parent.context).inflate(R.layout.item_installed_app, parent, false))
        override fun onBindViewHolder(holder: VH, position: Int) {
            val app = items[position]
            holder.ivIcon.setImageDrawable(app.icon)
            holder.tvName.text = app.appName
            holder.tvPkg.text = "${app.packageName} · v${app.versionName}"
            holder.btnOpen.visibility = View.GONE
            holder.btnScan.text = "Extraer"
            holder.btnScan.setOnClickListener { onPick(app) }
            holder.itemView.setOnClickListener { onPick(app) }
        }
        class VH(itemView: View) : RecyclerView.ViewHolder(itemView) {
            val ivIcon: ImageView = itemView.findViewById(R.id.ivAppIcon)
            val tvName: TextView = itemView.findViewById(R.id.tvAppName)
            val tvPkg: TextView = itemView.findViewById(R.id.tvAppPkg)
            val btnOpen: TextView = itemView.findViewById(R.id.btnOpenApp)
            val btnScan: TextView = itemView.findViewById(R.id.btnScanApp)
        }
    }

    companion object {
        const val ACTION_STOP = "com.xrljosedv.nexusscope.STOP_FLOATING"
        const val ACTION_SHOW_PANEL = "com.xrljosedv.nexusscope.SHOW_PANEL"
        const val ACTION_TOGGLE_PROXY = "com.xrljosedv.nexusscope.TOGGLE_PROXY"
        const val EXTRA_OPEN_TAB = "extra_open_tab"
        const val EXTRA_FILTER_PKG = "extra_filter_pkg"
        private const val NOTIF_ID = 2041
    }
}
