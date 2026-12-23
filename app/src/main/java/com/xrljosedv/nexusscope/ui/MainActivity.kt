package com.xrljosedv.nexusscope.ui

import android.Manifest
import android.app.AlertDialog
import android.app.AppOpsManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.os.Process
import android.provider.Settings
import android.security.KeyChain
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.nexusscope.ui.NexusScopeComposeActivity
import com.xrljosedv.nexusscope.R
import com.xrljosedv.nexusscope.data.SavedSessionsStore
import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.engine.ApkExtractor
import com.xrljosedv.nexusscope.engine.CacheCleaner
import com.xrljosedv.nexusscope.engine.CertAuthorityManager
import com.xrljosedv.nexusscope.engine.DeviceFilter
import com.xrljosedv.nexusscope.engine.DeviceTelemetry
import com.xrljosedv.nexusscope.engine.RemoteAssetLoader
import com.xrljosedv.nexusscope.engine.SdkNoiseFilter
import com.xrljosedv.nexusscope.engine.ContinuousLiveCollector
import com.xrljosedv.nexusscope.engine.HeadlessWebPuppeteerEngine
import com.xrljosedv.nexusscope.engine.OnDeviceSslPatcher
import com.xrljosedv.nexusscope.engine.SplitApkInstaller
import java.io.File
import com.xrljosedv.nexusscope.model.InstalledAppInfo
import com.xrljosedv.nexusscope.service.FloatingScopeService
import com.xrljosedv.nexusscope.service.NexusVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : AppCompatActivity() {

    private val uiScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private lateinit var tvDeviceSummary: TextView
    private lateinit var tvDeviceSub: TextView
    private lateinit var tvWifiProxyStatus: TextView
    private lateinit var tvLiveCounters: TextView
    private lateinit var btnToggleFloating: TextView
    private lateinit var btnPermOverlay: TextView
    private lateinit var btnPermUsage: TextView
    private lateinit var btnPermScreen: TextView
    private lateinit var cbVpnMitm: CheckBox
    private lateinit var cbAutoScan: CheckBox
    private lateinit var cbLiveProbe: CheckBox
    private lateinit var cbOnlyUserApps: CheckBox
    private lateinit var etSearchApps: EditText
    private lateinit var llSavedSection: View
    private lateinit var tvSavedHeader: TextView
    private lateinit var rvSavedApks: RecyclerView
    private lateinit var rvInstalledApps: RecyclerView

    private var allInstalledApps: List<InstalledAppInfo> = emptyList()
    private var lastUiCounterUpdateAt = 0L
    private val savedApksAdapter = SavedApksAdapter(
        onOpen = { item -> openSavedApkData(item) },
        onExportJson = { item -> exportSavedApkJson(item) },
        onDelete = { item -> deleteSavedApk(item) }
    )
    private val appsAdapter = InstalledAppsAdapter(
        onScanClick = { app -> scanSingleApp(app) },
        onOpenClick = { app -> launchTargetApp(app) },
        onLongClick = { app -> showAppQuickActions(app) }
    )

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startVpnService()
        } else {
            toast("VPN omitido; la extracción de APKs y Mail Scope siguen activos")
        }
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { }

    private val pickApkLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            toast("Extrayendo APIs, imágenes, headers y JSON del APK...")
            uiScope.launch(Dispatchers.IO) {
                val res = ApkExtractor.scanExternalApkUri(applicationContext, uri)
                withContext(Dispatchers.Main) {
                    if (res != null) {
                        toast("${res.appName}: ${res.apisCount} APIs · ${res.headersCount} hdrs · ${res.mediaCount} media")
                        openOverlayOnTab("api")
                    } else {
                        toast("No se pudo abrir el APK seleccionado")
                    }
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        val ivWallpaper = findViewById<ImageView>(R.id.ivMainWallpaper)
        val ivLogo = findViewById<ImageView>(R.id.ivMainLogo)
        RemoteAssetLoader.loadCustomWallpaper(applicationContext, uiScope, ivWallpaper)
        RemoteAssetLoader.loadCustomIcon(applicationContext, uiScope, ivLogo)

        tvDeviceSummary = findViewById(R.id.tvDeviceSummary)
        tvDeviceSub = findViewById(R.id.tvDeviceSub)
        tvWifiProxyStatus = findViewById(R.id.tvWifiProxyStatus)
        tvLiveCounters = findViewById(R.id.tvLiveCounters)
        btnToggleFloating = findViewById(R.id.btnToggleFloating)
        btnPermOverlay = findViewById(R.id.btnPermOverlay)
        btnPermUsage = findViewById(R.id.btnPermUsage)
        btnPermScreen = findViewById(R.id.btnPermScreen)
        cbVpnMitm = findViewById(R.id.cbVpnMitm)
        cbAutoScan = findViewById(R.id.cbAutoScan)
        cbLiveProbe = findViewById(R.id.cbLiveProbe)
        cbOnlyUserApps = findViewById(R.id.cbOnlyUserApps)
        etSearchApps = findViewById(R.id.etSearchApps)
        llSavedSection = findViewById(R.id.llSavedSection)
        tvSavedHeader = findViewById(R.id.tvSavedHeader)
        rvSavedApks = findViewById(R.id.rvSavedApks)
        rvInstalledApps = findViewById(R.id.rvInstalledApps)

        rvSavedApks.layoutManager = LinearLayoutManager(this, LinearLayoutManager.HORIZONTAL, false)
        rvSavedApks.adapter = savedApksAdapter

        val btnClearCache = findViewById<View>(R.id.btnMainClearCache)
        val btnGuide = findViewById<View>(R.id.btnMainGuide)
        val btnInstallCa = findViewById<View>(R.id.btnInstallCaCert)
        val btnOpenMail = findViewById<View>(R.id.btnOpenMailScope)
        val btnOpenTraffic = findViewById<View>(R.id.btnOpenTrafficAnalyzer)
        val btnPinningGuide = findViewById<View>(R.id.btnPinningGuide)
        val btnPickApk = findViewById<View>(R.id.btnPickApk)
        val btnJson = findViewById<View>(R.id.btnMainExportJson)
        val btnMd = findViewById<View>(R.id.btnMainExportMd)
        val btnHtml = findViewById<View>(R.id.btnMainExportHtml)

        listOf(btnClearCache, btnGuide, btnToggleFloating, btnInstallCa, btnOpenMail, btnOpenTraffic, btnPinningGuide, btnPickApk, btnJson, btnMd, btnHtml, btnPermOverlay, btnPermUsage, btnPermScreen).forEach {
            UiEffects.attachSpringClick(it)
        }

        rvInstalledApps.layoutManager = LinearLayoutManager(this)
        rvInstalledApps.adapter = appsAdapter

        cbVpnMitm.isChecked = ScopeRepository.vpnEnabled.get()
        cbAutoScan.isChecked = ScopeRepository.autoScanApps.get()
        cbLiveProbe.isChecked = ScopeRepository.liveProbeEnabled.get()
        cbOnlyUserApps.isChecked = ScopeRepository.onlyUserApps.get()

        cbVpnMitm.setOnCheckedChangeListener { _, checked ->
            ScopeRepository.vpnEnabled.set(checked)
            ScopeRepository.mitmHttpsEnabled.set(checked)
            if (!checked && ScopeRepository.vpnRunning.get()) {
                stopVpnService()
            } else if (checked && ScopeRepository.floatingActive.get()) {
                requestAndStartVpn()
            }
            refreshDeviceTelemetry()
        }
        cbAutoScan.setOnCheckedChangeListener { _, checked -> ScopeRepository.autoScanApps.set(checked) }
        cbLiveProbe.setOnCheckedChangeListener { _, checked -> ScopeRepository.liveProbeEnabled.set(checked) }
        cbOnlyUserApps.setOnCheckedChangeListener { _, checked ->
            ScopeRepository.onlyUserApps.set(checked)
            filterAppsList(etSearchApps.text?.toString() ?: "")
        }

        btnPermOverlay.setOnClickListener {
            startActivity(Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$packageName")))
        }
        btnPermUsage.setOnClickListener { startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)) }
        btnPermScreen.setOnClickListener {
            toast("Activa \"NexusScope Pro (Detector Pantalla/APK)\" para captura en vivo y cambio instantáneo de APK")
            startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        }
        btnPinningGuide.setOnClickListener { showSslPinningDialog() }

        btnInstallCa.setOnClickListener { installCaCertificateFlow() }

        btnToggleFloating.setOnClickListener {
            if (ScopeRepository.floatingActive.get()) stopAllServices() else startInspectorFlow()
        }
        btnClearCache.setOnClickListener {
            uiScope.launch(Dispatchers.IO) {
                val resClean = CacheCleaner.cleanAllCaches(applicationContext, trimMemory = true)
                withContext(Dispatchers.Main) {
                    CacheCleaner.clearWebViewCacheOnMain(this@MainActivity)
                    toast("Caché limpiada: ${resClean.formattedFreed()} liberados (${resClean.filesRemoved} archivos)")
                    refreshDeviceTelemetry()
                }
            }
        }
        btnGuide.setOnClickListener { startActivity(Intent(this, GuideActivity::class.java)) }
        btnOpenMail.setOnClickListener { startActivity(Intent(this, WebInspectorActivity::class.java)) }
        btnOpenTraffic.setOnClickListener { startActivity(Intent(this, NexusScopeComposeActivity::class.java)) }
        btnPickApk.setOnClickListener { pickApkLauncher.launch(arrayOf("application/vnd.android.package-archive", "*/*")) }

        btnJson.setOnClickListener {
            uiScope.launch(Dispatchers.IO) {
                val path = ScopeRepository.exportToDownloads(applicationContext, "nexusscope-mitm-${System.currentTimeMillis()}.json", "application/json", ScopeRepository.buildJsonReport())
                withContext(Dispatchers.Main) { toast(if (path != null) "JSON completo guardado en $path" else "Error exportando JSON") }
            }
        }
        btnMd.setOnClickListener {
            uiScope.launch(Dispatchers.IO) {
                val path = ScopeRepository.exportToDownloads(applicationContext, "nexusscope-plan-${System.currentTimeMillis()}.md", "text/markdown", ScopeRepository.buildMarkdownReport())
                withContext(Dispatchers.Main) { toast(if (path != null) "MD guardado en $path" else "Error exportando MD") }
            }
        }
        btnHtml.setOnClickListener {
            uiScope.launch(Dispatchers.IO) {
                val path = ScopeRepository.exportToDownloads(applicationContext, "nexusscope-report-${System.currentTimeMillis()}.html", "text/html", ScopeRepository.buildHtmlReport())
                withContext(Dispatchers.Main) { toast(if (path != null) "HTML guardado en $path" else "Error exportando HTML") }
            }
        }

        etSearchApps.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) { filterAppsList(s?.toString() ?: "") }
            override fun afterTextChanged(s: Editable?) {}
        })

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        uiScope.launch(Dispatchers.IO) {
            try { CertAuthorityManager.ensureCaReady(applicationContext) } catch (_: Exception) {}
            SavedSessionsStore.restoreAllIntoRepository(applicationContext)
            ScopeRepository.refreshSavedApksIndex(applicationContext)
        }

        refreshDeviceTelemetry()
        observeStats()
        loadInstalledApps()
        handleIncomingAction(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingAction(intent)
    }

    private fun handleIncomingAction(intent: Intent?) {
        if (intent?.action == SplitApkInstaller.ACTION_INSTALL_RESULT) {
            val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
            when (status) {
                PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                    val confirmIntent: Intent? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                    } else {
                        @Suppress("DEPRECATION")
                        intent.getParcelableExtra(Intent.EXTRA_INTENT)
                    }
                    if (confirmIntent != null) {
                        try {
                            confirmIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            startActivity(confirmIntent)
                        } catch (e: Throwable) {
                            toast("No se pudo abrir el instalador: ${e.message}")
                        }
                    }
                }
                PackageInstaller.STATUS_SUCCESS -> {
                    toast("APK SSL parcheado instalado correctamente")
                    loadInstalledApps()
                }
                else -> {
                    val msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE).orEmpty()
                    toast("Instalacion cancelada o fallo ($status): $msg")
                }
            }
            return
        }
        if (intent?.getBooleanExtra(EXTRA_START_VPN, false) == true) {
            intent.removeExtra(EXTRA_START_VPN)
            ScopeRepository.vpnEnabled.set(true)
            ScopeRepository.mitmHttpsEnabled.set(true)
            cbVpnMitm.isChecked = true
            requestAndStartVpn()
        }
    }

    override fun onResume() {
        super.onResume()
        refreshPermissionBadges()
        refreshToggleButton()
        refreshDeviceTelemetry()
    }

    override fun onDestroy() {
        uiScope.cancel()
        super.onDestroy()
    }

    private fun installCaCertificateFlow() {
        uiScope.launch(Dispatchers.IO) {
            val savedPath = CertAuthorityManager.exportCaPemToDownloads(applicationContext)
            val nscPath = CertAuthorityManager.exportUserCaNetworkConfig(applicationContext)
            val der = try { CertAuthorityManager.getCaDerBytes(applicationContext) } catch (_: Exception) { null }
            withContext(Dispatchers.Main) {
                val msg = if (savedPath != null) "Certificado exportado en $savedPath" else "Certificado generado"
                toast(msg)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    AlertDialog.Builder(this@MainActivity)
                        .setTitle("Instalar Certificado CA (HTTPS)")
                        .setMessage(
                            "Se guardó el certificado en:\n$savedPath\nY la plantilla User-CA en:\n$nscPath\n\n" +
                                "En Android 11+ instálalo en:\n" +
                                "1. Ajustes → Seguridad / Privacidad → Cifrado y credenciales\n" +
                                "2. Instalar un certificado → Certificado de CA\n" +
                                "3. Selecciona Downloads/NexusScope/NexusScopeCA.crt\n\n" +
                                "Cuando termines, activa VPN + MITM HTTPS y usa tus apps."
                        )
                        .setPositiveButton("Abrir Ajustes Seguridad") { _, _ ->
                            try { startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS)) } catch (_: Exception) {}
                        }
                        .setNegativeButton("Cerrar", null)
                        .show()
                } else if (der != null) {
                    try {
                        @Suppress("DEPRECATION")
                        val installIntent = KeyChain.createInstallIntent().apply {
                            putExtra(KeyChain.EXTRA_NAME, "NexusScope Pro Root CA")
                            putExtra(KeyChain.EXTRA_CERTIFICATE, der)
                        }
                        startActivity(installIntent)
                    } catch (_: Exception) {
                        startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS))
                    }
                }
            }
        }
    }

    private fun showSslPinningDialog() {
        val pinned = ScopeRepository.getPinnedHosts()
        val pinnedText = if (pinned.isEmpty()) "Ningún host bloqueado todavía." else pinned.joinToString("\n• ", prefix = "• ")
        AlertDialog.Builder(this)
            .setTitle("Cómo desencriptar apps Android 7+ (ej. Sticker.ly)")
            .setMessage(
                "Android bloquea por defecto que apps como Sticker.ly confíen en certificados de usuario.\n\n" +
                    "1. Instala NexusScopeCA.crt con el botón naranja.\n" +
                    "2. En MT Manager, extrae el APK de la app (ej. Sticker.ly), abre 'Function' → 'Enable User CA / Network Security Config' (o añade <certificates src=\"user\"/> en network_security_config.xml) y reinstala el APK parcheado.\n" +
                    "3. Activa VPN + MITM HTTPS en NexusScope y entra a la app: verás en vivo cada POST/GET, headers reales, tokens, JSON e imágenes.\n\n" +
                    "Hosts con SSL Pinning detectados ahora:\n$pinnedText"
            )
            .setPositiveButton("Parchear SSL de APK") { _, _ ->
                showOnDeviceSslPatcherPicker()
            }
            .setNeutralButton("Herramientas Pro") { _, _ ->
                showProToolsDialog()
            }
            .setNegativeButton("Cerrar", null)
            .show()
    }

    private fun showProToolsDialog() {
        val options = arrayOf(
            "1. Evitar Suspensión Profunda (Batería sin restricciones)",
            "2. Puppeteer Web Headless (extraer APIs/Cookies de una URL)",
            "3. Parchear SSL Unpinning de un APK instalado",
            "4. Limpiar bypass SSL y reintentar hosts"
        )
        AlertDialog.Builder(this)
            .setTitle("NexusScope Pro v27 · Herramientas")
            .setItems(options) { _, which ->
                when (which) {
                    0 -> requestIgnoreBatteryOptimization()
                    1 -> showOnDemandPuppeteerDialog()
                    2 -> showOnDeviceSslPatcherPicker()
                    3 -> {
                        if (ScopeRepository.vpnRunning.get()) {
                            startService(Intent(this, NexusVpnService::class.java).setAction(NexusVpnService.ACTION_RESET_PINNED))
                        }
                        toast("Lista de bypass SSL limpiada")
                    }
                }
            }
            .setNegativeButton("Cerrar", null)
            .show()
    }

    private fun requestIgnoreBatteryOptimization() {
        try {
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
            if (pm != null && pm.isIgnoringBatteryOptimizations(packageName)) {
                toast("NexusScope ya está excluido de suspensión profunda ✓")
                return
            }
            val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                data = Uri.parse("package:$packageName")
            }
            startActivity(intent)
        } catch (_: Throwable) {
            try {
                startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            } catch (_: Throwable) {
                toast("Abre Ajustes → Batería → NexusScope → Sin restricciones")
            }
        }
    }

    private fun showOnDemandPuppeteerDialog() {
        val input = EditText(this).apply {
            hint = "https://m.seekee.ai"
            val activeHost = ScopeRepository.getPinnedHosts().firstOrNull { !SdkNoiseFilter.isAdOrSdkHost(it) }
            if (!activeHost.isNullOrBlank()) setText("https://$activeHost")
        }
        AlertDialog.Builder(this)
            .setTitle("Puppeteer Headless (Sin congelar apps)")
            .setMessage("Ejecuta 1 sesión controlada de Chromium headless sobre esta URL para extraer fetch/XHR, cookies y tokens:")
            .setView(input)
            .setPositiveButton("Extraer ahora") { _, _ ->
                var url = input.text?.toString()?.trim().orEmpty()
                if (url.isNotBlank() && !url.startsWith("http", true)) url = "https://$url"
                if (url.startsWith("http", true)) {
                    val pkg = ScopeRepository.activeForegroundPackage.value.ifBlank { "web.puppeteer" }
                    val lbl = ScopeRepository.activeForegroundLabel.value.ifBlank { "Puppeteer Web" }
                    HeadlessWebPuppeteerEngine.enqueueTarget(
                        context = applicationContext,
                        url = url,
                        packageName = pkg,
                        appName = lbl,
                        autoScrollSteps = 3,
                        force = true
                    )
                    toast("Puppeteer extrayendo $url (8s)...")
                }
            }
            .setNegativeButton("Cancelar", null)
            .show()
    }

    private fun showOnDeviceSslPatcherPicker() {
        val candidates = allInstalledApps.filter { !it.isSystem }
        if (candidates.isEmpty()) {
            toast("No hay apps de usuario cargadas todavia")
            return
        }
        val labels = candidates.map { "${it.appName} (${it.packageName})" }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("Parchear SSL Unpinning (Sin Root / Sin PC)")
            .setItems(labels) { _, which ->
                val target = candidates[which]
                toast("Parcheando SSL y re-firmando ${target.appName}... espera")
                uiScope.launch(Dispatchers.IO) {
                    try {
                        val outDir = File(getExternalFilesDir(null) ?: filesDir, "patched_apks")
                        val res = OnDeviceSslPatcher.patchInstalledApp(applicationContext, target.packageName, outDir)
                        withContext(Dispatchers.Main) {
                            AlertDialog.Builder(this@MainActivity)
                                .setTitle("APK SSL Parcheado Listo")
                                .setMessage(
                                    "App: ${target.appName}\n" +
                                        "DEX procesados: ${res.dexFilesProcessed}\n" +
                                        "Metodos SSL parcheados: ${res.patchedMethods}\n" +
                                        "Split APKs firmados: ${res.splitApksSigned.size}\n" +
                                        "Archivo: ${res.signedApk.absolutePath}\n\n" +
                                        "Desinstala primero la original si cambia la firma y luego pulsa Instalar."
                                )
                                .setPositiveButton("Instalar ahora") { _, _ ->
                                    try {
                                        SplitApkInstaller.installPatchedResult(this@MainActivity, res, MainActivity::class.java)
                                        toast("Iniciando instalacion de ${target.appName} sin SSL Pinning")
                                    } catch (e: Throwable) {
                                        toast("Error instalando: ${e.message}")
                                    }
                                }
                                .setNegativeButton("Cerrar", null)
                                .show()
                        }
                    } catch (e: Throwable) {
                        withContext(Dispatchers.Main) {
                            toast("Error parcheando ${target.appName}: ${e.message}")
                        }
                    }
                }
            }
            .setNegativeButton("Cancelar", null)
            .show()
    }

    private fun refreshDeviceTelemetry() {
        val snap = DeviceTelemetry.collectSnapshot(this)
        tvDeviceSummary.text = "${snap.manufacturer} ${snap.model} · Android ${snap.androidVersion} (API ${snap.sdkInt}) · ${snap.networkType}"
        tvDeviceSub.text = "IP Local: ${snap.localIp} · IP Pública: ${snap.publicIp} · Bat: ${snap.batteryLevel}% (${snap.batteryTempC}°C)"
        val vpnState = if (ScopeRepository.vpnRunning.get()) "ACTIVO ✓" else "APAGADO"
        val dec = ScopeRepository.mitmDecryptedCount.get()
        val pin = ScopeRepository.getPinnedHosts().size
        val err = ScopeRepository.vpnLastError.value
        tvWifiProxyStatus.text = if (err.isNotBlank() && !ScopeRepository.vpnRunning.get()) {
            "VPN: $err"
        } else {
            "VPN: $vpnState · Dec: $dec · Caché: ${CacheCleaner.getCacheSizeBytes(this) / 1024L} KB"
        }
        tvWifiProxyStatus.setTextColor(Color.parseColor(if (ScopeRepository.vpnRunning.get()) "#3EE89A" else "#FFD166"))
        uiScope.launch {
            DeviceTelemetry.refreshPublicIp()
            val updated = DeviceTelemetry.collectSnapshot(this@MainActivity)
            tvDeviceSub.text = "IP Local: ${updated.localIp} · IP Pública: ${updated.publicIp} · Bat: ${updated.batteryLevel}% (${updated.batteryTempC}°C)"
        }
    }

    private fun observeStats() {
        uiScope.launch { ScopeRepository.entries.collectLatest { updateCounterText() } }
        uiScope.launch { ScopeRepository.cookies.collectLatest { updateCounterText() } }
        uiScope.launch { ScopeRepository.media.collectLatest { updateCounterText() } }
        uiScope.launch { ScopeRepository.vpnRunningFlow.collectLatest { refreshDeviceTelemetry(); refreshToggleButton() } }
        uiScope.launch { ScopeRepository.vpnLastError.collectLatest { refreshDeviceTelemetry() } }
        uiScope.launch {
            ScopeRepository.savedApks.collectLatest { list ->
                llSavedSection.visibility = if (list.isEmpty()) View.GONE else View.VISIBLE
                tvSavedHeader.text = "APKS GUARDADOS (${list.size}) · TOCA PARA VER SUS DATOS"
                savedApksAdapter.submit(list, packageManager)
            }
        }
    }

    private fun updateCounterText() {
        val now = System.currentTimeMillis()
        if (now - lastUiCounterUpdateAt < 450L) return
        lastUiCounterUpdateAt = now
        val list = ScopeRepository.entries.value
        val live = list.count { "LIVE" in it.tags }
        val apis = list.count { "API" in it.tags && "NOISE" !in it.tags }
        val hdrs = ScopeRepository.headers.value.size
        val tokens = ScopeRepository.collectAllTokens().size
        val media = ScopeRepository.media.value.size
        tvLiveCounters.text = "${list.size} reqs · $live live · $apis APIs · $hdrs hdrs · $tokens tokens · $media media"
        refreshToggleButton()
    }

    private fun refreshPermissionBadges() {
        val hasOverlay = Settings.canDrawOverlays(this)
        btnPermOverlay.text = if (hasOverlay) "Flotante: OK" else "Flotante: Activar"
        btnPermOverlay.setTextColor(Color.parseColor(if (hasOverlay) "#3EE89A" else "#FFD166"))

        val hasUsage = hasUsageStatsPermission()
        btnPermUsage.text = if (hasUsage) "Uso: OK" else "Uso: Activar"
        btnPermUsage.setTextColor(Color.parseColor(if (hasUsage) "#3EE89A" else "#FFD166"))

        val hasScreen = isScreenObserverEnabled()
        btnPermScreen.text = if (hasScreen) "Pantalla: OK" else "Pantalla: Activar"
        btnPermScreen.setTextColor(Color.parseColor(if (hasScreen) "#3EE89A" else "#FFD166"))
    }

    private fun refreshToggleButton() {
        btnToggleFloating.text = if (ScopeRepository.floatingActive.get()) {
            "DETENER MENU FLOTANTE + VPN MITM"
        } else {
            "ACTIVAR MENU FLOTANTE + VPN MITM EN VIVO"
        }
    }

    private fun isScreenObserverEnabled(): Boolean {
        if (ScopeRepository.screenObserverRunning.get()) return true
        return try {
            val enabled = Settings.Secure.getString(contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) ?: ""
            enabled.contains(packageName, ignoreCase = true)
        } catch (_: Exception) {
            false
        }
    }

    private fun hasUsageStatsPermission(): Boolean {
        val appOps = getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), packageName)
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), packageName)
        }
        return mode == AppOpsManager.MODE_ALLOWED
    }

    private fun startInspectorFlow() {
        if (!Settings.canDrawOverlays(this)) {
            toast("Primero activa el permiso de ventana flotante")
            startActivity(Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$packageName")))
            return
        }
        ContextCompat.startForegroundService(this, Intent(this, FloatingScopeService::class.java))
        ScopeRepository.floatingActive.set(true)
        refreshToggleButton()
        if (ScopeRepository.vpnEnabled.get()) {
            requestAndStartVpn()
        }
        toast("Menú flotante + VPN MITM activados")
    }

    private fun requestAndStartVpn() {
        val prep = VpnService.prepare(this)
        if (prep != null) vpnPermissionLauncher.launch(prep) else startVpnService()
    }

    private fun startVpnService() {
        ContextCompat.startForegroundService(this, Intent(this, NexusVpnService::class.java))
        refreshDeviceTelemetry()
    }

    private fun stopVpnService() {
        startService(Intent(this, NexusVpnService::class.java).setAction(NexusVpnService.ACTION_STOP))
        refreshDeviceTelemetry()
    }

    private fun openOverlayOnTab(tabId: String) {
        if (!Settings.canDrawOverlays(this)) return
        val intent = Intent(this, FloatingScopeService::class.java).apply {
            action = FloatingScopeService.ACTION_SHOW_PANEL
            putExtra(FloatingScopeService.EXTRA_OPEN_TAB, tabId)
        }
        ContextCompat.startForegroundService(this, intent)
        ScopeRepository.floatingActive.set(true)
        refreshToggleButton()
    }

    private fun stopAllServices() {
        startService(Intent(this, FloatingScopeService::class.java).setAction(FloatingScopeService.ACTION_STOP))
        stopVpnService()
        ScopeRepository.floatingActive.set(false)
        refreshToggleButton()
        toast("NexusScope detenido")
    }

    private fun loadInstalledApps() {
        uiScope.launch(Dispatchers.IO) {
            val pm = packageManager
            val packages = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0))
            else { @Suppress("DEPRECATION") pm.getInstalledPackages(0) }
            val list = packages.mapNotNull { pi ->
                val ai = pi.applicationInfo ?: return@mapNotNull null
                if (pi.packageName == packageName) return@mapNotNull null
                val isSys = DeviceFilter.isDeviceOrSystemPackage(pi.packageName, ai)
                InstalledAppInfo(pi.packageName, pm.getApplicationLabel(ai)?.toString()?.ifBlank { pi.packageName } ?: pi.packageName, pi.versionName ?: "1.0", ai.publicSourceDir ?: ai.sourceDir ?: "", isSys, try { pm.getApplicationIcon(ai) } catch (_: Exception) { null })
            }.sortedWith(compareBy<InstalledAppInfo> { it.isSystem }.thenBy { it.appName.lowercase() })

            withContext(Dispatchers.Main) {
                allInstalledApps = list
                filterAppsList(etSearchApps.text?.toString() ?: "")
            }
        }
    }

    private fun filterAppsList(query: String) {
        val q = query.trim().lowercase()
        val onlyUser = ScopeRepository.onlyUserApps.get()
        val filtered = allInstalledApps.filter { app ->
            if (onlyUser && app.isSystem && q.isEmpty()) return@filter false
            q.isEmpty() || app.appName.lowercase().contains(q) || app.packageName.lowercase().contains(q)
        }
        appsAdapter.submit(filtered)
    }

    private fun scanSingleApp(app: InstalledAppInfo) {
        ScopeRepository.setActiveForegroundApp(app.packageName, app.appName)
        toast("Extrayendo APIs, media, headers y creador de ${app.appName}...")
        uiScope.launch(Dispatchers.IO) {
            val summary = ApkExtractor.scanInstalledPackage(applicationContext, app.packageName, forceRescan = true)
            ContinuousLiveCollector.onLiveInteraction(applicationContext, app.packageName, app.appName)
            withContext(Dispatchers.Main) {
                if (summary != null) {
                    toast("${summary.appName}: ${summary.apisCount} APIs · ${summary.headersCount} hdrs · ${summary.mediaCount} media")
                    openOverlayOnTab("api")
                } else {
                    toast("No se pudo analizar ${app.appName}")
                }
            }
        }
    }

    private fun launchTargetApp(app: InstalledAppInfo) {
        ScopeRepository.setActiveForegroundApp(app.packageName, app.appName)
        if (Settings.canDrawOverlays(this) && !ScopeRepository.floatingActive.get()) {
            startInspectorFlow()
        }
        uiScope.launch(Dispatchers.IO) {
            ApkExtractor.scanInstalledPackage(applicationContext, app.packageName, forceRescan = false)
        }
        val launch = packageManager.getLaunchIntentForPackage(app.packageName)
        if (launch != null) startActivity(launch) else toast("Esta app no tiene pantalla principal")
    }

    private fun openSavedApkData(item: SavedSessionsStore.SavedApkIndexItem) {
        uiScope.launch(Dispatchers.IO) {
            val snap = SavedSessionsStore.loadPackageSnapshot(applicationContext, item.packageName)
            if (snap != null) {
                SavedSessionsStore.applySnapshotToRepository(snap)
                ScopeRepository.setActiveForegroundApp(item.packageName, item.appName)
            }
            withContext(Dispatchers.Main) {
                if (!Settings.canDrawOverlays(this@MainActivity)) {
                    toast("Activa el permiso Flotante para abrir el panel de ${item.appName}")
                    startActivity(Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$packageName")))
                } else {
                    val intent = Intent(this@MainActivity, FloatingScopeService::class.java).apply {
                        action = FloatingScopeService.ACTION_SHOW_PANEL
                        putExtra(FloatingScopeService.EXTRA_OPEN_TAB, "all")
                        putExtra(FloatingScopeService.EXTRA_FILTER_PKG, item.packageName)
                    }
                    ContextCompat.startForegroundService(this@MainActivity, intent)
                    ScopeRepository.floatingActive.set(true)
                    refreshToggleButton()
                }
            }
        }
    }

    private fun exportSavedApkJson(item: SavedSessionsStore.SavedApkIndexItem) {
        uiScope.launch(Dispatchers.IO) {
            val snap = SavedSessionsStore.loadPackageSnapshot(applicationContext, item.packageName)
            if (snap != null) SavedSessionsStore.applySnapshotToRepository(snap)
            val safeName = item.appName.replace(Regex("[^A-Za-z0-9_-]"), "_")
            val path = ScopeRepository.exportToDownloads(
                applicationContext,
                "nexusscope-${safeName}-${System.currentTimeMillis()}.json",
                "application/json",
                ScopeRepository.buildJsonReport(item.packageName)
            )
            withContext(Dispatchers.Main) {
                toast(if (path != null) "JSON de ${item.appName} en $path" else "Error exportando JSON")
            }
        }
    }

    private fun deleteSavedApk(item: SavedSessionsStore.SavedApkIndexItem) {
        uiScope.launch(Dispatchers.IO) {
            SavedSessionsStore.deletePackageSnapshot(applicationContext, item.packageName)
            ScopeRepository.refreshSavedApksIndex(applicationContext)
            withContext(Dispatchers.Main) { toast("${item.appName} eliminado de guardados") }
        }
    }

    private fun toast(msg: String) { Toast.makeText(this, msg, Toast.LENGTH_SHORT).show() }

    companion object {
        const val EXTRA_START_VPN = "extra_start_vpn"
    }

    private fun showAppQuickActions(app: InstalledAppInfo) {
        val opts = arrayOf(
            "1. Extraer TODO (DEX + .so + Rutas + Keys)",
            "2. Parchear SSL Unpinning e Instalar (Sin Root)",
            "3. Abrir App con VPN + Overlay"
        )
        AlertDialog.Builder(this)
            .setTitle("${app.appName} (${app.packageName})")
            .setItems(opts) { _, which ->
                when (which) {
                    0 -> scanSingleApp(app)
                    1 -> patchSingleAppSsl(app)
                    2 -> launchTargetApp(app)
                }
            }
            .setNegativeButton("Cerrar", null)
            .show()
    }

    private fun patchSingleAppSsl(target: InstalledAppInfo) {
        toast("Parcheando SSL y re-firmando ${target.appName}... espera")
        uiScope.launch(Dispatchers.IO) {
            try {
                val outDir = File(getExternalFilesDir(null) ?: filesDir, "patched_apks")
                val res = OnDeviceSslPatcher.patchInstalledApp(applicationContext, target.packageName, outDir)
                withContext(Dispatchers.Main) {
                    AlertDialog.Builder(this@MainActivity)
                        .setTitle("APK SSL Parcheado Listo")
                        .setMessage(
                            "App: ${target.appName}\n" +
                                "DEX procesados: ${res.dexFilesProcessed}\n" +
                                "Metodos SSL parcheados: ${res.patchedMethods}\n" +
                                "Split APKs firmados: ${res.splitApksSigned.size}\n" +
                                "Archivo: ${res.signedApk.absolutePath}\n\n" +
                                "Desinstala primero la original si cambia la firma y luego pulsa Instalar."
                        )
                        .setPositiveButton("Instalar ahora") { _, _ ->
                            try {
                                SplitApkInstaller.installPatchedResult(this@MainActivity, res, MainActivity::class.java)
                                toast("Iniciando instalacion de ${target.appName} sin SSL Pinning")
                            } catch (e: Throwable) {
                                toast("Error instalando: ${e.message}")
                            }
                        }
                        .setNegativeButton("Cerrar", null)
                        .show()
                }
            } catch (e: Throwable) {
                withContext(Dispatchers.Main) {
                    toast("Error parcheando ${target.appName}: ${e.message}")
                }
            }
        }
    }

    private class InstalledAppsAdapter(
        private val onScanClick: (InstalledAppInfo) -> Unit,
        private val onOpenClick: (InstalledAppInfo) -> Unit,
        private val onLongClick: (InstalledAppInfo) -> Unit
    ) : RecyclerView.Adapter<InstalledAppsAdapter.VH>() {

        private var items: List<InstalledAppInfo> = emptyList()
        fun submit(list: List<InstalledAppInfo>) { items = list; notifyDataSetChanged() }
        override fun getItemCount(): Int = items.size
        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH = VH(LayoutInflater.from(parent.context).inflate(R.layout.item_installed_app, parent, false))

        override fun onBindViewHolder(holder: VH, position: Int) {
            val app = items[position]
            holder.ivIcon.setImageDrawable(app.icon)
            holder.tvName.text = app.appName
            holder.tvPkg.text = "${app.packageName} · v${app.versionName}"
            UiEffects.attachSpringClick(holder.btnScan)
            UiEffects.attachSpringClick(holder.btnOpen)
            holder.btnScan.setOnClickListener { onScanClick(app) }
            holder.btnOpen.setOnClickListener { onOpenClick(app) }
            holder.itemView.setOnLongClickListener { onLongClick(app); true }
        }

        class VH(itemView: View) : RecyclerView.ViewHolder(itemView) {
            val ivIcon: ImageView = itemView.findViewById(R.id.ivAppIcon)
            val tvName: TextView = itemView.findViewById(R.id.tvAppName)
            val tvPkg: TextView = itemView.findViewById(R.id.tvAppPkg)
            val btnOpen: TextView = itemView.findViewById(R.id.btnOpenApp)
            val btnScan: TextView = itemView.findViewById(R.id.btnScanApp)
        }
    }

    private class SavedApksAdapter(
        private val onOpen: (SavedSessionsStore.SavedApkIndexItem) -> Unit,
        private val onExportJson: (SavedSessionsStore.SavedApkIndexItem) -> Unit,
        private val onDelete: (SavedSessionsStore.SavedApkIndexItem) -> Unit
    ) : RecyclerView.Adapter<SavedApksAdapter.VH>() {

        private var items: List<SavedSessionsStore.SavedApkIndexItem> = emptyList()
        private var pm: PackageManager? = null

        fun submit(list: List<SavedSessionsStore.SavedApkIndexItem>, packageManager: PackageManager) {
            items = list
            pm = packageManager
            notifyDataSetChanged()
        }

        override fun getItemCount(): Int = items.size

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH =
            VH(LayoutInflater.from(parent.context).inflate(R.layout.item_saved_apk, parent, false))

        override fun onBindViewHolder(holder: VH, position: Int) {
            val item = items[position]
            holder.tvName.text = item.appName
            holder.tvPkg.text = "${item.packageName} · v${item.versionName}"
            holder.tvStats.text = "${item.totalEntries} req · ${item.liveCount} live · ${item.apisCount} API · ${item.mediaCount} med"
            val icon = try { pm?.getApplicationIcon(item.packageName) } catch (_: Exception) { null }
            if (icon != null) holder.ivIcon.setImageDrawable(icon) else holder.ivIcon.setImageResource(R.drawable.ic_nexus_hex)
            UiEffects.attachSpringClick(holder.btnOpen)
            UiEffects.attachSpringClick(holder.btnJson)
            holder.btnOpen.setOnClickListener { onOpen(item) }
            holder.btnJson.setOnClickListener { onExportJson(item) }
            holder.btnDelete.setOnClickListener { onDelete(item) }
        }

        class VH(itemView: View) : RecyclerView.ViewHolder(itemView) {
            val ivIcon: ImageView = itemView.findViewById(R.id.ivSavedIcon)
            val tvName: TextView = itemView.findViewById(R.id.tvSavedAppName)
            val tvPkg: TextView = itemView.findViewById(R.id.tvSavedPkg)
            val tvStats: TextView = itemView.findViewById(R.id.tvSavedStats)
            val btnOpen: TextView = itemView.findViewById(R.id.btnSavedOpen)
            val btnJson: TextView = itemView.findViewById(R.id.btnSavedJson)
            val btnDelete: TextView = itemView.findViewById(R.id.btnSavedDelete)
        }
    }
}
