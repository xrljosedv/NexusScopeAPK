package com.xrljosedv.nexusscope.data

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import com.xrljosedv.nexusscope.NexusScopeApp
import com.xrljosedv.nexusscope.engine.DeviceFilter
import com.xrljosedv.nexusscope.engine.DeviceTelemetry
import com.xrljosedv.nexusscope.engine.PatternEngine
import com.xrljosedv.nexusscope.model.ApkCreatorInfo
import com.xrljosedv.nexusscope.model.ApkSourceFileItem
import com.xrljosedv.nexusscope.model.AppScanSummary
import com.xrljosedv.nexusscope.model.AtlasTechItem
import com.xrljosedv.nexusscope.model.CaptureEntry
import com.xrljosedv.nexusscope.model.CookieItem
import com.xrljosedv.nexusscope.model.CorsFinding
import com.xrljosedv.nexusscope.model.DesignAssetItem
import com.xrljosedv.nexusscope.model.HeaderFinding
import com.xrljosedv.nexusscope.model.DecodedStringFinding
import com.xrljosedv.nexusscope.model.AppEnvBundle
import com.xrljosedv.nexusscope.model.ClientKeystoreFinding
import com.xrljosedv.nexusscope.model.CryptoSslFinding
import com.xrljosedv.nexusscope.engine.DeepMediaEngine
import com.xrljosedv.nexusscope.engine.RealTokenApiKeyEngine
import com.xrljosedv.nexusscope.engine.SdkNoiseFilter
import com.xrljosedv.nexusscope.model.DexConstantFinding
import com.xrljosedv.nexusscope.model.ArscResourceEntry
import com.xrljosedv.nexusscope.model.ExternalOsintInfo
import com.xrljosedv.nexusscope.model.HiddenWebFinding
import com.xrljosedv.nexusscope.model.FirstPartyApiEndpoint
import com.xrljosedv.nexusscope.model.ManifestMetaEntry
import com.xrljosedv.nexusscope.model.RealCredentialFinding
import com.xrljosedv.nexusscope.model.MtlsMethodTrace
import com.xrljosedv.nexusscope.model.MediaAssetItem
import com.xrljosedv.nexusscope.model.RecognizedAppStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import com.xrljosedv.nexusscope.model.MultipartUploadFinding
import com.xrljosedv.nexusscope.model.ScreenUiCapture
import com.xrljosedv.nexusscope.model.SignatureFinding
import com.xrljosedv.nexusscope.model.SearchQueryFinding
import com.xrljosedv.nexusscope.model.SecurityAuditItem
import com.xrljosedv.nexusscope.model.SessionIdFinding
import com.xrljosedv.nexusscope.model.SsrfFinding
import com.xrljosedv.nexusscope.model.StorageItem
import com.xrljosedv.nexusscope.model.TokenFinding
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.URI
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

object ScopeRepository {

    private const val MAX_ENTRIES = 6000
    private const val MAX_MEDIA = 1500
    private val START_TS = System.currentTimeMillis()

    private val idGenerator = AtomicLong(0L)
    private val lock = Any()

    private val entriesList = ArrayList<CaptureEntry>(512)
    private val dedupKeys = HashSet<String>(1024)
    private val mediaList = ArrayList<MediaAssetItem>(256)
    private val mediaKeys = HashSet<String>(512)
    private val headersList = ArrayList<HeaderFinding>(256)
    private val headerKeys = HashSet<String>(512)
    private val searchList = ArrayList<SearchQueryFinding>(128)
    private val searchKeys = HashSet<String>(256)
    private val cookiesList = ArrayList<CookieItem>(128)
    private val cookieKeys = HashSet<String>(256)
    private val storageList = ArrayList<StorageItem>(128)
    private val storageKeys = HashSet<String>(256)
    private val sessionIdsList = ArrayList<SessionIdFinding>(128)
    private val sessionIdKeys = HashSet<String>(256)
    private val sourceFilesList = ArrayList<ApkSourceFileItem>(256)
    private val sourceFileKeys = HashSet<String>(512)
    private val designList = ArrayList<DesignAssetItem>(128)
    private val designKeys = HashSet<String>(256)
    private val securityList = ArrayList<SecurityAuditItem>(128)
    private val securityKeys = HashSet<String>(256)
    private val corsList = ArrayList<CorsFinding>(64)
    private val corsKeys = HashSet<String>(128)
    private val ssrfList = ArrayList<SsrfFinding>(64)
    private val ssrfKeys = HashSet<String>(128)
    private val atlasList = ArrayList<AtlasTechItem>(128)
    private val atlasKeys = HashSet<String>(256)
    private val uploadsList = ArrayList<MultipartUploadFinding>(64)
    private val uploadsKeys = HashSet<String>(128)
    private val signaturesList = ArrayList<SignatureFinding>(128)
    private val signaturesKeys = HashSet<String>(256)
    private val decodedList = ArrayList<DecodedStringFinding>(128)
    private val decodedKeys = HashSet<String>(256)
    private val screenList = ArrayList<ScreenUiCapture>(256)
    private val screenKeys = HashSet<String>(512)
    private val cryptoSslList = ArrayList<CryptoSslFinding>(256)
    private val cryptoSslKeys = HashSet<String>(512)
    private val clientKeystoresList = ArrayList<ClientKeystoreFinding>(64)
    private val clientKeystoresKeys = HashSet<String>(128)
    private val dexConstantsList = ArrayList<DexConstantFinding>(256)
    private val dexConstantsKeys = HashSet<String>(512)
    private val mtlsTracesList = ArrayList<MtlsMethodTrace>(128)
    private val mtlsTracesKeys = HashSet<String>(256)
    private val firstPartyEpsList = ArrayList<FirstPartyApiEndpoint>(256)
    private val firstPartyEpsKeys = HashSet<String>(512)
    private val realCredsList = ArrayList<RealCredentialFinding>(256)
    private val realCredsKeys = HashSet<String>(512)
    private val manifestMetaList = ArrayList<ManifestMetaEntry>(128)
    private val manifestMetaKeys = HashSet<String>(256)
    private val arscResList = ArrayList<ArscResourceEntry>(256)
    private val arscResKeys = HashSet<String>(512)
    private val hiddenWebList = ArrayList<HiddenWebFinding>(256)
    private val hiddenWebKeys = HashSet<String>(512)
    private val espFeedList = ArrayList<String>(40)

    private val creatorsMap = ConcurrentHashMap<String, ApkCreatorInfo>()
    private val externalOsintMap = ConcurrentHashMap<String, ExternalOsintInfo>()
    private val recognizedAppsMap = ConcurrentHashMap<String, RecognizedAppStatus>()
    private val bgScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val dirtyEntries = AtomicBoolean(false)
    private val dirtyMedia = AtomicBoolean(false)
    private val dirtyScreen = AtomicBoolean(false)
    private val dirtyAux = AtomicBoolean(false)
    private val flusherStarted = AtomicBoolean(false)
    private val scannedPackages = ConcurrentHashMap<String, AppScanSummary>()
    private val scanningNow = ConcurrentHashMap.newKeySet<String>()

    val isPaused = AtomicBoolean(false)
    val autoScanApps = AtomicBoolean(true)
    val liveProbeEnabled = AtomicBoolean(true)
    val wifiProxyEnabled = AtomicBoolean(true)
    val wifiProxyRunning = AtomicBoolean(false)
    val vpnEnabled = AtomicBoolean(true)
    val vpnRunning = AtomicBoolean(false)
    val mitmHttpsEnabled = AtomicBoolean(true)
    val screenObserverRunning = AtomicBoolean(false)
    val overlayPanelOpen = AtomicBoolean(false)
    val espEnabled = AtomicBoolean(true)
    val mitmDecryptedCount = AtomicLong(0L)
    private val pinnedHostsSet = ConcurrentHashMap.newKeySet<String>()
    val onlyUserApps = AtomicBoolean(true)
    val deepNativeScan = AtomicBoolean(false)
    val floatingActive = AtomicBoolean(false)
    val lightTheme = AtomicBoolean(false)

    private val _entries = MutableStateFlow<List<CaptureEntry>>(emptyList())
    val entries: StateFlow<List<CaptureEntry>> = _entries.asStateFlow()

    private val _summaries = MutableStateFlow<List<AppScanSummary>>(emptyList())
    val summaries: StateFlow<List<AppScanSummary>> = _summaries.asStateFlow()

    private val _creators = MutableStateFlow<List<ApkCreatorInfo>>(emptyList())
    val creators: StateFlow<List<ApkCreatorInfo>> = _creators.asStateFlow()

    private val _media = MutableStateFlow<List<MediaAssetItem>>(emptyList())
    val media: StateFlow<List<MediaAssetItem>> = _media.asStateFlow()

    private val _headers = MutableStateFlow<List<HeaderFinding>>(emptyList())
    val headers: StateFlow<List<HeaderFinding>> = _headers.asStateFlow()

    private val _searchQueries = MutableStateFlow<List<SearchQueryFinding>>(emptyList())
    val searchQueries: StateFlow<List<SearchQueryFinding>> = _searchQueries.asStateFlow()

    private val _cookies = MutableStateFlow<List<CookieItem>>(emptyList())
    val cookies: StateFlow<List<CookieItem>> = _cookies.asStateFlow()

    private val _storage = MutableStateFlow<List<StorageItem>>(emptyList())
    val storage: StateFlow<List<StorageItem>> = _storage.asStateFlow()

    private val _sessionIds = MutableStateFlow<List<SessionIdFinding>>(emptyList())
    val sessionIds: StateFlow<List<SessionIdFinding>> = _sessionIds.asStateFlow()

    private val _sourceFiles = MutableStateFlow<List<ApkSourceFileItem>>(emptyList())
    val sourceFiles: StateFlow<List<ApkSourceFileItem>> = _sourceFiles.asStateFlow()

    private val _designAssets = MutableStateFlow<List<DesignAssetItem>>(emptyList())
    val designAssets: StateFlow<List<DesignAssetItem>> = _designAssets.asStateFlow()

    private val _securityAudits = MutableStateFlow<List<SecurityAuditItem>>(emptyList())
    val securityAudits: StateFlow<List<SecurityAuditItem>> = _securityAudits.asStateFlow()

    private val _corsFindings = MutableStateFlow<List<CorsFinding>>(emptyList())
    val corsFindings: StateFlow<List<CorsFinding>> = _corsFindings.asStateFlow()

    private val _ssrfFindings = MutableStateFlow<List<SsrfFinding>>(emptyList())
    val ssrfFindings: StateFlow<List<SsrfFinding>> = _ssrfFindings.asStateFlow()

    private val _atlasItems = MutableStateFlow<List<AtlasTechItem>>(emptyList())
    val atlasItems: StateFlow<List<AtlasTechItem>> = _atlasItems.asStateFlow()

    private val _uploads = MutableStateFlow<List<MultipartUploadFinding>>(emptyList())
    val uploads: StateFlow<List<MultipartUploadFinding>> = _uploads.asStateFlow()

    private val _signatures = MutableStateFlow<List<SignatureFinding>>(emptyList())
    val signatures: StateFlow<List<SignatureFinding>> = _signatures.asStateFlow()

    private val _decodedStrings = MutableStateFlow<List<DecodedStringFinding>>(emptyList())
    val decodedStrings: StateFlow<List<DecodedStringFinding>> = _decodedStrings.asStateFlow()

    private val _screenCaptures = MutableStateFlow<List<ScreenUiCapture>>(emptyList())
    val screenCaptures: StateFlow<List<ScreenUiCapture>> = _screenCaptures.asStateFlow()

    private val _cryptoSslFindings = MutableStateFlow<List<CryptoSslFinding>>(emptyList())
    val cryptoSslFindings: StateFlow<List<CryptoSslFinding>> = _cryptoSslFindings.asStateFlow()

    private val _clientKeystores = MutableStateFlow<List<ClientKeystoreFinding>>(emptyList())
    val clientKeystores: StateFlow<List<ClientKeystoreFinding>> = _clientKeystores.asStateFlow()

    private val _dexConstants = MutableStateFlow<List<DexConstantFinding>>(emptyList())
    val dexConstants: StateFlow<List<DexConstantFinding>> = _dexConstants.asStateFlow()

    private val _mtlsMethodTraces = MutableStateFlow<List<MtlsMethodTrace>>(emptyList())
    val mtlsMethodTraces: StateFlow<List<MtlsMethodTrace>> = _mtlsMethodTraces.asStateFlow()

    private val _firstPartyEndpoints = MutableStateFlow<List<FirstPartyApiEndpoint>>(emptyList())
    val firstPartyEndpoints: StateFlow<List<FirstPartyApiEndpoint>> = _firstPartyEndpoints.asStateFlow()

    private val _realCredentials = MutableStateFlow<List<RealCredentialFinding>>(emptyList())
    val realCredentials: StateFlow<List<RealCredentialFinding>> = _realCredentials.asStateFlow()

    private val _manifestMetadata = MutableStateFlow<List<ManifestMetaEntry>>(emptyList())
    val manifestMetadata: StateFlow<List<ManifestMetaEntry>> = _manifestMetadata.asStateFlow()

    private val _arscResources = MutableStateFlow<List<ArscResourceEntry>>(emptyList())
    val arscResources: StateFlow<List<ArscResourceEntry>> = _arscResources.asStateFlow()

    private val _externalOsint = MutableStateFlow<List<ExternalOsintInfo>>(emptyList())
    val externalOsint: StateFlow<List<ExternalOsintInfo>> = _externalOsint.asStateFlow()

    private val _hiddenWebFindings = MutableStateFlow<List<HiddenWebFinding>>(emptyList())
    val hiddenWebFindings: StateFlow<List<HiddenWebFinding>> = _hiddenWebFindings.asStateFlow()

    private val _espFeed = MutableStateFlow<List<String>>(emptyList())
    val espFeed: StateFlow<List<String>> = _espFeed.asStateFlow()

    private val _activeForegroundPackage = MutableStateFlow("")
    val activeForegroundPackage: StateFlow<String> = _activeForegroundPackage.asStateFlow()

    private val _savedApks = MutableStateFlow<List<SavedSessionsStore.SavedApkIndexItem>>(emptyList())
    val savedApks: StateFlow<List<SavedSessionsStore.SavedApkIndexItem>> = _savedApks.asStateFlow()

    private val lastAutoSaveMap = ConcurrentHashMap<String, Long>()

    private val _activeForegroundLabel = MutableStateFlow("Detectando APK...")
    val activeForegroundLabel: StateFlow<String> = _activeForegroundLabel.asStateFlow()

    private val _vpnRunningFlow = MutableStateFlow(false)
    val vpnRunningFlow: StateFlow<Boolean> = _vpnRunningFlow.asStateFlow()

    private val _vpnLastError = MutableStateFlow("")
    val vpnLastError: StateFlow<String> = _vpnLastError.asStateFlow()

    private val _recognizedApps = MutableStateFlow<List<RecognizedAppStatus>>(emptyList())
    val recognizedApps: StateFlow<List<RecognizedAppStatus>> = _recognizedApps.asStateFlow()

    fun flushNow() {
        bgScope.launch {
            try {
                val snap = synchronized(lock) {
                    dirtyEntries.set(false)
                    dirtyMedia.set(false)
                    dirtyScreen.set(false)
                    dirtyAux.set(false)
                    entriesList.toList()
                }
                _entries.value = snap
                rebuildRecognizedAppsLocked(snap)
                synchronized(lock) {
                    _media.value = mediaList.toList()
                    _screenCaptures.value = screenList.toList()
                    _headers.value = headersList.toList()
                    _searchQueries.value = searchList.toList()
                    _cookies.value = cookiesList.toList()
                    _storage.value = storageList.toList()
                    _sessionIds.value = sessionIdsList.toList()
                    _uploads.value = uploadsList.toList()
                    _signatures.value = signaturesList.toList()
                    _decodedStrings.value = decodedList.toList()
                    _securityAudits.value = securityList.toList()
                    _corsFindings.value = corsList.toList()
                    _ssrfFindings.value = ssrfList.toList()
                    _atlasItems.value = atlasList.toList()
                    _cryptoSslFindings.value = cryptoSslList.toList()
                    _clientKeystores.value = clientKeystoresList.toList()
                    _dexConstants.value = dexConstantsList.toList()
                    _mtlsMethodTraces.value = mtlsTracesList.toList()
                    _firstPartyEndpoints.value = firstPartyEpsList.toList()
                    _realCredentials.value = realCredsList.toList()
                    _manifestMetadata.value = manifestMetaList.toList()
                    _arscResources.value = arscResList.toList()
                    _hiddenWebFindings.value = hiddenWebList.toList()
                }
            } catch (_: Throwable) {}
        }
    }

    fun trimMemoryKeepRecent() {
        synchronized(lock) {
            while (entriesList.size > 900) entriesList.removeAt(0)
            while (mediaList.size > 300) mediaList.removeAt(0)
            while (screenList.size > 180) screenList.removeAt(0)
            while (cryptoSslList.size > 200) cryptoSslList.removeAt(0)
            if (dedupKeys.size > 1800) dedupKeys.clear()
            if (mediaKeys.size > 800) mediaKeys.clear()
            if (screenKeys.size > 500) screenKeys.clear()
            dirtyEntries.set(true)
            dirtyMedia.set(true)
            dirtyScreen.set(true)
        }
    }

    private fun ensureFlusherRunning() {
        if (!flusherStarted.compareAndSet(false, true)) return
        bgScope.launch {
            while (true) {
                delay(420L)
                try {
                    if (dirtyEntries.compareAndSet(true, false)) {
                        val snap = synchronized(lock) { entriesList.toList() }
                        _entries.value = snap
                        rebuildRecognizedAppsLocked(snap)
                    }
                    if (dirtyMedia.compareAndSet(true, false)) {
                        _media.value = synchronized(lock) { mediaList.toList() }
                    }
                    if (dirtyScreen.compareAndSet(true, false)) {
                        _screenCaptures.value = synchronized(lock) { screenList.toList() }
                    }
                    if (dirtyAux.compareAndSet(true, false)) {
                        synchronized(lock) {
                            _headers.value = headersList.toList()
                            _searchQueries.value = searchList.toList()
                            _cookies.value = cookiesList.toList()
                            _storage.value = storageList.toList()
                            _sessionIds.value = sessionIdsList.toList()
                            _uploads.value = uploadsList.toList()
                            _signatures.value = signaturesList.toList()
                            _decodedStrings.value = decodedList.toList()
                            _securityAudits.value = securityList.toList()
                            _corsFindings.value = corsList.toList()
                            _ssrfFindings.value = ssrfList.toList()
                            _atlasItems.value = atlasList.toList()
                            _cryptoSslFindings.value = cryptoSslList.toList()
                    _clientKeystores.value = clientKeystoresList.toList()
                    _dexConstants.value = dexConstantsList.toList()
                    _mtlsMethodTraces.value = mtlsTracesList.toList()
                    _firstPartyEndpoints.value = firstPartyEpsList.toList()
                    _realCredentials.value = realCredsList.toList()
                    _manifestMetadata.value = manifestMetaList.toList()
                    _arscResources.value = arscResList.toList()
                    _hiddenWebFindings.value = hiddenWebList.toList()
                        }
                    }
                } catch (_: Throwable) {
                }
            }
        }
    }

    private fun rebuildRecognizedAppsLocked(snapshot: List<CaptureEntry>) {
        val activePkg = _activeForegroundPackage.value
        val byPkg = HashMap<String, Pair<Int, Int>>()
        val names = HashMap<String, String>()
        for (e in snapshot) {
            if (e.packageName.isBlank() || e.packageName == "playground" || e.packageName == "live.apk") continue
            val prev = byPkg[e.packageName] ?: (0 to 0)
            val liveInc = if ("LIVE" in e.tags) 1 else 0
            byPkg[e.packageName] = (prev.first + liveInc) to (prev.second + 1)
            if (e.appName.isNotBlank()) names[e.packageName] = e.appName
        }
        val now = System.currentTimeMillis()
        for ((p, counts) in byPkg) {
            val existing = recognizedAppsMap[p]
            recognizedAppsMap[p] = RecognizedAppStatus(
                packageName = p,
                appName = names[p] ?: existing?.appName ?: p,
                isOnScreen = p.equals(activePkg, true),
                liveCount = counts.first,
                totalCount = counts.second,
                lastSeenAt = existing?.lastSeenAt ?: now
            )
        }
        for (k in recognizedAppsMap.keys.toList()) {
            val cur = recognizedAppsMap[k] ?: continue
            if (cur.isOnScreen != k.equals(activePkg, true)) {
                recognizedAppsMap[k] = cur.copy(isOnScreen = k.equals(activePkg, true))
            }
        }
        _recognizedApps.value = recognizedAppsMap.values.sortedWith(
            compareByDescending<RecognizedAppStatus> { it.isOnScreen }
                .thenByDescending { it.liveCount }
                .thenByDescending { it.lastSeenAt }
        )
    }

    fun registerRecognizedApp(packageName: String, appName: String, isOnScreen: Boolean = false) {
        if (packageName.isBlank() || packageName == "playground" || packageName == "live.apk") return
        val existing = recognizedAppsMap[packageName]
        recognizedAppsMap[packageName] = RecognizedAppStatus(
            packageName = packageName,
            appName = appName.ifBlank { existing?.appName ?: packageName },
            isOnScreen = isOnScreen || packageName.equals(_activeForegroundPackage.value, true),
            liveCount = existing?.liveCount ?: 0,
            totalCount = existing?.totalCount ?: 0,
            lastSeenAt = System.currentTimeMillis()
        )
        _recognizedApps.value = recognizedAppsMap.values.sortedWith(
            compareByDescending<RecognizedAppStatus> { it.isOnScreen }
                .thenByDescending { it.liveCount }
                .thenByDescending { it.lastSeenAt }
        )
    }

    fun setVpnStatus(running: Boolean, error: String = "") {
        vpnRunning.set(running)
        _vpnRunningFlow.value = running
        _vpnLastError.value = if (running) "" else error
    }

    fun refreshSavedApksIndex(context: Context) {
        _savedApks.value = SavedSessionsStore.listSavedApks(context)
    }

    private fun maybeAutoSavePackage(packageName: String) {
        if (packageName.isBlank() || packageName == "playground" || packageName == "live.apk") return
        val now = System.currentTimeMillis()
        val prev = lastAutoSaveMap[packageName] ?: 0L
        if (now - prev >= 9000L) {
            lastAutoSaveMap[packageName] = now
            bgScope.launch {
                try {
                    SavedSessionsStore.savePackageSnapshot(NexusScopeApp.instance, packageName)
                    _savedApks.value = SavedSessionsStore.listSavedApks(NexusScopeApp.instance)
                } catch (_: Exception) {}
            }
        }
    }

    fun setActiveForegroundApp(packageName: String, appLabel: String) {
        _activeForegroundPackage.value = packageName
        _activeForegroundLabel.value = appLabel
        registerRecognizedApp(packageName, appLabel, isOnScreen = true)
    }

    fun isAlreadyScanned(packageName: String): Boolean {
        return scannedPackages.containsKey(packageName) || scanningNow.contains(packageName)
    }

    fun markScanningStart(packageName: String): Boolean = scanningNow.add(packageName)

    fun markScanningFinish(packageName: String, summary: AppScanSummary?) {
        scanningNow.remove(packageName)
        if (summary != null) {
            scannedPackages[packageName] = summary
            _summaries.value = scannedPackages.values.sortedByDescending { it.scannedAt }
        }
    }

    fun incrementMitmDecrypted() { mitmDecryptedCount.incrementAndGet() }

    fun recordPinnedHost(host: String) { pinnedHostsSet.add(host.lowercase()) }

    fun getPinnedHosts(): List<String> = pinnedHostsSet.toList().sorted()

    fun putCreatorInfo(info: ApkCreatorInfo) {
        creatorsMap[info.packageName] = info
        _creators.value = creatorsMap.values.sortedBy { it.appName.lowercase() }
    }

    fun addEntry(raw: CaptureEntry, deduplicate: Boolean = true): CaptureEntry? {
        if (isPaused.get()) return null
        if (onlyUserApps.get() && DeviceFilter.isDeviceOsNoiseUrl(raw.url)) return null
        val classified = PatternEngine.classifyEntry(raw.copy(id = idGenerator.incrementAndGet()))
        synchronized(lock) {
            if (deduplicate) {
                val key = "${classified.packageName}|${classified.method}|${classified.url}|${classified.sourceFile}"
                if (!dedupKeys.add(key)) return null
            }
            entriesList.add(classified)
            if (entriesList.size > MAX_ENTRIES) {
                entriesList.removeAt(0)
                if (dedupKeys.size > MAX_ENTRIES * 2) dedupKeys.clear()
            }
            dirtyEntries.set(true)
        }
        ensureFlusherRunning()
        extractDerivedFromEntry(classified)
        maybeAutoSavePackage(classified.packageName)
        return classified
    }

    fun addBatch(items: List<CaptureEntry>) {
        if (isPaused.get() || items.isEmpty()) return
        val filtered = if (onlyUserApps.get()) items.filterNot { DeviceFilter.isDeviceOsNoiseUrl(it.url) } else items
        if (filtered.isEmpty()) return
        val classifiedItems = filtered.map { PatternEngine.classifyEntry(it.copy(id = idGenerator.incrementAndGet())) }
        val newlyAdded = ArrayList<CaptureEntry>(classifiedItems.size)
        synchronized(lock) {
            for (item in classifiedItems) {
                val key = "${item.packageName}|${item.method}|${item.url}|${item.sourceFile}"
                if (dedupKeys.add(key)) {
                    entriesList.add(item)
                    newlyAdded.add(item)
                }
            }
            while (entriesList.size > MAX_ENTRIES) entriesList.removeAt(0)
            if (dedupKeys.size > MAX_ENTRIES * 2) dedupKeys.clear()
            if (newlyAdded.isNotEmpty()) dirtyEntries.set(true)
        }
        ensureFlusherRunning()
        newlyAdded.forEach { extractDerivedFromEntry(it) }
        newlyAdded.firstOrNull()?.let { maybeAutoSavePackage(it.packageName) }
    }

    private fun extractDerivedFromEntry(e: CaptureEntry) {
        val mediaCls = PatternEngine.classifyMediaUrl(e.url, e.respContentType)
        if (mediaCls != null && (e.url.startsWith("http://", true) || e.url.startsWith("https://", true) || e.url.startsWith("data:", true))) {
            val isB64 = e.url.startsWith("data:", true)
            val label = if (isB64) "base64_${mediaCls.second}.${mediaCls.second}" else e.url.substringBefore("?").substringAfterLast("/").ifBlank { "media.${mediaCls.second}" }
            addMedia(
                listOf(
                    MediaAssetItem(
                        id = "url|${e.url.take(180)}",
                        packageName = e.packageName,
                        appName = e.appName,
                        label = label,
                        mediaType = mediaCls.first,
                        formatExt = mediaCls.second,
                        sourceKind = if (isB64) "BASE64" else "URL",
                        urlOrEntryPath = e.url,
                        inlineData = if (isB64) e.url else ""
                    )
                )
            )
        }

        if (e.reqHeaders.isNotEmpty()) {
            addHeaders(e.reqHeaders.entries.map { (k, v) -> HeaderFinding(e.packageName, e.appName, k, v, e.sourceFile.ifEmpty { e.kind }, e.url) })
            val reqCookie = e.reqHeaders.entries.firstOrNull { it.key.equals("Cookie", true) }?.value
            if (!reqCookie.isNullOrBlank()) parseCookieString(reqCookie, e.host.ifEmpty { e.url }, e.appName, isHttpOnly = false)
        }

        if (e.respHeaders.isNotEmpty()) {
            PatternEngine.extractCors(e.appName, e.url, e.respHeaders)?.let { addCors(listOf(it)) }
            addSecurityAudits(PatternEngine.analyzeSecurityHeaders(e.appName, e.packageName, e.url, e.respHeaders))
            val setCookie = e.respHeaders.entries.firstOrNull { it.key.equals("Set-Cookie", true) }?.value
            if (!setCookie.isNullOrBlank()) parseCookieString(setCookie, e.host.ifEmpty { e.url }, e.appName, isHttpOnly = setCookie.contains("httponly", true))
        }

        PatternEngine.detectSearchQuery(e.packageName, e.appName, e.url, e.method, e.reqBody)?.let { addSearchQueries(listOf(it)) }
        val liveCreds = RealTokenApiKeyEngine.extractFromLiveEntry(e)
        if (liveCreds.isNotEmpty()) addRealCredentials(liveCreds)
        if ("LIVE" in e.tags && (e.status > 0 || "API" in e.tags)) {
            val st = if (e.status > 0) "${e.status}" else e.method
            pushEspEvent(st, "${e.appName}: ${e.url.substringAfter("://")}")
        }
        val ssrf = PatternEngine.extractSsrf(e.appName, e.url)
        if (ssrf.isNotEmpty()) addSsrf(ssrf)
        val sigs = PatternEngine.extractSignatures(e.packageName, e.appName, e.method, e.url, e.reqHeaders)
        if (sigs.isNotEmpty()) addSignatures(sigs)
        PatternEngine.parseMultipartUpload(e.packageName, e.appName, e.method, e.url, e.reqHeaders, e.reqBody, e.sourceFile.ifEmpty { e.kind })?.let { addUploads(listOf(it)) }

        val bodyBlob = "${e.reqBody}\n${e.respBody}"
        if (bodyBlob.length > 8) {
            val ids = PatternEngine.extractSessionIds(bodyBlob, e.sourceFile.ifEmpty { e.kind }, e.appName, e.packageName)
            if (ids.isNotEmpty()) addSessionIds(ids)

            for (m in PatternEngine.BASE64_DATA_URI_RE.findAll(bodyBlob)) {
                val full = m.value.take(240000)
                val cat = m.groupValues[1].uppercase()
                val ext = m.groupValues[2].lowercase().substringBefore("+")
                val mType = when {
                    ext == "svg" -> "SVG"
                    ext == "gif" -> "GIF"
                    cat == "VIDEO" -> "VIDEO"
                    cat == "AUDIO" -> "AUDIO"
                    else -> "BASE64"
                }
                addMedia(
                    listOf(
                        MediaAssetItem(
                            id = "b64|${full.hashCode()}",
                            packageName = e.packageName,
                            appName = e.appName,
                            label = "inline_${mType.lowercase()}.$ext",
                            mediaType = mType,
                            formatExt = ext,
                            sourceKind = "BASE64",
                            urlOrEntryPath = full.take(120),
                            inlineData = full,
                            sizeBytes = full.length.toLong()
                        )
                    )
                )
            }
        }
    }

    fun parseCookieString(rawCookieHeader: String, domain: String, appName: String, isHttpOnly: Boolean = false) {
        val out = ArrayList<CookieItem>()
        val ignoredAttrs = setOf("path", "domain", "expires", "max-age", "samesite", "secure", "httponly", "priority", "partitioned")
        for (part in rawCookieHeader.split(";")) {
            val eq = part.indexOf('=')
            if (eq <= 0) continue
            val name = part.substring(0, eq).trim()
            val value = part.substring(eq + 1).trim()
            if (name.isBlank() || value.isBlank() || name.lowercase() in ignoredAttrs) continue
            val isJwt = PatternEngine.isJwt(value)
            val isAuth = PatternEngine.looksLikeAuthKey(name, value)
            out.add(CookieItem(name, value, domain, isAuth, isJwt, isHttpOnly, appName))
            if (name.contains("sid", true) || name.contains("session", true) || name.contains("auth", true)) {
                addSessionIds(listOf(SessionIdFinding(name, value, if (isHttpOnly) "SESSION COOKIE (HttpOnly)" else "SESSION ID", "cookie:$domain", appName, domain)))
            }
        }
        if (out.isNotEmpty()) addCookies(out)
    }

    fun addMedia(items: List<MediaAssetItem>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                if (item.sourceKind == "URL" && DeepMediaEngine.isJunkOrAdMediaUrl(item.urlOrEntryPath, item.label)) {
                    continue
                }
                if (mediaKeys.add(item.id)) {
                    mediaList.add(item)
                    changed = true
                } else if (item.isLiveReal || item.analyzedDeep) {
                    val idx = mediaList.indexOfFirst { it.id == item.id }
                    if (idx >= 0 && (!mediaList[idx].analyzedDeep || item.analyzedDeep)) {
                        mediaList[idx] = item
                        changed = true
                    }
                }
            }
            while (mediaList.size > MAX_MEDIA) mediaList.removeAt(0)
            if (mediaKeys.size > MAX_MEDIA * 2) mediaKeys.clear()
            if (changed) { ensureFlusherRunning(); dirtyMedia.set(true) }
        }
        val realAdded = items.count { it.isLiveReal || it.sourceKind == "LIVE_BIN" }
        if (realAdded > 0) {
            val sample = items.firstOrNull { it.isLiveReal || it.sourceKind == "LIVE_BIN" } ?: items.first()
            pushEspEvent("MEDIA+$realAdded", "${sample.appName}: ${sample.contextTitle.ifBlank { sample.label }}")
        }
    }

    fun upsertMediaAnalyzed(items: List<MediaAssetItem>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val idx = mediaList.indexOfFirst { it.id == item.id }
                if (idx >= 0) {
                    mediaList[idx] = item
                    changed = true
                } else {
                    mediaKeys.add(item.id)
                    mediaList.add(item)
                    changed = true
                }
            }
            if (changed) { ensureFlusherRunning(); dirtyMedia.set(true) }
        }
    }

    fun addHeaders(items: List<HeaderFinding>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val key = "${item.packageName}|${item.name.lowercase()}|${item.value.take(120)}"
                if (headerKeys.add(key)) { headersList.add(item); changed = true }
            }
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
    }

    fun addSearchQueries(items: List<SearchQueryFinding>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val key = "${item.packageName}|${item.paramName}|${item.value}|${item.url.take(120)}"
                if (searchKeys.add(key)) { searchList.add(item); changed = true }
            }
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
    }

    fun addCookies(items: List<CookieItem>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val key = "${item.domain}|${item.name}|${item.value}"
                if (cookieKeys.add(key)) { cookiesList.add(item); changed = true }
            }
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
    }

    fun addStorageItems(items: List<StorageItem>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val key = "${item.appName}|${item.type}|${item.key}|${item.value.take(64)}"
                if (storageKeys.add(key)) { storageList.add(item); changed = true }
            }
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
    }

    fun addSessionIds(items: List<SessionIdFinding>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val key = "${item.packageName}|${item.name}|${item.value}"
                if (sessionIdKeys.add(key)) { sessionIdsList.add(item); changed = true }
            }
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
    }

    fun addSourceFiles(items: List<ApkSourceFileItem>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val key = "${item.packageName}|${item.entryPath}"
                if (sourceFileKeys.add(key)) { sourceFilesList.add(item); changed = true }
            }
            if (changed) _sourceFiles.value = sourceFilesList.toList()
        }
    }

    fun addDesignAssets(items: List<DesignAssetItem>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val key = "${item.packageName}|${item.kind}|${item.title}"
                if (designKeys.add(key)) { designList.add(item); changed = true }
            }
            if (changed) _designAssets.value = designList.toList()
        }
    }

    fun addSecurityAudits(items: List<SecurityAuditItem>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val key = "${item.packageName}|${item.label}|${item.target}"
                if (securityKeys.add(key)) { securityList.add(item); changed = true }
            }
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
    }

    fun addCors(items: List<CorsFinding>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val key = "${item.url}|${item.acao}"
                if (corsKeys.add(key)) { corsList.add(item); changed = true }
            }
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
    }

    fun addSsrf(items: List<SsrfFinding>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val key = "${item.url}|${item.param}|${item.value}"
                if (ssrfKeys.add(key)) { ssrfList.add(item); changed = true }
            }
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
    }

    fun addAtlasItems(items: List<AtlasTechItem>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val key = "${item.packageName}|${item.group}|${item.name}"
                if (atlasKeys.add(key)) { atlasList.add(item); changed = true }
            }
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
    }

    fun addUploads(items: List<MultipartUploadFinding>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val key = "${item.packageName}|${item.method}|${item.url}|${item.fileFields.joinToString(",")}"
                if (uploadsKeys.add(key)) { uploadsList.add(item); changed = true }
            }
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
    }

    fun addSignatures(items: List<SignatureFinding>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val key = "${item.packageName}|${item.kind}|${item.name}|${item.url.take(100)}"
                if (signaturesKeys.add(key)) { signaturesList.add(item); changed = true }
            }
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
    }

    fun addDecodedStrings(items: List<DecodedStringFinding>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val key = "${item.packageName}|${item.method}|${item.decodedValue.take(120)}"
                if (decodedKeys.add(key)) { decodedList.add(item); changed = true }
            }
            while (decodedList.size > 300) decodedList.removeAt(0)
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
    }

    fun addClientKeystores(items: List<ClientKeystoreFinding>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val idx = clientKeystoresList.indexOfFirst { it.id == item.id }
                if (idx >= 0) {
                    clientKeystoresList[idx] = item
                    changed = true
                } else if (clientKeystoresKeys.add(item.id)) {
                    clientKeystoresList.add(item)
                    changed = true
                }
            }
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
    }

    fun addDexConstants(items: List<DexConstantFinding>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val k = "${item.packageName}|${item.className}|${item.fieldName}|${item.value.take(80)}"
                if (dexConstantsKeys.add(k)) { dexConstantsList.add(item); changed = true }
            }
            while (dexConstantsList.size > 600) dexConstantsList.removeAt(0)
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
    }

    fun addMtlsMethodTraces(items: List<MtlsMethodTrace>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val k = "${item.packageName}|${item.className}|${item.methodName}|${item.sourceDex}"
                if (mtlsTracesKeys.add(k)) { mtlsTracesList.add(item); changed = true }
            }
            while (mtlsTracesList.size > 240) mtlsTracesList.removeAt(0)
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
    }

    fun pushEspEvent(tag: String, detail: String) {
        val clean = detail.replace("\n", " ").trim().take(92)
        if (clean.isBlank()) return
        val line = "[$tag] $clean"
        synchronized(lock) {
            if (espFeedList.lastOrNull() == line) return
            espFeedList.add(line)
            while (espFeedList.size > 30) espFeedList.removeAt(0)
            _espFeed.value = espFeedList.takeLast(8)
        }
    }

    fun addHiddenWebFindings(items: List<HiddenWebFinding>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val k = "${item.packageName}|${item.url}"
                if (hiddenWebKeys.add(k)) { hiddenWebList.add(item); changed = true }
            }
            while (hiddenWebList.size > 400) hiddenWebList.removeAt(0)
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
        items.firstOrNull()?.let { pushEspEvent(it.category.take(6), "${it.source}: ${it.url}") }
    }

    fun putExternalOsint(info: ExternalOsintInfo) {
        val existing = externalOsintMap[info.packageName]
        val merged = if (existing != null) {
            info.copy(
                discoveredCreatorProfiles = (existing.discoveredCreatorProfiles + info.discoveredCreatorProfiles).distinct(),
                discoveredSocialUrls = (existing.discoveredSocialUrls + info.discoveredSocialUrls).distinct(),
                discoveredExternalUrls = (existing.discoveredExternalUrls + info.discoveredExternalUrls).distinct(),
                screenshotUrls = (existing.screenshotUrls + info.screenshotUrls).distinct()
            )
        } else info
        externalOsintMap[info.packageName] = merged
        _externalOsint.value = externalOsintMap.values.sortedByDescending { it.fetchedAt }
        pushEspEvent("PLAY", "${info.storeTitle.ifBlank { info.appName }} · ${info.developerName.ifBlank { info.packageName }}")
    }

    fun appendOsintCreatorProfile(packageName: String, profileUrl: String) {
        if (packageName.isBlank() || profileUrl.isBlank()) return
        val existing = externalOsintMap[packageName] ?: ExternalOsintInfo(
            packageName = packageName,
            appName = _activeForegroundLabel.value.ifBlank { packageName },
            playStoreUrl = "https://play.google.com/store/apps/details?id=$packageName"
        )
        if (profileUrl !in existing.discoveredCreatorProfiles) {
            val updated = existing.copy(
                discoveredCreatorProfiles = (existing.discoveredCreatorProfiles + profileUrl).takeLast(30),
                fetchedAt = System.currentTimeMillis()
            )
            externalOsintMap[packageName] = updated
            _externalOsint.value = externalOsintMap.values.sortedByDescending { it.fetchedAt }
        }
    }

    fun addRealCredentials(items: List<RealCredentialFinding>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val k = "${item.packageName}|${item.category}|${item.value}"
                if (realCredsKeys.add(k)) { realCredsList.add(item); changed = true }
            }
            while (realCredsList.size > 600) realCredsList.removeAt(0)
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
        items.maxByOrNull { it.confidence }?.let { pushEspEvent("KEY ${it.confidence}%", "${it.provider}: ${it.value.take(36)}") }
    }

    fun addManifestMetadata(items: List<ManifestMetaEntry>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val k = "${item.packageName}|${item.tag}|${item.name}|${item.value.take(120)}"
                if (manifestMetaKeys.add(k)) { manifestMetaList.add(item); changed = true }
            }
            while (manifestMetaList.size > 400) manifestMetaList.removeAt(0)
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
    }

    fun addArscResources(items: List<ArscResourceEntry>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val k = "${item.packageName}|${item.resourceType}|${item.name}|${item.value.take(120)}"
                if (arscResKeys.add(k)) { arscResList.add(item); changed = true }
            }
            while (arscResList.size > 600) arscResList.removeAt(0)
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
    }

    fun addFirstPartyEndpoints(items: List<FirstPartyApiEndpoint>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val k = "${item.packageName}|${item.method}|${item.fullUrl}"
                if (firstPartyEpsKeys.add(k)) { firstPartyEpsList.add(item); changed = true }
            }
            while (firstPartyEpsList.size > 400) firstPartyEpsList.removeAt(0)
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
    }

    fun buildAppEnvBundle(filterPackage: String? = null): AppEnvBundle {
        val pkgF = filterPackage?.takeIf { it.isNotBlank() }
            ?: _activeForegroundPackage.value.takeIf { it.isNotBlank() }
        val scopedEntries = if (pkgF == null) _entries.value else _entries.value.filter { it.packageName.equals(pkgF, true) }
        val scopedKeystores = if (pkgF == null) _clientKeystores.value else _clientKeystores.value.filter { it.packageName.equals(pkgF, true) }
        val scopedTokens = collectAllTokens(pkgF)
        val scopedHeaders = if (pkgF == null) _headers.value else _headers.value.filter { it.packageName.equals(pkgF, true) }
        val scopedConstants = if (pkgF == null) _dexConstants.value else _dexConstants.value.filter { it.packageName.equals(pkgF, true) }
        val scopedFirstParty = if (pkgF == null) _firstPartyEndpoints.value else _firstPartyEndpoints.value.filter { it.packageName.equals(pkgF, true) }

        val appName = pkgF?.let { p ->
            _creators.value.firstOrNull { it.packageName.equals(p, true) }?.appName
                ?: scopedEntries.firstOrNull()?.appName
                ?: _activeForegroundLabel.value
        } ?: _activeForegroundLabel.value.ifBlank { "APP" }

        val appKeywords = (appName.lowercase(Locale.US).split(Regex("[^a-z0-9]+")) + (pkgF ?: "").lowercase(Locale.US).split('.'))
            .filter { it.length >= 3 && it !in setOf("com", "app", "android", "org", "net", "br", "lat", "free", "pro") }
            .distinct()

        fun firstPartyScore(url: String): Int {
            if (SdkNoiseFilter.isAdOrSdkHost(url)) return -100
            var score = 0
            val low = url.lowercase(Locale.US)
            if (appKeywords.any { low.contains(it) }) score += 50
            if (low.contains("://api.") || low.contains("/api/") || low.contains("/v1/") || low.contains("/v2/") || low.contains("/v3/") || low.contains("/v4/")) score += 20
            if (low.startsWith("https://")) score += 10
            val pathOnly = low.substringAfter("://").substringAfter("/", "")
            if (pathOnly.length >= 2) score += 12
            return score
        }

        val apiPaths = LinkedHashSet<String>()
        scopedFirstParty
            .filter { !SdkNoiseFilter.isAdOrSdkHost(it.fullUrl) }
            .sortedByDescending { firstPartyScore(it.fullUrl) }
            .forEach { if (apiPaths.size < 100) apiPaths.add(it.fullUrl) }
        scopedConstants.forEach { dc ->
            if ((dc.fieldName.contains("api", true) || dc.fieldName.contains("url", true) || dc.fieldName.contains("path", true) || dc.fieldName.contains("host", true)) &&
                (dc.value.startsWith("http://", true) || dc.value.startsWith("https://", true)) &&
                !SdkNoiseFilter.isAdOrSdkHost(dc.value)
            ) {
                apiPaths.add(dc.value)
            }
        }
        scopedEntries
            .filter { "API" in it.tags && "NOISE" !in it.tags && !SdkNoiseFilter.isAdOrSdkHost(it.url) && (it.url.startsWith("http://", true) || it.url.startsWith("https://", true)) }
            .sortedByDescending { firstPartyScore(it.url) + (if ("LIVE" in it.tags) 15 else 0) }
            .forEach { if (apiPaths.size < 100) apiPaths.add(it.url) }
        // Also include pinned first-party hosts (like api.zueira.app) if no full path was found yet
        getPinnedHosts().filterNot { SdkNoiseFilter.isAdOrSdkHost(it) }.forEach { ph ->
            if (apiPaths.none { it.contains(ph, true) }) apiPaths.add("https://$ph")
        }

        val authTokens = LinkedHashSet<String>()
        val scopedRealCreds = (if (pkgF == null) _realCredentials.value else _realCredentials.value.filter { it.packageName.equals(pkgF, true) }).sortedByDescending { it.confidence }
        scopedRealCreds.forEach { rc -> if (rc.confidence >= 80 && !SdkNoiseFilter.isAdOrSdkHost(rc.sourceFile) && SdkNoiseFilter.isValidAuthTokenCandidate(rc.value) && authTokens.size < 60) authTokens.add(rc.value) }
        scopedConstants.forEach { dc ->
            if ((dc.fieldName.contains("token", true) || dc.fieldName.contains("auth", true) || dc.fieldName.contains("apikey", true)) && SdkNoiseFilter.isValidAuthTokenCandidate(dc.value)) {
                authTokens.add(dc.value)
            }
        }
        scopedHeaders.forEach { h ->
            val n = h.name.lowercase(Locale.US)
            if ((n == "authorization" || n == "x-api-key" || n == "x-auth-token" || n == "x-access-token" || n.contains("token")) &&
                !h.value.startsWith("(") && SdkNoiseFilter.isValidAuthTokenCandidate(h.value)
            ) {
                authTokens.add(h.value)
            }
        }
        scopedTokens.forEach { t -> if (SdkNoiseFilter.isValidAuthTokenCandidate(t.value) && authTokens.size < 60) authTokens.add(t.value) }
        scopedEntries.flatMap { it.secrets }.forEach { s -> if (SdkNoiseFilter.isValidAuthTokenCandidate(s.value) && authTokens.size < 60) authTokens.add(s.value) }

        val pfxPaths = LinkedHashSet<String>()
        val pfxPasswords = LinkedHashSet<String>()
        val sortedKs = scopedKeystores.sortedByDescending {
            (if (it.privateKeyUnlocked) 40 else 0) +
                (if (it.verifiedPassword != null) 20 else 0) +
                (if (it.entryPath.contains("client", true)) 12 else 0) +
                (if (it.format == "PKCS12") 10 else if (it.format == "BKS" || it.format == "JKS") 6 else 2)
        }
        sortedKs.forEach { ks ->
            pfxPaths.add(ks.entryPath)
            if (ks.exportedPath.isNotBlank()) pfxPaths.add(ks.exportedPath)
            if (ks.verifiedPassword != null) pfxPasswords.add(ks.verifiedPassword)
            ks.candidatePasswords.filter { SdkNoiseFilter.isValidPasswordCandidate(it) }.take(20).forEach { p -> pfxPasswords.add(p) }
        }
        scopedConstants.forEach { dc ->
            if ((dc.fieldName.contains("pass", true) || dc.fieldName.contains("pwd", true) || dc.fieldName.contains("pfx", true)) && SdkNoiseFilter.isValidPasswordCandidate(dc.value)) {
                pfxPasswords.add(dc.value)
            }
        }

        val primaryKs = sortedKs.firstOrNull()
        val sortedApis = apiPaths.sortedByDescending { firstPartyScore(it) }
        val primaryApi = sortedApis.firstOrNull().orEmpty()
        val primaryApiBase = try {
            val firstHttp = sortedApis.firstOrNull { it.startsWith("http://", true) || it.startsWith("https://", true) } ?: primaryApi
            if (firstHttp.startsWith("http://", true) || firstHttp.startsWith("https://", true)) {
                val u = URI(firstHttp)
                val portPart = if (u.port > 0 && u.port != 80 && u.port != 443) ":${u.port}" else ""
                "${u.scheme}://${u.host}$portPart"
            } else ""
        } catch (_: Exception) { "" }

        val primaryToken = authTokens.firstOrNull().orEmpty()
        val primaryPfxApkPath = primaryKs?.entryPath ?: pfxPaths.firstOrNull { it.startsWith("res/") || it.startsWith("assets/") } ?: pfxPaths.firstOrNull().orEmpty()
        val primaryPfxExported = primaryKs?.exportedPath.orEmpty()
        // STRICT RULE: Only fill primaryPass with a cryptographically VERIFIED password (never unverified JNI noise!)
        val verifiedPass = sortedKs.firstOrNull { it.privateKeyUnlocked && it.verifiedPassword != null }?.verifiedPassword
            ?: sortedKs.firstOrNull { it.verifiedPassword != null }?.verifiedPassword
        val primaryPass = verifiedPass.orEmpty()
        val isPassVerified = verifiedPass != null
        val isKeyUnlocked = sortedKs.any { it.privateKeyUnlocked }
        val crackSrc = primaryKs?.crackSource.orEmpty()

        val rawSlug = appName.uppercase(Locale.US).replace(Regex("[^A-Z0-9]+"), "_").trim('_')
        val combinedIdentity = "$appName ${pkgF.orEmpty()} $primaryApiBase".lowercase(Locale.US)
        val aliasPrefixes = LinkedHashSet<String>()
        if (combinedIdentity.contains("voz") || combinedIdentity.contains("zueira")) {
            aliasPrefixes.add("VOZ")
            aliasPrefixes.add("ZUEIRA")
        }
        val firstTokenSlug = rawSlug.split("_").firstOrNull { it.length >= 2 }?.take(16) ?: "APP"
        aliasPrefixes.add(firstTokenSlug)
        val pkgTailSlug = (pkgF ?: "").substringAfterLast('.').uppercase(Locale.US).replace(Regex("[^A-Z0-9]"), "").take(16)
        if (pkgTailSlug.length >= 2) aliasPrefixes.add(pkgTailSlug)
        val envPrefix = aliasPrefixes.firstOrNull() ?: "APP"

        fun escJs(s: String) = s.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "")

        val pfxDefaultForCode = primaryPfxApkPath.ifBlank { "res/raw/client.pfx" }
        val apiPathFallbackExpr = if (primaryApi.isNotBlank() && primaryApi != primaryApiBase) "'${escJs(primaryApi)}'" else "API_BASE"
        val jsObject = buildString {
            append("const API_BASE = '").append(escJs(primaryApiBase.ifBlank { primaryApi })).append("'\n")
            append("const CONFIG = {\n")
            append("  apiPath: process.env.").append(envPrefix).append("_API_PATH || ").append(apiPathFallbackExpr).append(",\n")
            append("  authToken: process.env.").append(envPrefix).append("_AUTH_TOKEN || '").append(escJs(primaryToken)).append("',\n")
            append("  pfxPath: process.env.").append(envPrefix).append("_PFX_PATH || '").append(escJs(pfxDefaultForCode)).append("',\n")
            append("  pfxPass: process.env.").append(envPrefix).append("_PFX_PASS || '").append(escJs(primaryPass)).append("'\n")
            append("}")
        }
        val nodeJs = buildString {
            append("const API_BASE = '").append(escJs(primaryApiBase.ifBlank { primaryApi })).append("'\n")
            append("const API_PATH = process.env.").append(envPrefix).append("_API_PATH || ").append(apiPathFallbackExpr).append("\n")
            append("const AUTH_TOKEN = process.env.").append(envPrefix).append("_AUTH_TOKEN || '").append(escJs(primaryToken)).append("'\n")
            append("const PFX_PATH = process.env.").append(envPrefix).append("_PFX_PATH || '").append(escJs(pfxDefaultForCode)).append("'\n")
            append("const PFX_PASS = process.env.").append(envPrefix).append("_PFX_PASS || '").append(escJs(primaryPass)).append("'")
        }
        val dotenv = buildString {
            append(envPrefix).append("_API_PATH=").append(primaryApi.ifBlank { primaryApiBase }).append('\n')
            append(envPrefix).append("_AUTH_TOKEN=").append(primaryToken).append('\n')
            append(envPrefix).append("_PFX_PATH=").append(pfxDefaultForCode).append('\n')
            append(envPrefix).append("_PFX_PASS=").append(primaryPass)
        }

        return AppEnvBundle(
            packageName = pkgF ?: "android.multi",
            appName = appName,
            envPrefix = envPrefix,
            aliasPrefixes = aliasPrefixes.toList(),
            apiBase = primaryApiBase.ifBlank { primaryApi },
            apiPath = primaryApi.ifBlank { primaryApiBase },
            authToken = primaryToken,
            pfxPath = primaryPfxApkPath,
            pfxExportedPath = primaryPfxExported,
            pfxPass = primaryPass,
            pfxPassVerified = isPassVerified,
            privateKeyUnlocked = isKeyUnlocked,
            crackSource = crackSrc,
            allApiPaths = apiPaths.toList(),
            allAuthTokens = authTokens.toList(),
            allPfxPaths = pfxPaths.toList(),
            allPfxPasswords = pfxPasswords.toList(),
            jsObjectSnippet = jsObject,
            nodeJsSnippet = nodeJs,
            dotenvSnippet = dotenv
        )
    }

    fun addCryptoSslFindings(items: List<CryptoSslFinding>) {
        if (items.isEmpty()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val key = "${item.packageName}|${item.category}|${item.title}|${item.ja3Hash}|${item.certSha256Pin}"
                if (cryptoSslKeys.add(key)) { cryptoSslList.add(item); changed = true }
            }
            while (cryptoSslList.size > 400) cryptoSslList.removeAt(0)
            if (cryptoSslKeys.size > 1200) cryptoSslKeys.clear()
            if (changed) { ensureFlusherRunning(); dirtyAux.set(true) }
        }
    }

    fun addScreenCaptures(items: List<ScreenUiCapture>) {
        if (items.isEmpty() || isPaused.get()) return
        synchronized(lock) {
            var changed = false
            for (item in items) {
                val key = "${item.packageName}|${item.eventKind}|${item.viewId}|${item.text.take(120)}"
                if (screenKeys.add(key)) { screenList.add(item); changed = true }
            }
            while (screenList.size > 350) screenList.removeAt(0)
            if (screenKeys.size > 1200) screenKeys.clear()
            if (changed) { ensureFlusherRunning(); dirtyScreen.set(true) }
        }
        items.firstOrNull()?.let { maybeAutoSavePackage(it.packageName) }
    }

    fun collectAllTokens(filterPackage: String? = null): List<TokenFinding> {
        val out = ArrayList<TokenFinding>()
        val seen = HashSet<String>()
        fun push(t: TokenFinding) {
            val k = "${t.type}|${t.name}|${t.value}"
            if (seen.add(k)) out.add(t)
        }
        _cookies.value.filter { it.isAuth || it.isJwt }.forEach { c ->
            val jwt = if (c.isJwt) PatternEngine.decodeJwt(c.value) else null
            push(TokenFinding(c.name, c.value, if (c.isJwt) "JWT" else if (c.isHttpOnlyHint) "MAIL/SESSION COOKIE (HttpOnly)" else "SESSION COOKIE", "cookie:${c.domain}", c.appName, "", jwt?.header, jwt?.payload, jwt?.expired))
        }
        _storage.value.filter { it.isAuth || it.isJwt }.forEach { s ->
            val jwt = if (s.isJwt) PatternEngine.decodeJwt(s.value) else null
            push(TokenFinding(s.key, s.value, if (s.isJwt) "JWT" else "STORAGE TOKEN", s.type, s.appName, "", jwt?.header, jwt?.payload, jwt?.expired))
        }
        _entries.value.forEach { e -> e.tokens.forEach { t -> push(t) } }
        if (filterPackage.isNullOrBlank()) return out
        val targetLabel = _creators.value.firstOrNull { it.packageName.equals(filterPackage, true) }?.appName
            ?: _entries.value.firstOrNull { it.packageName.equals(filterPackage, true) }?.appName
        return out.filter { t ->
            t.packageName.equals(filterPackage, true) ||
                (!targetLabel.isNullOrBlank() && t.appName.equals(targetLabel, true))
        }
    }

    fun clearAll() {
        synchronized(lock) {
            entriesList.clear(); dedupKeys.clear()
            mediaList.clear(); mediaKeys.clear()
            headersList.clear(); headerKeys.clear()
            searchList.clear(); searchKeys.clear()
            cookiesList.clear(); cookieKeys.clear()
            storageList.clear(); storageKeys.clear()
            sessionIdsList.clear(); sessionIdKeys.clear()
            sourceFilesList.clear(); sourceFileKeys.clear()
            designList.clear(); designKeys.clear()
            securityList.clear(); securityKeys.clear()
            corsList.clear(); corsKeys.clear()
            ssrfList.clear(); ssrfKeys.clear()
            atlasList.clear(); atlasKeys.clear()
            uploadsList.clear(); uploadsKeys.clear()
            signaturesList.clear(); signaturesKeys.clear()
            decodedList.clear(); decodedKeys.clear()
            screenList.clear(); screenKeys.clear(); cryptoSslList.clear(); cryptoSslKeys.clear(); clientKeystoresList.clear(); clientKeystoresKeys.clear(); dexConstantsList.clear(); dexConstantsKeys.clear(); mtlsTracesList.clear(); mtlsTracesKeys.clear(); firstPartyEpsList.clear(); firstPartyEpsKeys.clear(); realCredsList.clear(); realCredsKeys.clear(); manifestMetaList.clear(); manifestMetaKeys.clear(); arscResList.clear(); arscResKeys.clear(); hiddenWebList.clear(); hiddenWebKeys.clear(); espFeedList.clear()
            creatorsMap.clear(); externalOsintMap.clear(); _externalOsint.value = emptyList(); recognizedAppsMap.clear(); _recognizedApps.value = emptyList(); scannedPackages.clear(); scanningNow.clear(); pinnedHostsSet.clear(); mitmDecryptedCount.set(0L)

            _entries.value = emptyList(); _summaries.value = emptyList(); _creators.value = emptyList()
            _media.value = emptyList(); _headers.value = emptyList(); _searchQueries.value = emptyList()
            _cookies.value = emptyList(); _storage.value = emptyList(); _sessionIds.value = emptyList()
            _sourceFiles.value = emptyList(); _designAssets.value = emptyList(); _securityAudits.value = emptyList()
            _corsFindings.value = emptyList(); _ssrfFindings.value = emptyList(); _atlasItems.value = emptyList()
            _uploads.value = emptyList(); _signatures.value = emptyList(); _decodedStrings.value = emptyList(); _screenCaptures.value = emptyList(); _cryptoSslFindings.value = emptyList(); _clientKeystores.value = emptyList(); _dexConstants.value = emptyList(); _mtlsMethodTraces.value = emptyList(); _firstPartyEndpoints.value = emptyList(); _realCredentials.value = emptyList(); _manifestMetadata.value = emptyList(); _arscResources.value = emptyList(); _hiddenWebFindings.value = emptyList(); _espFeed.value = emptyList()
        }
    }

    fun buildJsonReport(filterPackage: String? = null): String {
        val pkgF = filterPackage?.takeIf { it.isNotBlank() }
        val E = if (pkgF == null) _entries.value else _entries.value.filter { it.packageName.equals(pkgF, true) }
        val targetAppName = pkgF?.let { p ->
            _creators.value.firstOrNull { it.packageName.equals(p, true) }?.appName
                ?: E.firstOrNull()?.appName
                ?: _activeForegroundLabel.value
        }
        val tokens = collectAllTokens(pkgF)
        val media = if (pkgF == null) _media.value else _media.value.filter { it.packageName.equals(pkgF, true) }
        val headers = if (pkgF == null) _headers.value else _headers.value.filter { it.packageName.equals(pkgF, true) }
        val cookies = if (targetAppName.isNullOrBlank()) _cookies.value else _cookies.value.filter { it.appName.equals(targetAppName, true) }
        val storage = if (targetAppName.isNullOrBlank()) _storage.value else _storage.value.filter { it.appName.equals(targetAppName, true) }
        val sessionIds = if (pkgF == null) _sessionIds.value else _sessionIds.value.filter { it.packageName.equals(pkgF, true) }
        val searches = if (pkgF == null) _searchQueries.value else _searchQueries.value.filter { it.packageName.equals(pkgF, true) }
        val creators = if (pkgF == null) _creators.value else _creators.value.filter { it.packageName.equals(pkgF, true) }
        val secAudits = if (pkgF == null) _securityAudits.value else _securityAudits.value.filter { it.packageName.equals(pkgF, true) }
        val cors = if (targetAppName.isNullOrBlank()) _corsFindings.value else _corsFindings.value.filter { it.appName.equals(targetAppName, true) }
        val ssrf = if (targetAppName.isNullOrBlank()) _ssrfFindings.value else _ssrfFindings.value.filter { it.appName.equals(targetAppName, true) }
        val atlas = if (pkgF == null) _atlasItems.value else _atlasItems.value.filter { it.packageName.equals(pkgF, true) }
        val sources = if (pkgF == null) _sourceFiles.value else _sourceFiles.value.filter { it.packageName.equals(pkgF, true) }
        val designs = if (pkgF == null) _designAssets.value else _designAssets.value.filter { it.packageName.equals(pkgF, true) }
        val uploads = if (pkgF == null) _uploads.value else _uploads.value.filter { it.packageName.equals(pkgF, true) }
        val signatures = if (pkgF == null) _signatures.value else _signatures.value.filter { it.packageName.equals(pkgF, true) }
        val decoded = if (pkgF == null) _decodedStrings.value else _decodedStrings.value.filter { it.packageName.equals(pkgF, true) }
        val screens = if (pkgF == null) _screenCaptures.value else _screenCaptures.value.filter { it.packageName.equals(pkgF, true) }
        val cryptoSsl = if (pkgF == null) _cryptoSslFindings.value else _cryptoSslFindings.value.filter { it.packageName.equals(pkgF, true) }
        val clientKeystores = if (pkgF == null) _clientKeystores.value else _clientKeystores.value.filter { it.packageName.equals(pkgF, true) }
        val dexConstants = if (pkgF == null) _dexConstants.value else _dexConstants.value.filter { it.packageName.equals(pkgF, true) }
        val mtlsTraces = if (pkgF == null) _mtlsMethodTraces.value else _mtlsMethodTraces.value.filter { it.packageName.equals(pkgF, true) }
        val firstPartyEps = if (pkgF == null) _firstPartyEndpoints.value else _firstPartyEndpoints.value.filter { it.packageName.equals(pkgF, true) }
        val realCreds = (if (pkgF == null) _realCredentials.value else _realCredentials.value.filter { it.packageName.equals(pkgF, true) }).sortedByDescending { it.confidence }
        val manifestMeta = if (pkgF == null) _manifestMetadata.value else _manifestMetadata.value.filter { it.packageName.equals(pkgF, true) }
        val arscRes = if (pkgF == null) _arscResources.value else _arscResources.value.filter { it.packageName.equals(pkgF, true) }
        val osintList = if (pkgF == null) _externalOsint.value else _externalOsint.value.filter { it.packageName.equals(pkgF, true) }
        val hiddenWebs = if (pkgF == null) _hiddenWebFindings.value else _hiddenWebFindings.value.filter { it.packageName.equals(pkgF, true) || it.packageName.startsWith("web.") }
        val envBundle = buildAppEnvBundle(pkgF)
        val device = DeviceTelemetry.collectSnapshot(NexusScopeApp.instance)

        val secretsAll = E.flatMap { e -> e.secrets.map { e to it } }.distinctBy { "${it.second.name}|${it.second.value}" }
        val piiAll = E.flatMap { e -> e.pii.map { e to it } }.distinctBy { "${it.second.name}|${it.second.value}" }
        val antibotsAll = E.flatMap { it.antibots }.distinctBy { it.vendor }
        val sitekeysAll = E.filter { !it.sitekey.isNullOrBlank() || !it.captchaKind.isNullOrBlank() }.distinctBy { "${it.captchaKind}|${it.sitekey}" }
        val apisAll = E.filter { "API" in it.tags && "NOISE" !in it.tags }
        val graphqlAll = apisAll.filter { it.apiType == "graphql" || it.url.contains("graphql", true) }
        val tunnelsAll = E.filter { "TUNNEL" in it.tags }
        val downloadsAll = E.filter { "DOWNLOAD" in it.tags }
        val wsAll = E.filter { "WS" in it.tags }
        val noiseByCat = LinkedHashMap<String, Int>()
        var noiseTotal = 0
        E.forEach { e ->
            if ("NOISE" in e.tags) {
                noiseTotal++
                val c = e.noiseCategory ?: "other"
                noiseByCat[c] = (noiseByCat[c] ?: 0) + 1
            }
        }

        val uniqueEps = E.distinctBy { "${it.method} ${it.url}" }
        val activePkg = pkgF ?: _activeForegroundPackage.value.ifBlank { creators.firstOrNull()?.packageName ?: "android.multi" }
        val activeName = targetAppName ?: _activeForegroundLabel.value.ifBlank { creators.firstOrNull()?.appName ?: "Android APKs" }

        val root = JSONObject()
        root.put(
            "meta",
            JSONObject()
                .put("version", "28.0.0-promax-ssl-extractor")
                .put("engine", "NexusScope Pro Android (VPN + HTTPS MITM Full Reveal)")
                .put("author", "Aplicación creada por José Elber (@xrljosedv)")
                .put("targetApp", activeName)
                .put("packageName", activePkg)
                .put("timestamp", SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).format(Date()))
                .put("durationSeconds", (System.currentTimeMillis() - START_TS) / 1000L)
                .put("uniqueEndpoints", uniqueEps.size)
                .put("appsScanned", _summaries.value.size)
                .put("vpnActive", vpnRunning.get())
                .put("mitmHttpsEnabled", mitmHttpsEnabled.get())
                .put("mitmDecryptedRequests", mitmDecryptedCount.get())
                .put("pinnedHosts", JSONArray(getPinnedHosts()))
                .put("wifiProxyPort", if (wifiProxyRunning.get()) 8889 else JSONObject.NULL)
                .put("reverseEngineeringEnabled", true)
        )

        root.put(
            "statistics",
            JSONObject()
                .put("totalRequests", E.size)
                .put("hiddenApis", apisAll.size)
                .put("secretsFound", secretsAll.size)
                .put("tokensFound", tokens.size)
                .put("sessionIdentifiersFound", sessionIds.size)
                .put("piiFound", piiAll.size)
                .put("antibotsDetected", antibotsAll.size)
                .put("securityIssues", secAudits.size)
                .put("tunnels", tunnelsAll.size)
                .put("downloads", downloadsAll.size)
                .put("sitekeys", sitekeysAll.size)
                .put("searchQueries", searches.size)
                .put("webSockets", wsAll.size)
                .put("graphqlEndpoints", graphqlAll.size)
                .put("noiseFiltered", noiseTotal)
                .put("cookies", cookies.size)
                .put("authCookiesFound", cookies.count { it.isAuth })
                .put("storageItems", storage.size)
                .put("authStorageFound", storage.count { it.isAuth })
                .put("headersFound", headers.size)
                .put("imagesFound", media.count { it.mediaType in setOf("IMAGE", "GIF", "SVG", "BASE64") })
                .put("videosFound", media.count { it.mediaType == "VIDEO" })
                .put("audioFound", media.count { it.mediaType == "AUDIO" })
                .put("totalMediaAssets", media.size)
                .put("corsFindings", cors.size)
                .put("ssrfCandidates", ssrf.size)
                .put("sourceFilesIndexed", sources.size)
                .put("designAssetsFound", designs.size)
                .put("atlasTechDetected", atlas.size)
                .put("clientKeystoresFound", clientKeystores.size)
                .put("verifiedPfxPasswords", clientKeystores.count { it.verifiedPassword != null })
                .put("privateKeysUnlocked", clientKeystores.count { it.privateKeyUnlocked })
                .put("dexConstantsFound", dexConstants.size)
                .put("mtlsMethodTracesFound", mtlsTraces.size)
                .put("firstPartyApiBlueprintCount", firstPartyEps.size)
                .put("realTokensAndApiKeysFound", realCreds.size)
                .put("realApiKeysCount", realCreds.count { it.category == "API_KEY" || it.category == "PUBLIC_KEY" })
                .put("realTokensCount", realCreds.count { it.category == "TOKEN" })
                .put("manifestMetadataCount", manifestMeta.size)
                .put("arscResourcesCount", arscRes.size)
                .put("externalOsintCount", osintList.size)
                .put("hiddenWebsFound", hiddenWebs.size)
                .put("cryptoSslFound", cryptoSsl.size)
                .put("multipartUploadsFound", uploads.size)
                .put("signaturesFound", signatures.size)
                .put("decodedStringsFound", decoded.size)
                .put("screenCapturesFound", screens.size)
                .put("recognizedAppsCount", _recognizedApps.value.size)
        )

        val primaryCreator = creators.firstOrNull()
        val suggestedHdrs = DeviceTelemetry.buildSuggestedAndroidHeaders(
            primaryCreator?.packageName ?: activePkg,
            activeName.lowercase().replace(Regex("[^a-z0-9]"), "").ifBlank { "app" },
            primaryCreator?.versionName ?: "1.0.0",
            primaryCreator?.certSha1?.replace(":", "") ?: ""
        )
        val envJson = JSONObject()
            .put("manufacturer", device.manufacturer)
            .put("brand", device.brand)
            .put("model", device.model)
            .put("device", device.device)
            .put("androidVersion", device.androidVersion)
            .put("sdkInt", device.sdkInt)
            .put("securityPatch", device.securityPatch)
            .put("abis", device.abis)
            .put("localIp", device.localIp)
            .put("publicIp", device.publicIp)
            .put("networkType", device.networkType)
            .put("battery", JSONObject().put("level", device.batteryLevel).put("status", device.batteryStatus).put("tempC", device.batteryTempC).put("voltageMv", device.batteryVoltageMv).put("plugType", device.batteryPlugType))
            .put("screen", device.screenSpec)
            .put("cpuCores", device.cpuCores)
            .put("ram", device.ramSummary)
            .put("locale", device.locale)
            .put("timezone", device.timezone)
            .put("userAgent", primaryCreator?.userAgentTemplate ?: device.defaultUserAgent)
            .put("suggestedHeaders", JSONObject(suggestedHdrs))
        fun envBundleToJson(b: AppEnvBundle): JSONObject {
            val o = JSONObject()
                .put("packageName", b.packageName)
                .put("appName", b.appName)
                .put("envPrefix", b.envPrefix)
                .put("apiBase", b.apiBase)
                .put("apiPath", b.apiPath)
                .put("authToken", b.authToken)
                .put("pfxPath", b.pfxPath)
                .put("pfxExportedPath", b.pfxExportedPath)
                .put("pfxPass", b.pfxPass)
                .put("API_BASE", b.apiBase)
                .put("API_PATH", b.apiPath)
                .put("AUTH_TOKEN", b.authToken)
                .put("PFX_PATH", b.pfxPath)
                .put("PFX_EXPORTED_PATH", b.pfxExportedPath)
                .put("PFX_PASS", b.pfxPass)
                .put("PFX_PASS_VERIFIED", b.pfxPassVerified)
                .put("PRIVATE_KEY_UNLOCKED", b.privateKeyUnlocked)
                .put("CRACK_SOURCE", b.crackSource)
            b.aliasPrefixes.forEach { pref ->
                o.put("${pref}_API_PATH", b.apiPath)
                o.put("${pref}_AUTH_TOKEN", b.authToken)
                o.put("${pref}_PFX_PATH", b.pfxPath)
                o.put("${pref}_PFX_PASS", b.pfxPass)
            }
            o.put("allApiPaths", JSONArray(b.allApiPaths))
                .put("allAuthTokens", JSONArray(b.allAuthTokens))
                .put("allPfxPaths", JSONArray(b.allPfxPaths))
                .put("allPfxPasswords", JSONArray(b.allPfxPasswords))
                .put("jsObjectSnippet", b.jsObjectSnippet)
                .put("nodeJsSnippet", b.nodeJsSnippet)
                .put("dotenvSnippet", b.dotenvSnippet)
            return o
        }

        val envJsonRoot = envBundleToJson(envBundle)
        if (pkgF == null) {
            val byAppObj = JSONObject()
            val allPkgs = LinkedHashSet<String>()
            _creators.value.forEach { allPkgs.add(it.packageName) }
            _clientKeystores.value.forEach { allPkgs.add(it.packageName) }
            _recognizedApps.value.forEach { allPkgs.add(it.packageName) }
            allPkgs.take(30).forEach { p -> byAppObj.put(p, envBundleToJson(buildAppEnvBundle(p))) }
            envJsonRoot.put("byApp", byAppObj)
        }
        root.put("envConfigReady", envJsonRoot)

        val ksArr = JSONArray()
        clientKeystores.forEach { ks ->
            ksArr.put(
                JSONObject()
                    .put("app", ks.appName)
                    .put("packageName", ks.packageName)
                    .put("entryPath", ks.entryPath)
                    .put("fileName", ks.fileName)
                    .put("format", ks.format)
                    .put("sizeBytes", ks.sizeBytes)
                    .put("exportedPath", ks.exportedPath)
                    .put("verifiedPassword", ks.verifiedPassword ?: JSONObject.NULL)
                    .put("passwordUnlocked", ks.verifiedPassword != null)
                    .put("privateKeyUnlocked", ks.privateKeyUnlocked)
                    .put("crackSource", ks.crackSource)
                    .put("candidatePasswords", JSONArray(ks.candidatePasswords))
                    .put("aliases", JSONArray(ks.aliases))
                    .put("certSubject", ks.certSubject)
                    .put("certIssuer", ks.certIssuer)
                    .put("validUntil", ks.validUntil)
                    .put("certSha256", ks.certSha256)
                    .put("hasPrivateKey", ks.hasPrivateKey)
                    .put("base64", ks.base64Content)
            )
        }
        root.put("clientCertsKeystores", ksArr)

        val recAppsArr = JSONArray()
        _recognizedApps.value.forEach { ra ->
            recAppsArr.put(
                JSONObject()
                    .put("packageName", ra.packageName)
                    .put("appName", ra.appName)
                    .put("isOnScreen", ra.isOnScreen)
                    .put("liveCount", ra.liveCount)
                    .put("totalCount", ra.totalCount)
            )
        }
        val dexConstArr = JSONArray()
        dexConstants.takeLast(300).forEach { dc ->
            dexConstArr.put(
                JSONObject()
                    .put("app", dc.appName)
                    .put("className", dc.className)
                    .put("fieldName", dc.fieldName)
                    .put("value", dc.value)
                    .put("sourceDex", dc.sourceDex)
            )
        }
        val traceArr = JSONArray()
        mtlsTraces.takeLast(160).forEach { tr ->
            traceArr.put(
                JSONObject()
                    .put("app", tr.appName)
                    .put("className", tr.className)
                    .put("methodName", tr.methodName)
                    .put("source", tr.sourceDex)
                    .put("referencedStrings", JSONArray(tr.referencedStrings))
                    .put("decodedPayloads", JSONArray(tr.decodedPayloads))
                    .put("calledMethods", JSONArray(tr.calledMethods))
                    .put("disassembly", JSONArray(tr.disassembly))
            )
        }
        val fpArr = JSONArray()
        firstPartyEps.takeLast(200).forEach { ep ->
            fpArr.put(
                JSONObject()
                    .put("app", ep.appName)
                    .put("host", ep.host)
                    .put("path", ep.path)
                    .put("fullUrl", ep.fullUrl)
                    .put("method", ep.method)
                    .put("className", ep.className)
                    .put("methodName", ep.methodName)
                    .put("headers", JSONArray(ep.headers))
                    .put("bodyKeys", JSONArray(ep.bodyKeys))
                    .put("sourceDex", ep.sourceDex)
            )
        }
        val realCredsArr = JSONArray()
        val apiKeysArr = JSONArray()
        realCreds.forEach { rc ->
            val obj = JSONObject()
                .put("app", rc.appName)
                .put("packageName", rc.packageName)
                .put("category", rc.category)
                .put("provider", rc.provider)
                .put("name", rc.name)
                .put("value", rc.value)
                .put("length", rc.value.length)
                .put("confidence", rc.confidence)
                .put("entropy", rc.entropy)
                .put("environment", rc.environment)
                .put("severity", rc.severity)
                .put("where", rc.whereFound)
                .put("source", rc.sourceFile)
                .put("context", rc.context)
            if (rc.jwtHeader != null) {
                obj.put("jwt", JSONObject().put("header", rc.jwtHeader).put("payload", rc.jwtPayload).put("expired", rc.jwtExpired))
            }
            realCredsArr.put(obj)
            if (rc.category == "API_KEY" || rc.category == "PUBLIC_KEY" || rc.name.contains("key", true)) {
                apiKeysArr.put(
                    JSONObject()
                        .put("name", rc.name)
                        .put("provider", rc.provider)
                        .put("value", rc.value)
                        .put("length", rc.value.length)
                        .put("confidence", rc.confidence)
                        .put("where", rc.whereFound)
                        .put("url", rc.sourceFile)
                )
            }
        }
        root.put(
            "realTokensAndApiKeys",
            JSONObject()
                .put("total", realCreds.size)
                .put("highConfidenceCount", realCreds.count { it.confidence >= 85 })
                .put("items", realCredsArr)
        )
        root.put("apiKeys", apiKeysArr)

        val mfstArr = JSONArray()
        manifestMeta.takeLast(200).forEach { mm ->
            mfstArr.put(JSONObject().put("app", mm.appName).put("tag", mm.tag).put("name", mm.name).put("value", mm.value))
        }
        root.put("manifestMetadata", mfstArr)

        val arscArr = JSONArray()
        arscRes.takeLast(300).forEach { ar ->
            arscArr.put(JSONObject().put("app", ar.appName).put("id", ar.resourceIdHex).put("type", ar.resourceType).put("name", ar.name).put("value", ar.value))
        }
        root.put("arscResources", arscArr)

        val osintArr = JSONArray()
        osintList.forEach { os ->
            osintArr.put(
                JSONObject()
                    .put("packageName", os.packageName)
                    .put("appName", os.appName)
                    .put("playStoreUrl", os.playStoreUrl)
                    .put("storeTitle", os.storeTitle)
                    .put("developerName", os.developerName)
                    .put("developerEmail", os.developerEmail)
                    .put("developerWebsite", os.developerWebsite)
                    .put("privacyPolicyUrl", os.privacyPolicyUrl)
                    .put("category", os.category)
                    .put("rating", os.ratingText)
                    .put("downloads", os.downloadsText)
                    .put("shortDescription", os.shortDescription)
                    .put("iconUrl", os.iconUrl)
                    .put("screenshots", JSONArray(os.screenshotUrls))
                    .put("promoVideos", JSONArray(os.promoVideoUrls))
                    .put("socialUrls", JSONArray(os.discoveredSocialUrls))
                    .put("externalUrls", JSONArray(os.discoveredExternalUrls))
                    .put("creatorProfiles", JSONArray(os.discoveredCreatorProfiles))
            )
        }
        val hiddenArr = JSONArray()
        hiddenWebs.takeLast(250).forEach { hw ->
            hiddenArr.put(
                JSONObject()
                    .put("source", hw.source)
                    .put("category", hw.category)
                    .put("url", hw.url)
                    .put("title", hw.title)
                    .put("statusCode", hw.statusCode)
                    .put("detail", hw.detail)
                    .put("app", hw.appName)
            )
        }
        root.put("hiddenWebsAndSubdomains", hiddenArr)

        root.put("externalOsint", osintArr)

        root.put("firstPartyApiBlueprint", fpArr)

        root.put(
            "mtlsDeepAnalysis",
            JSONObject()
                .put("dexConstants", dexConstArr)
                .put("mtlsMethodTraces", traceArr)
        )

        root.put("recognizedApps", recAppsArr)

        root.put("androidEnv", envJson)
        root.put("browserEnv", envJson)

        val androidHeadersArr = JSONArray()
        headers.forEach { h ->
            androidHeadersArr.put(JSONObject().put("app", h.appName).put("packageName", h.packageName).put("name", h.name).put("value", h.value).put("source", h.source).put("endpoint", h.endpointHint))
        }
        root.put("androidHeaders", androidHeadersArr)

        val secretsArr = JSONArray()
        secretsAll.forEach { (e, s) ->
            secretsArr.put(JSONObject().put("app", e.appName).put("name", s.name).put("value", s.value).put("length", s.value.length).put("severity", s.severity).put("source", s.source).put("context", s.context))
        }
        root.put("secrets", secretsArr)

        val tokensArr = JSONArray()
        tokens.forEach { t ->
            val o = JSONObject().put("app", t.appName).put("name", t.name).put("type", t.type).put("value", t.value).put("length", t.value.length).put("where", t.where)
            if (t.jwtPayload != null) o.put("jwtPayload", t.jwtPayload).put("expired", t.expired)
            tokensArr.put(o)
        }
        root.put("tokens", tokensArr)

        val sessionArr = JSONArray()
        sessionIds.forEach { s ->
            sessionArr.put(JSONObject().put("app", s.appName).put("name", s.name).put("kind", s.kind).put("value", s.value).put("source", s.source))
        }
        root.put("sessionInventory", sessionArr)

        val piiArr = JSONArray()
        piiAll.forEach { (e, p) ->
            piiArr.put(JSONObject().put("app", e.appName).put("name", p.name).put("value", p.value).put("severity", p.severity).put("source", p.source))
        }
        root.put("pii", piiArr)

        val abArr = JSONArray()
        antibotsAll.forEach { a -> abArr.put(JSONObject().put("name", a.name).put("vendor", a.vendor).put("severity", a.severity)) }
        root.put("antibots", abArr)

        val secArr = JSONArray()
        secAudits.forEach { s -> secArr.put(JSONObject().put("app", s.appName).put("severity", s.severity).put("label", s.label).put("detail", s.detail).put("url", s.target)) }
        root.put("securityIssues", secArr)

        val skArr = JSONArray()
        sitekeysAll.forEach { e -> skArr.put(JSONObject().put("app", e.appName).put("type", e.captchaKind ?: "CAPTCHA").put("sitekey", e.sitekey ?: "").put("url", e.url)) }
        root.put("sitekeys", skArr)

        val ckArr = JSONArray()
        cookies.forEach { c -> ckArr.put(JSONObject().put("app", c.appName).put("domain", c.domain).put("name", c.name).put("value", c.value).put("isAuth", c.isAuth).put("isJWT", c.isJwt).put("httpOnly", c.isHttpOnlyHint)) }
        root.put("cookieIntel", ckArr)

        val stArr = JSONArray()
        storage.forEach { s -> stArr.put(JSONObject().put("app", s.appName).put("type", s.type).put("key", s.key).put("value", s.value).put("isAuth", s.isAuth).put("isJWT", s.isJwt)) }
        root.put("storageIntel", stArr)

        val sqArr = JSONArray()
        searches.forEach { s -> sqArr.put(JSONObject().put("app", s.appName).put("method", s.method).put("paramName", s.paramName).put("value", s.value).put("url", s.url)) }
        root.put("searchQueries", sqArr)

        val wsArr = JSONArray()
        wsAll.forEach { w -> wsArr.put(JSONObject().put("app", w.appName).put("url", w.url).put("source", w.sourceFile)) }
        root.put("webSockets", wsArr)

        val gqlArr = JSONArray()
        graphqlAll.forEach { g -> gqlArr.put(JSONObject().put("app", g.appName).put("method", g.method).put("url", g.url)) }
        root.put("graphqlEndpoints", gqlArr)

        val noiseCatObj = JSONObject().apply { noiseByCat.forEach { (k, v) -> put(k, v) } }
        root.put("noiseFiltered", JSONObject().put("total", noiseTotal).put("byCategory", noiseCatObj))

        val tunArr = JSONArray()
        tunnelsAll.forEach { t -> tunArr.put(JSONObject().put("app", t.appName).put("method", t.method).put("url", t.url).put("type", t.tunnelType ?: "tunnel")) }
        root.put("capturedTunnelUrls", tunArr)

        val dlArr = JSONArray()
        downloadsAll.forEach { d -> dlArr.put(JSONObject().put("app", d.appName).put("url", d.url).put("category", d.downloadCategory ?: "file").put("contentType", d.respContentType)) }
        root.put("downloads", dlArr)

        val hiddenApisArr = JSONArray()
        apisAll.distinctBy { "${it.method}|${it.url}" }.forEach { a ->
            hiddenApisArr.put(
                JSONObject()
                    .put("app", a.appName)
                    .put("packageName", a.packageName)
                    .put("method", a.method)
                    .put("url", a.url)
                    .put("type", a.apiType ?: "api")
                    .put("status", a.status)
                    .put("source", a.sourceFile)
                    .put("headers", JSONObject(a.reqHeaders))
                    .put("axios", PatternEngine.buildAxiosSnippet(a))
                    .put("fetch", PatternEngine.buildFetchSnippet(a))
                    .put("python", PatternEngine.buildPythonSnippet(a))
                    .put("curl", PatternEngine.buildCurlSnippet(a))
            )
        }
        root.put("hiddenApis", hiddenApisArr)

        val epGroups = JSONObject()
        val gApi = JSONArray(); val gTunnels = JSONArray(); val gDownloads = JSONArray(); val gMedia = JSONArray()
        val gCdn = JSONArray(); val gOther = JSONArray(); val gNoise = JSONArray(); val gAntibot = JSONArray()
        val apiQueryParamsArr = JSONArray()
        val cdnMapObj = LinkedHashMap<String, MutableSet<String>>()

        uniqueEps.forEach { e ->
            if (e.host.isNotBlank()) {
                val prov = e.cdn ?: "direct"
                cdnMapObj.getOrPut(prov) { LinkedHashSet() }.add(e.host)
            }
            val qpObj = extractQueryParamsJson(e.url)
            if (qpObj != null && "NOISE" !in e.tags) {
                apiQueryParamsArr.put(JSONObject().put("app", e.appName).put("method", e.method).put("url", e.url).put("params", qpObj))
            }
            val epObj = JSONObject()
                .put("app", e.appName)
                .put("method", e.method)
                .put("url", e.url)
                .put("status", e.status)
                .put("apiType", e.apiType ?: JSONObject.NULL)
                .put("contentType", e.respContentType)
                .put("tags", JSONArray(e.tags.toList()))
                .put("headers", JSONObject(e.reqHeaders))
            when {
                "NOISE" in e.tags -> gNoise.put(epObj)
                "TUNNEL" in e.tags -> gTunnels.put(epObj)
                "DOWNLOAD" in e.tags -> gDownloads.put(epObj)
                "MEDIA" in e.tags -> gMedia.put(epObj)
                "API" in e.tags -> gApi.put(epObj)
                "CDN" in e.tags -> gCdn.put(epObj)
                else -> gOther.put(epObj)
            }
            if ("ANTIBOT" in e.tags) gAntibot.put(epObj)
        }
        epGroups.put("api", gApi).put("tunnels", gTunnels).put("downloads", gDownloads).put("media", gMedia)
            .put("cdn", gCdn).put("other", gOther).put("noise", gNoise).put("antibot", gAntibot)
        root.put("endpoints", epGroups)
        root.put("apiQueryParams", apiQueryParamsArr)

        val cdnJson = JSONObject()
        cdnMapObj.forEach { (k, v) -> cdnJson.put(k, JSONArray(v.toList())) }
        root.put("cdnMap", cdnJson)

        val imagesArr = JSONArray()
        val mediaArr = JSONArray()
        val deepMediaArr = JSONArray()
        media.forEach { m ->
            val obj = JSONObject()
                .put("app", m.appName)
                .put("packageName", m.packageName)
                .put("label", m.label)
                .put("mediaType", m.mediaType)
                .put("format", m.formatExt)
                .put("sourceKind", m.sourceKind)
                .put("isLiveReal", m.isLiveReal)
                .put("urlOrPath", m.urlOrEntryPath)
                .put("sizeBytes", m.sizeBytes)
            if (m.httpStatus > 0) obj.put("httpStatus", m.httpStatus)
            if (m.finalUrl.isNotBlank()) obj.put("finalUrl", m.finalUrl)
            if (m.mimeType.isNotBlank()) obj.put("mimeType", m.mimeType)
            if (m.width > 0 && m.height > 0) obj.put("dimensions", "${m.width}x${m.height}").put("width", m.width).put("height", m.height)
            if (m.isAnimated) obj.put("animated", true)
            if (m.cdnProvider.isNotBlank()) obj.put("cdn", m.cdnProvider)
            if (m.sha256.isNotBlank()) obj.put("sha256", m.sha256)
            if (m.serverHeader.isNotBlank()) obj.put("server", m.serverHeader)
            if (m.cacheControl.isNotBlank()) obj.put("cacheControl", m.cacheControl)
            if (m.contextTitle.isNotBlank()) obj.put("title", m.contextTitle)
            if (m.authorOrSource.isNotBlank()) obj.put("authorOrSource", m.authorOrSource)
            if (m.shareUrl.isNotBlank()) obj.put("shareUrl", m.shareUrl)
            if (m.sourceKind == "BASE64" || m.sourceKind == "SVG_INLINE") {
                obj.put("inlinePreview", m.inlineData.take(500))
            }
            mediaArr.put(obj)
            if (m.mediaType in setOf("IMAGE", "GIF", "SVG", "BASE64") && m.sourceKind != "APK") imagesArr.put(obj)
            if (m.analyzedDeep || m.isLiveReal) deepMediaArr.put(obj)
        }
        root.put("images", imagesArr)
        root.put("mediaAssets", mediaArr)
        root.put("mediaDeepAnalysis", JSONObject().put("realMediaCount", deepMediaArr.length()).put("analyzedDeepCount", media.count { it.analyzedDeep }).put("items", deepMediaArr))

        val creatorsArr = JSONArray()
        creators.forEach { c ->
            creatorsArr.put(
                JSONObject()
                    .put("appName", c.appName)
                    .put("packageName", c.packageName)
                    .put("versionName", c.versionName)
                    .put("versionCode", c.versionCode)
                    .put("minSdk", c.minSdk)
                    .put("targetSdk", c.targetSdk)
                    .put("apkSizeBytes", c.apkSizeBytes)
                    .put("organization", c.certOrganization)
                    .put("certSubject", c.certSubject)
                    .put("certIssuer", c.certIssuer)
                    .put("sha256", c.certSha256)
                    .put("sha1", c.certSha1)
                    .put("userAgent", c.userAgentTemplate)
                    .put("playStoreUrl", c.playStoreUrl)
                    .put("developerEmails", JSONArray(c.developerEmails))
                    .put("developerWebsites", JSONArray(c.developerWebsites))
                    .put("permissions", JSONArray(c.permissions))
                    .put("activities", JSONArray(c.activities))
                    .put("services", JSONArray(c.services))
                    .put("receivers", JSONArray(c.receivers))
                    .put("providers", JSONArray(c.providers))
                    .put("deepLinks", JSONArray(c.deepLinks))
            )
        }
        root.put("creators", creatorsArr)

        val techArr = JSONArray()
        atlas.forEach { a -> techArr.put(JSONObject().put("app", a.appName).put("group", a.group).put("name", a.name).put("detail", a.detail)) }
        val designArr = JSONArray()
        designs.forEach { d -> designArr.put(JSONObject().put("app", d.appName).put("kind", d.kind).put("title", d.title).put("source", d.sourceFile).put("preview", d.content.take(500))) }
        val srcArr = JSONArray()
        sources.take(250).forEach { sf -> srcArr.put(JSONObject().put("app", sf.appName).put("group", sf.group).put("path", sf.entryPath).put("sizeBytes", sf.sizeBytes)) }
        root.put(
            "reverseEngineering",
            JSONObject()
                .put("tech", techArr)
                .put("designAssets", designArr)
                .put("apkFiles", srcArr)
        )

        val corsArr = JSONArray()
        cors.forEach { c -> corsArr.put(JSONObject().put("app", c.appName).put("url", c.url).put("acao", c.acao).put("acac", c.acac).put("danger", c.danger)) }
        val ssrfArr = JSONArray()
        ssrf.forEach { s -> ssrfArr.put(JSONObject().put("app", s.appName).put("url", s.url).put("param", s.param).put("value", s.value)) }
        root.put("securityExtra", JSONObject().put("cors", corsArr).put("ssrf", ssrfArr))

        val reqsArr = JSONArray()
        E.takeLast(800).forEach { e ->
            reqsArr.put(
                JSONObject()
                    .put("id", e.id)
                    .put("app", e.appName)
                    .put("packageName", e.packageName)
                    .put("kind", e.kind)
                    .put("method", e.method)
                    .put("url", e.url)
                    .put("host", e.host)
                    .put("status", e.status)
                    .put("ms", e.durationMs)
                    .put("source", e.sourceFile)
                    .put("tags", JSONArray(e.tags.toList()))
                    .put("apiType", e.apiType ?: JSONObject.NULL)
                    .put("cdn", e.cdn ?: JSONObject.NULL)
                    .put("contentType", e.respContentType)
                    .put("reqHeaders", JSONObject(e.reqHeaders))
                    .put("reqBody", e.reqBody.take(3000))
                    .put("respHeaders", JSONObject(e.respHeaders))
                    .put("respBody", e.respBody.take(5000))
            )
        }
        val uploadsArr = JSONArray()
        uploads.forEach { u -> uploadsArr.put(JSONObject().put("app", u.appName).put("method", u.method).put("url", u.url).put("files", JSONArray(u.fileFields)).put("fields", JSONObject(u.textFields)).put("source", u.source)) }
        root.put("multipartUploads", uploadsArr)

        val sigsArr = JSONArray()
        signatures.forEach { s -> sigsArr.put(JSONObject().put("app", s.appName).put("kind", s.kind).put("name", s.name).put("sample", s.sample).put("method", s.method).put("url", s.url)) }
        root.put("signatures", sigsArr)

        val decArr = JSONArray()
        decoded.forEach { d -> decArr.put(JSONObject().put("app", d.appName).put("method", d.method).put("encoded", d.encodedPreview).put("decoded", d.decodedValue).put("source", d.source)) }
        root.put("decodedStrings", decArr)

        val screenArr = JSONArray()
        screens.takeLast(300).forEach { sc -> screenArr.put(JSONObject().put("app", sc.appName).put("event", sc.eventKind).put("viewId", sc.viewId).put("class", sc.className).put("text", sc.text).put("ts", sc.timestamp)) }
        root.put("screenCaptures", screenArr)

        val cryptoArr = JSONArray()
        cryptoSsl.takeLast(250).forEach { c ->
            cryptoArr.put(
                JSONObject()
                    .put("app", c.appName)
                    .put("category", c.category)
                    .put("title", c.title)
                    .put("hostOrSource", c.hostOrSource)
                    .put("tlsVersion", c.tlsVersion)
                    .put("ja3", c.ja3Hash)
                    .put("cipher", c.cipherSummary)
                    .put("certSubject", c.certSubject)
                    .put("certIssuer", c.certIssuer)
                    .put("pinSha256", c.certSha256Pin)
                    .put("detail", c.detail)
            )
        }
        root.put("cryptoSslInventory", cryptoArr)

        val flowArr = JSONArray()
        E.filter { it.reqHeaders.keys.any { k -> k.equals("authorization", true) || k.equals("x-api-key", true) || k.equals("cookie", true) } }.take(150).forEach { e ->
            e.reqHeaders.filter { (k, _) -> k.equals("authorization", true) || k.equals("x-api-key", true) || k.equals("cookie", true) }.forEach { (k, v) ->
                flowArr.put(JSONObject().put("app", e.appName).put("method", e.method).put("url", e.url).put("via", "header:$k").put("value", v))
            }
        }
        root.put("flowMap", flowArr)
        root.put("requests", reqsArr)

        return root.toString(2)
    }

    private fun extractQueryParamsJson(url: String): JSONObject? {
        return try {
            val q = URI(url).rawQuery ?: return null
            if (q.isBlank()) return null
            val obj = JSONObject()
            q.split("&").forEach { pair ->
                val eq = pair.indexOf('=')
                if (eq > 0) obj.put(pair.substring(0, eq), pair.substring(eq + 1).take(160))
            }
            if (obj.length() > 0) obj else null
        } catch (_: Exception) {
            null
        }
    }

    fun buildMarkdownReport(filterPackage: String? = null): String {
        val pkgF = filterPackage?.takeIf { it.isNotBlank() }
        val snapshot = if (pkgF == null) _entries.value else _entries.value.filter { it.packageName.equals(pkgF, true) }
        val tokens = collectAllTokens(pkgF)
        val sb = StringBuilder()
        sb.append("# NexusScope Pro APK v12 Navidad · Reporte Full Reveal\n\n")
        sb.append("> Aplicación creada por **José Elber (@xrljosedv)**\n\n")
        sb.append("Generado: ").append(SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())).append('\n')
        sb.append("Capturas: **").append(snapshot.size).append("** · Headers: **").append(_headers.value.size)
            .append("** · Tokens: **").append(tokens.size).append("** · Media: **").append(_media.value.size).append("**\n\n")

        val envMd = buildAppEnvBundle(pkgF)
        sb.append("## ENV / PFX / API Config Listo\n\n```js\n").append(envMd.jsObjectSnippet).append("\n```\n\n")
        if (_creators.value.isNotEmpty()) {
            sb.append("## Creadores y APKs\n\n")
            _creators.value.forEach { c ->
                sb.append("- **").append(c.appName).append("** (`").append(c.packageName).append("` v").append(c.versionName)
                    .append(") · Org: ").append(c.certOrganization).append(" · UA: `").append(c.userAgentTemplate).append("`\n")
            }
            sb.append('\n')
        }
        if (_headers.value.isNotEmpty()) {
            sb.append("## Headers Android y APK (").append(_headers.value.size).append(")\n\n")
            _headers.value.take(120).forEach { h ->
                sb.append("- [").append(h.appName).append("] `").append(h.name).append("`: `").append(h.value).append("`\n")
            }
            sb.append('\n')
        }
        if (tokens.isNotEmpty()) {
            sb.append("## Tokens, Cookies y Session IDs (").append(tokens.size).append(")\n\n")
            tokens.take(150).forEach { t ->
                sb.append("- [").append(t.appName).append("] **").append(t.type).append("** (`").append(t.name).append("`): `").append(t.value).append("`\n")
            }
            sb.append('\n')
        }
        val apis = snapshot.filter { "API" in it.tags && "NOISE" !in it.tags }.distinctBy { "${it.method}|${it.url}" }
        if (apis.isNotEmpty()) {
            sb.append("## APIs y Endpoints (").append(apis.size).append(")\n\n")
            apis.take(250).forEach { e ->
                sb.append("- [").append(e.appName).append("] `").append(e.method).append("` `").append(e.url).append("`\n")
            }
            sb.append('\n')
        }
        if (_media.value.isNotEmpty()) {
            sb.append("## Imágenes, Videos, GIFs, SVG y Base64 (").append(_media.value.size).append(")\n\n")
            _media.value.take(150).forEach { m ->
                sb.append("- [").append(m.appName).append("] **").append(m.mediaType).append("** (`").append(m.sourceKind).append("`): `").append(m.urlOrEntryPath).append("`\n")
            }
        }
        return sb.toString()
    }

    fun buildHtmlReport(filterPackage: String? = null): String {
        val pkgF = filterPackage?.takeIf { it.isNotBlank() }
        val baseE = if (pkgF == null) _entries.value else _entries.value.filter { it.packageName.equals(pkgF, true) }
        val apis = baseE.filter { "API" in it.tags && "NOISE" !in it.tags }.take(200)
        val tokens = collectAllTokens(pkgF).take(120)
        val headers = (if (pkgF == null) _headers.value else _headers.value.filter { it.packageName.equals(pkgF, true) }).take(120)
        val media = (if (pkgF == null) _media.value else _media.value.filter { it.packageName.equals(pkgF, true) }).filter { it.sourceKind == "URL" || it.sourceKind == "BASE64" }.take(80)
        fun esc(s: String) = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;")
        val sb = StringBuilder()
        sb.append("<!doctype html><html lang='es'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>")
        sb.append("<title>NexusScope Pro v4 Report</title><style>")
        sb.append("body{margin:0;padding:18px;background:#070c1b;color:#eef4ff;font-family:system-ui,sans-serif}")
        sb.append(".card{background:rgba(17,27,54,.85);border:1px solid rgba(76,194,255,.35);border-radius:16px;padding:14px;margin-bottom:14px}")
        sb.append("h1,h2{color:#4cc2ff;margin:0 0 10px}.tag{display:inline-block;padding:2px 8px;border-radius:8px;background:rgba(76,194,255,.2);color:#7dd8ff;font:700 11px monospace;margin-right:6px}")
        sb.append(".tok{color:#3ee89a;text-decoration:underline;font-family:monospace;word-break:break-all}")
        sb.append(".grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(120px,1fr));gap:10px}.grid img{width:100%;height:110px;object-fit:cover;border-radius:10px;border:1px solid rgba(167,139,250,.4)}")
        sb.append("pre{background:#0b1224;padding:10px;border-radius:10px;overflow:auto;color:#ffd166;font-size:12px}</style></head><body>")
        sb.append("<div class='card'><h1>NexusScope Pro v12 Navidad · Reporte Completo</h1><p>Aplicación creada por José Elber (@xrljosedv)</p>")
        sb.append("<span class='tag'>APIs: ${apis.size}</span><span class='tag'>Headers: ${headers.size}</span><span class='tag'>Tokens: ${tokens.size}</span><span class='tag'>Media: ${_media.value.size}</span></div>")
        if (tokens.isNotEmpty()) {
            sb.append("<div class='card'><h2>Tokens y Session IDs</h2>")
            tokens.forEach { t -> sb.append("<p><span class='tag'>${esc(t.type)}</span> <b>${esc(t.name)}</b>: <span class='tok'>${esc(t.value)}</span></p>") }
            sb.append("</div>")
        }
        if (headers.isNotEmpty()) {
            sb.append("<div class='card'><h2>Headers Detectados</h2><pre>")
            headers.forEach { h -> sb.append("[${esc(h.appName)}] ${esc(h.name)}: ${esc(h.value)}\n") }
            sb.append("</pre></div>")
        }
        if (apis.isNotEmpty()) {
            sb.append("<div class='card'><h2>APIs y Endpoints</h2>")
            apis.forEach { a -> sb.append("<p><span class='tag'>${esc(a.method)}</span> <b>${esc(a.appName)}</b> <code>${esc(a.url)}</code></p>") }
            sb.append("</div>")
        }
        if (media.isNotEmpty()) {
            sb.append("<div class='card'><h2>Galería de Media</h2><div class='grid'>")
            media.forEach { m ->
                val src = if (m.sourceKind == "BASE64") m.inlineData else m.urlOrEntryPath
                sb.append("<img src='${esc(src)}' alt='${esc(m.label)}' />")
            }
            sb.append("</div></div>")
        }
        sb.append("</body></html>")
        return sb.toString()
    }

    fun exportToDownloads(context: Context, fileName: String, mimeType: String, content: String, subFolder: String = "NexusScope"): String? {
        return exportBinaryToDownloads(context, fileName, mimeType, content.toByteArray(Charsets.UTF_8), subFolder)
    }

    fun exportBinaryToDownloads(context: Context, fileName: String, mimeType: String, bytes: ByteArray, subFolder: String = "NexusScope"): String? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, fileName)
                    put(MediaStore.Downloads.MIME_TYPE, mimeType)
                    put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/" + subFolder)
                }
                val uri = context.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: return null
                context.contentResolver.openOutputStream(uri)?.use { out -> out.write(bytes) }
                "Downloads/$subFolder/$fileName"
            } else {
                val dir = File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), subFolder)
                dir.mkdirs()
                val file = File(dir, fileName)
                file.writeBytes(bytes)
                file.absolutePath
            }
        } catch (_: Exception) {
            try {
                val fallback = File(context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), fileName)
                fallback.writeBytes(bytes)
                fallback.absolutePath
            } catch (_: Exception) { null }
        }
    }
}
