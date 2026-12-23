package com.xrljosedv.nexusscope.service

import android.accessibilityservice.AccessibilityService
import android.content.Context
import android.os.PowerManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityWindowInfo
import com.xrljosedv.nexusscope.data.SavedSessionsStore
import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.engine.ApkExtractor
import com.xrljosedv.nexusscope.engine.AppExternalOsintEngine
import com.xrljosedv.nexusscope.engine.DeviceFilter
import com.xrljosedv.nexusscope.engine.LiveActionEngine
import com.xrljosedv.nexusscope.engine.LiveAppDeepHarvester
import com.xrljosedv.nexusscope.engine.ContinuousLiveCollector
import com.xrljosedv.nexusscope.engine.LiveSearchReplayer
import com.xrljosedv.nexusscope.engine.MediaSniffer
import com.xrljosedv.nexusscope.engine.PatternEngine
import com.xrljosedv.nexusscope.engine.RealTokenApiKeyEngine
import com.xrljosedv.nexusscope.model.CaptureEntry
import com.xrljosedv.nexusscope.model.MediaAssetItem
import com.xrljosedv.nexusscope.model.ScreenUiCapture
import com.xrljosedv.nexusscope.model.SessionIdFinding
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class NexusScreenObserverService : AccessibilityService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile private var lastDetectedPkg = ""
    @Volatile private var lastTreeCrawlAt = 0L
    @Volatile private var lastScrollAt = 0L
    @Volatile private var lastProcessedScreenSig = ""
    private var pendingSearchJob: Job? = null
    private var pollerJob: Job? = null

    private val UUID_OR_ID_RE = Regex("""\b(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[A-Z0-9]{6,10})\b""")

    override fun onServiceConnected() {
        super.onServiceConnected()
        activeInstance = this
        ScopeRepository.screenObserverRunning.set(true)
        forceInspectUnderlyingApp()
        startActiveScreenPoller()
    }

    override fun onInterrupt() {
    }

    override fun onDestroy() {
        if (activeInstance === this) activeInstance = null
        ScopeRepository.screenObserverRunning.set(false)
        pollerJob?.cancel()
        pendingSearchJob?.cancel()
        scope.cancel()
        super.onDestroy()
    }

    private fun isScreenInteractive(): Boolean {
        return try {
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
            pm?.isInteractive != false
        } catch (_: Throwable) {
            true
        }
    }

    private fun startActiveScreenPoller() {
        pollerJob?.cancel()
        pollerJob = scope.launch {
            while (isActive) {
                delay(10_000L)
                if (!isScreenInteractive() || ScopeRepository.isPaused.get() || ScopeRepository.overlayPanelOpen.get()) continue
                try {
                    val root = findUnderlyingAppRoot() ?: continue
                    val pkg = root.packageName?.toString()?.trim().orEmpty()
                    if (!isTargetAppAllowed(pkg)) continue
                    val label = resolveAppLabel(pkg)
                    onActiveAppChanged(pkg, label)
                    val snapshot = collectLightTreeSnapshot(root, pkg, label)
                    val sig = "$pkg|${snapshot.visibleLabels.take(5).joinToString("|")}"
                    if (sig != lastProcessedScreenSig && snapshot.visibleLabels.isNotEmpty()) {
                        lastProcessedScreenSig = sig
                        dispatchSnapshotProcessing(pkg, label, snapshot, forceReplaySearch = false, triggeredByScroll = false)
                    }
                } catch (_: Throwable) {
                }
            }
        }
    }

    fun forceInspectUnderlyingApp() {
        try {
            val targetRoot = findUnderlyingAppRoot() ?: return
            val pkg = targetRoot.packageName?.toString()?.trim().orEmpty()
            if (!isTargetAppAllowed(pkg)) return
            val label = resolveAppLabel(pkg)
            onActiveAppChanged(pkg, label)
            val snapshot = collectLightTreeSnapshot(targetRoot, pkg, label)
            dispatchSnapshotProcessing(pkg, label, snapshot, forceReplaySearch = true, triggeredByScroll = false)
        } catch (_: Throwable) {
        }
    }

    private fun findUnderlyingAppRoot(): AccessibilityNodeInfo? {
        try {
            val allWindows = windows
            if (!allWindows.isNullOrEmpty()) {
                for (w in allWindows) {
                    if (w.type != AccessibilityWindowInfo.TYPE_APPLICATION) continue
                    val root = w.root ?: continue
                    val p = root.packageName?.toString().orEmpty()
                    if (p.isNotBlank() && p != packageName && !isSystemChromePackage(p)) {
                        return root
                    }
                }
            }
        } catch (_: Throwable) {}
        return try {
            val r = rootInActiveWindow
            val p = r?.packageName?.toString().orEmpty()
            if (p.isNotBlank() && p != packageName && !isSystemChromePackage(p)) r else null
        } catch (_: Throwable) {
            null
        }
    }

    private fun isSystemChromePackage(pkg: String): Boolean {
        val low = pkg.lowercase()
        return low.startsWith("com.android.systemui") ||
            low.contains("launcher") ||
            low.contains("inputmethod") ||
            low.contains("keyboard") ||
            low.contains("honeyboard") ||
            low.contains("gboard")
    }

    private fun isTargetAppAllowed(pkg: String): Boolean {
        if (pkg.isBlank() || pkg == packageName || isSystemChromePackage(pkg)) return false
        return DeviceFilter.isUserTargetApp(applicationContext, pkg, allowSystem = !ScopeRepository.onlyUserApps.get())
    }

    private fun onActiveAppChanged(pkg: String, appLabel: String) {
        val prevPkg = lastDetectedPkg
        if (prevPkg != pkg) {
            lastDetectedPkg = pkg
            lastProcessedScreenSig = ""
            if (prevPkg.isNotBlank()) {
                scope.launch {
                    SavedSessionsStore.savePackageSnapshot(applicationContext, prevPkg)
                    ScopeRepository.refreshSavedApksIndex(applicationContext)
                }
            }
            ScopeRepository.setActiveForegroundApp(pkg, appLabel)
            ScopeRepository.pushEspEvent("APP", "$appLabel ($pkg)")
            ScopeRepository.flushNow()
            scope.launch {
                AppExternalOsintEngine.enrichAppFromPlayStoreAndWeb(pkg, appLabel, force = false)
            }
            ContinuousLiveCollector.onLiveInteraction(
                context = applicationContext,
                packageName = pkg,
                appName = appLabel
            )
        } else if (ScopeRepository.activeForegroundPackage.value != pkg) {
            ScopeRepository.setActiveForegroundApp(pkg, appLabel)
        }
        if (ScopeRepository.autoScanApps.get() && !ScopeRepository.isAlreadyScanned(pkg)) {
            scope.launch {
                ApkExtractor.scanInstalledPackage(applicationContext, pkg, forceRescan = false)
                ScopeRepository.flushNow()
            }
        }
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null || ScopeRepository.isPaused.get() || !isScreenInteractive()) return
        try {
            val pkg = event.packageName?.toString()?.trim().orEmpty()
            if (!isTargetAppAllowed(pkg)) return

            val appLabel = resolveAppLabel(pkg)
            onActiveAppChanged(pkg, appLabel)

            when (event.eventType) {
                AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED -> {
                    val typed = event.text?.joinToString(" ")?.trim().orEmpty()
                    val src = event.source
                    val isPass = try { src?.isPassword == true } catch (_: Throwable) { false }
                    val viewId = try { src?.viewIdResourceName.orEmpty().substringAfterLast('/') } catch (_: Throwable) { "" }
                    val cls = event.className?.toString().orEmpty().substringAfterLast('.')
                    if (!isPass && typed.length in 2..90) {
                        scope.launch {
                            ScopeRepository.addScreenCaptures(
                                listOf(ScreenUiCapture(pkg, appLabel, "SEARCH", viewId.ifBlank { "input" }, cls, typed))
                            )
                            ScopeRepository.pushEspEvent("SEARCH", "$appLabel: $typed")
                            ScopeRepository.flushNow()
                        }
                        scheduleLiveSearchReplay(pkg, appLabel, typed, delayMs = 500L)
                    }
                }
                AccessibilityEvent.TYPE_VIEW_CLICKED -> {
                    val src = event.source
                    val txt = event.text?.joinToString(" ")?.trim().orEmpty()
                    val desc = event.contentDescription?.toString()?.trim().orEmpty()
                    val viewId = try { src?.viewIdResourceName.orEmpty().substringAfterLast('/') } catch (_: Throwable) { "" }
                    val cls = event.className?.toString().orEmpty().substringAfterLast('.')
                    val parentHint = if (src != null) collectNodeAndParentHint(src) else ""
                    val combined = txt.ifBlank { desc }.ifBlank { parentHint }.ifBlank { viewId }

                    val root = findUnderlyingAppRoot()
                    val snapshot = if (root != null && root.packageName?.toString() == pkg) {
                        collectLightTreeSnapshot(root, pkg, appLabel)
                    } else null

                    scope.launch {
                        val displayTxt = combined.ifBlank { cls }
                        ScopeRepository.addScreenCaptures(
                            listOf(ScreenUiCapture(pkg, appLabel, "BTN", viewId.ifBlank { cls }, cls, displayTxt))
                        )
                        ScopeRepository.pushEspEvent("CLICK", "$appLabel: $displayTxt")
                        if (displayTxt.length >= 2) {
                            inspectTextArtifactsAsync(pkg, appLabel, displayTxt, "CLICK:$displayTxt")
                        }
                        ScopeRepository.flushNow()

                        if (viewId.contains("search", true) || viewId.contains("suggest", true) || viewId.contains("keyword", true)) {
                            scheduleLiveSearchReplay(pkg, appLabel, displayTxt, delayMs = 200L)
                        } else {
                            val labels = snapshot?.visibleLabels.orEmpty()
                            LiveAppDeepHarvester.onLiveScreenContext(pkg, appLabel, labels, displayTxt)
                            ContinuousLiveCollector.onLiveInteraction(
                                context = applicationContext,
                                packageName = pkg,
                                appName = appLabel,
                                visibleTexts = labels,
                                clickedHint = displayTxt
                            )
                            if (displayTxt.length >= 2) {
                                LiveActionEngine.onUserTappedButton(pkg, appLabel, displayTxt, viewId)
                            }
                            delay(550L)
                            val postRoot = findUnderlyingAppRoot()
                            if (postRoot != null && postRoot.packageName?.toString() == pkg) {
                                val postSnap = collectLightTreeSnapshot(postRoot, pkg, appLabel)
                                if (postSnap.visibleLabels.isNotEmpty()) {
                                    LiveAppDeepHarvester.onLiveScreenContext(pkg, appLabel, postSnap.visibleLabels, postSnap.bestContextTitle)
                                }
                            }
                        }
                    }
                }
                AccessibilityEvent.TYPE_VIEW_SCROLLED -> {
                    val now = System.currentTimeMillis()
                    if (now - lastScrollAt >= 2400L) {
                        lastScrollAt = now
                        lastTreeCrawlAt = now
                        val root = findUnderlyingAppRoot()
                        if (root != null && root.packageName?.toString() == pkg) {
                            val snapshot = collectLightTreeSnapshot(root, pkg, appLabel)
                            dispatchSnapshotProcessing(pkg, appLabel, snapshot, forceReplaySearch = false, triggeredByScroll = true)
                        }
                    }
                }
                AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED,
                AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED -> {
                    val now = System.currentTimeMillis()
                    val minInterval = if (event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) 900L else 3800L
                    if (now - lastTreeCrawlAt >= minInterval) {
                        lastTreeCrawlAt = now
                        val root = findUnderlyingAppRoot()
                        if (root != null && root.packageName?.toString() == pkg) {
                            val snapshot = collectLightTreeSnapshot(root, pkg, appLabel)
                            dispatchSnapshotProcessing(pkg, appLabel, snapshot, forceReplaySearch = false, triggeredByScroll = false)
                        }
                    }
                }
            }
        } catch (_: Throwable) {
        }
    }

    private fun collectNodeAndParentHint(node: AccessibilityNodeInfo): String {
        val parts = LinkedHashSet<String>()
        fun grab(n: AccessibilityNodeInfo?, depth: Int) {
            if (n == null || depth > 2 || parts.size >= 3) return
            try {
                val t = n.text?.toString()?.trim().orEmpty()
                val d = n.contentDescription?.toString()?.trim().orEmpty()
                if (t.length in 2..60) parts.add(t)
                else if (d.length in 2..60) parts.add(d)
                val cnt = minOf(n.childCount, 6)
                for (i in 0 until cnt) grab(n.getChild(i), depth + 1)
            } catch (_: Throwable) {}
        }
        grab(node, 0)
        if (parts.isEmpty()) {
            try { grab(node.parent, 0) } catch (_: Throwable) {}
        }
        return parts.joinToString(" · ").take(90)
    }

    private data class LightTreeSnapshot(
        val captures: List<ScreenUiCapture>,
        val textBlob: String,
        val visibleLabels: List<String>,
        val detectedSearchQuery: String?,
        val bestContextTitle: String
    )

    private fun collectLightTreeSnapshot(
        root: AccessibilityNodeInfo,
        pkg: String,
        appLabel: String
    ): LightTreeSnapshot {
        val captured = ArrayList<ScreenUiCapture>(50)
        val visibleLabels = ArrayList<String>(36)
        val seen = HashSet<String>()
        val textDump = StringBuilder(2048)
        var detectedSearchQuery: String? = null
        var visitedNodes = 0

        fun walk(node: AccessibilityNodeInfo?, depth: Int) {
            if (node == null || depth > 8 || visitedNodes >= 90) return
            visitedNodes++
            try {
                if (node.isPassword) return
                val viewId = node.viewIdResourceName.orEmpty().substringAfterLast('/')
                val cls = node.className?.toString().orEmpty().substringAfterLast('.')
                val txt = node.text?.toString()?.trim().orEmpty()
                val desc = node.contentDescription?.toString()?.trim().orEmpty()
                val value = if (txt.isNotBlank()) txt else desc
                val isEditable = node.isEditable || cls.contains("EditText", true) || viewId.contains("search", true) || viewId.contains("query", true)
                val isClickableBtn = node.isClickable || cls.contains("Button", true) || cls.contains("Tab", true)

                if (value.length in 2..240 && seen.add(value)) {
                    if (captured.size < 55) {
                        val kind = when {
                            isEditable -> "SEARCH_BAR"
                            cls.contains("Image", true) -> "IMAGE_UI"
                            isClickableBtn -> "BUTTON"
                            else -> "VISIBLE"
                        }
                        captured.add(ScreenUiCapture(pkg, appLabel, kind, viewId.ifBlank { cls }, cls, value))
                    }
                    if (visibleLabels.size < 36) visibleLabels.add(value)
                    if (textDump.length < 5000) textDump.append(value).append('\n')

                    if (isEditable && detectedSearchQuery == null && txt.length in 2..80) {
                        val low = txt.lowercase()
                        if (low !in setOf("buscar", "search", "buscar stickers", "search stickers", "escribir", "buscar...")) {
                            detectedSearchQuery = txt
                        }
                    }
                }

                val childCount = minOf(node.childCount, 14)
                for (i in 0 until childCount) {
                    walk(node.getChild(i), depth + 1)
                }
            } catch (_: Throwable) {
            }
        }

        walk(root, 0)
        val bestTitle = LiveAppDeepHarvester.extractMeaningfulKeywords(visibleLabels).firstOrNull().orEmpty()
        return LightTreeSnapshot(
            captures = captured,
            textBlob = textDump.toString(),
            visibleLabels = visibleLabels,
            detectedSearchQuery = detectedSearchQuery,
            bestContextTitle = bestTitle
        )
    }

    private fun dispatchSnapshotProcessing(
        pkg: String,
        appLabel: String,
        snapshot: LightTreeSnapshot,
        forceReplaySearch: Boolean,
        triggeredByScroll: Boolean
    ) {
        scope.launch(Dispatchers.Default) {
            try {
                if (snapshot.captures.isNotEmpty()) {
                    ScopeRepository.addScreenCaptures(snapshot.captures)
                    inspectTextArtifactsAsync(pkg, appLabel, snapshot.textBlob, if (triggeredByScroll) "SCROLL-UI" else "SCREEN-UI")
                }
                val q = snapshot.detectedSearchQuery
                if (!q.isNullOrBlank()) {
                    scheduleLiveSearchReplay(pkg, appLabel, q, delayMs = if (forceReplaySearch) 120L else 450L)
                } else if (snapshot.visibleLabels.isNotEmpty()) {
                    LiveAppDeepHarvester.onLiveScreenContext(pkg, appLabel, snapshot.visibleLabels, snapshot.bestContextTitle)
                    ContinuousLiveCollector.onLiveInteraction(
                        context = applicationContext,
                        packageName = pkg,
                        appName = appLabel,
                        visibleTexts = snapshot.visibleLabels,
                        clickedHint = snapshot.bestContextTitle
                    )
                    if (triggeredByScroll) {
                        LiveActionEngine.onUserScrolledFeed(pkg, appLabel, snapshot.visibleLabels)
                    }
                }
                ScopeRepository.flushNow()
            } catch (_: Throwable) {}
        }
    }

    private fun scheduleLiveSearchReplay(pkg: String, appLabel: String, query: String, delayMs: Long) {
        val clean = query.trim()
        if (clean.length < 2 || clean.length > 80) return
        val ignoredHints = setOf("buscar", "search", "cancelar", "cancel", "paquetes", "stickers", "cuentas", "inicio")
        if (clean.lowercase() in ignoredHints) return
        pendingSearchJob?.cancel()
        pendingSearchJob = scope.launch {
            if (delayMs > 0L) delay(delayMs)
            LiveSearchReplayer.replaySearchForApp(pkg, appLabel, clean)
            LiveAppDeepHarvester.onLiveScreenContext(pkg, appLabel, listOf(clean), clean)
            ScopeRepository.flushNow()
        }
    }

    private fun inspectTextArtifactsAsync(pkg: String, appLabel: String, blob: String, source: String) {
        if (blob.length < 6) return
        val mediaFound = ArrayList<MediaAssetItem>()
        for (m in PatternEngine.ANY_URL_RE.findAll(blob)) {
            val u = m.value.trimEnd('.', ',', ';', ')', '"', '\'', '>', '\\')
            if (DeviceFilter.isDeviceOsNoiseUrl(u)) continue
            val mCls = MediaSniffer.classify(u)
            if (mCls != null) {
                mediaFound.add(
                    MediaAssetItem(
                        id = "url|$u",
                        packageName = pkg,
                        appName = appLabel,
                        label = u.substringBefore("?").substringAfterLast('/').ifBlank { "ui.${mCls.second}" },
                        mediaType = mCls.first,
                        formatExt = mCls.second,
                        sourceKind = "URL",
                        urlOrEntryPath = u,
                        isLiveReal = true
                    )
                )
            }
            ScopeRepository.addEntry(
                CaptureEntry(0L, pkg, appLabel, "live-probe", "UI", u, sourceFile = source, tags = setOf("LIVE", "NET")),
                deduplicate = true
            )
        }
        if (mediaFound.isNotEmpty()) ScopeRepository.addMedia(mediaFound)

        val realCreds = RealTokenApiKeyEngine.scanText(blob, pkg, appLabel, "SCREEN_UI", source)
        if (realCreds.isNotEmpty()) ScopeRepository.addRealCredentials(realCreds)

        val secrets = PatternEngine.scanSecrets(blob, source)
        if (secrets.isNotEmpty()) {
            secrets.forEach { s ->
                ScopeRepository.addEntry(
                    CaptureEntry(0L, pkg, appLabel, "live-probe", "KEY", "${s.name}: ${s.value}", sourceFile = source, tags = setOf("LIVE", "SECRET")),
                    deduplicate = true
                )
            }
        }

        val sessionIds = ArrayList<SessionIdFinding>()
        sessionIds.addAll(PatternEngine.extractSessionIds(blob, source, appLabel, pkg))
        for (m in UUID_OR_ID_RE.findAll(blob)) {
            if (sessionIds.size >= 12) break
            val v = m.value
            if (v.length >= 6 && v.any { it.isDigit() } && v.any { it.isLetter() }) {
                sessionIds.add(SessionIdFinding("visible_id", v, "SCREEN ID", source, appLabel, pkg))
            }
        }
        if (sessionIds.isNotEmpty()) ScopeRepository.addSessionIds(sessionIds)
    }

    private fun resolveAppLabel(pkg: String): String {
        return try {
            val ai = packageManager.getApplicationInfo(pkg, 0)
            packageManager.getApplicationLabel(ai)?.toString()?.ifBlank { pkg } ?: pkg
        } catch (_: Throwable) {
            pkg
        }
    }

    companion object {
        @Volatile
        var activeInstance: NexusScreenObserverService? = null
            private set
    }
}
