package com.xrljosedv.nexusscope.service

import android.accessibilityservice.AccessibilityService
import android.graphics.Bitmap
import android.graphics.Rect
import android.os.Build
import android.view.Display
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityWindowInfo
import com.xrljosedv.nexusscope.data.SavedSessionsStore
import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.engine.ApkExtractor
import com.xrljosedv.nexusscope.engine.AppExternalOsintEngine
import com.xrljosedv.nexusscope.engine.DeviceFilter
import com.xrljosedv.nexusscope.engine.HiddenWebDiscoveryEngine
import com.xrljosedv.nexusscope.engine.SdkNoiseFilter
import com.xrljosedv.nexusscope.engine.LiveActionEngine
import com.xrljosedv.nexusscope.engine.LiveSearchReplayer
import com.xrljosedv.nexusscope.engine.MediaSniffer
import com.xrljosedv.nexusscope.engine.PatternEngine
import com.xrljosedv.nexusscope.engine.RealContentResolver
import com.xrljosedv.nexusscope.engine.RemoteAssetLoader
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
import kotlinx.coroutines.launch
import java.io.ByteArrayOutputStream
import java.security.MessageDigest

class NexusScreenObserverService : AccessibilityService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile private var lastDetectedPkg = ""
    @Volatile private var lastTreeCrawlAt = 0L
    @Volatile private var lastScrollAt = 0L
    @Volatile private var lastScreenshotAt = 0L
    @Volatile private var lastCapturedScreenSig = ""
    @Volatile private var lastMediaBoundsRect: Rect? = null
    private var pendingSearchJob: Job? = null

    private val UUID_OR_ID_RE = Regex("""\b(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[A-Z0-9]{6,10})\b""")

    override fun onServiceConnected() {
        super.onServiceConnected()
        activeInstance = this
        ScopeRepository.screenObserverRunning.set(true)
        forceInspectUnderlyingApp()
    }

    override fun onInterrupt() {
    }

    override fun onDestroy() {
        if (activeInstance === this) activeInstance = null
        ScopeRepository.screenObserverRunning.set(false)
        pendingSearchJob?.cancel()
        scope.cancel()
        super.onDestroy()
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

    fun captureCurrentScreenMediaNow(onDone: ((Boolean) -> Unit)? = null) {
        val root = findUnderlyingAppRoot()
        if (root == null) {
            onDone?.invoke(false)
            return
        }
        val pkg = root.packageName?.toString()?.trim().orEmpty()
        if (!isTargetAppAllowed(pkg)) {
            onDone?.invoke(false)
            return
        }
        val label = resolveAppLabel(pkg)
        val snapshot = collectLightTreeSnapshot(root, pkg, label)
        val bestRect = snapshot.largestMediaRect ?: lastMediaBoundsRect
        scope.launch {
            RealContentResolver.resolveScreenContextReal(pkg, label, snapshot.visibleLabels)
        }
        captureVisualMediaCrop(
            pkg = pkg,
            appLabel = label,
            cropRect = bestRect,
            contextTitle = snapshot.bestContextTitle,
            creatorHandle = snapshot.detectedCreatorHandle,
            tagKind = "VIEWED",
            bypassCooldown = true,
            onComplete = onDone
        )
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
            lastCapturedScreenSig = ""
            if (prevPkg.isNotBlank()) {
                scope.launch {
                    SavedSessionsStore.savePackageSnapshot(applicationContext, prevPkg)
                    ScopeRepository.refreshSavedApksIndex(applicationContext)
                }
            }
            ScopeRepository.setActiveForegroundApp(pkg, appLabel)
            ScopeRepository.flushNow()
            scope.launch {
                AppExternalOsintEngine.enrichAppFromPlayStoreAndWeb(pkg, appLabel, force = false)
            }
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
        if (event == null || ScopeRepository.isPaused.get()) return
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
                            ScopeRepository.flushNow()
                        }
                        scheduleLiveSearchReplay(pkg, appLabel, typed, delayMs = 600L)
                    }
                }
                AccessibilityEvent.TYPE_VIEW_CLICKED -> {
                    val src = event.source
                    val txt = event.text?.joinToString(" ")?.trim().orEmpty()
                    val desc = event.contentDescription?.toString()?.trim().orEmpty()
                    val viewId = try { src?.viewIdResourceName.orEmpty().substringAfterLast('/') } catch (_: Throwable) { "" }
                    val cls = event.className?.toString().orEmpty().substringAfterLast('.')

                    // Extract clicked bounding box + neighbor/parent text (crucial when user taps an ImageView / GIF!)
                    val clickedRect = Rect()
                    var hasGoodRect = false
                    var parentHint = ""
                    if (src != null) {
                        try {
                            src.getBoundsInScreen(clickedRect)
                            hasGoodRect = clickedRect.width() >= 64 && clickedRect.height() >= 64
                            parentHint = collectNodeAndParentHint(src)
                        } catch (_: Throwable) {}
                    }

                    val screenW = resources.displayMetrics.widthPixels
                    val screenH = resources.displayMetrics.heightPixels
                    val rectReasonable = clickedRect.width() in 64..(screenW - 4) && clickedRect.height() in 64..(screenH * 4 / 5)
                    val isLikelyMediaTap = cls.contains("Image", true) ||
                        cls.contains("Drawee", true) ||
                        cls.contains("Lottie", true) ||
                        cls.contains("Video", true) ||
                        cls.contains("Player", true) ||
                        cls.contains("Surface", true) ||
                        cls.contains("Texture", true) ||
                        cls.contains("Gif", true) ||
                        cls.contains("WebView", true) ||
                        viewId.contains("image", true) ||
                        viewId.contains("icon", true) ||
                        viewId.contains("sticker", true) ||
                        viewId.contains("thumb", true) ||
                        viewId.contains("gif", true) ||
                        viewId.contains("photo", true) ||
                        viewId.contains("media", true) ||
                        viewId.contains("video", true) ||
                        viewId.contains("audio", true) ||
                        viewId.contains("pin", true) ||
                        viewId.contains("card", true) ||
                        (txt.isBlank() && rectReasonable) ||
                        (rectReasonable && clickedRect.width() >= 120 && clickedRect.height() >= 120)

                    val root = findUnderlyingAppRoot()
                    val snapshot = if (root != null && root.packageName?.toString() == pkg) {
                        collectLightTreeSnapshot(root, pkg, appLabel)
                    } else null

                    val combined = txt.ifBlank { desc }.ifBlank { parentHint }.ifBlank { viewId }
                    if (isLikelyMediaTap && hasGoodRect && !ScopeRepository.overlayPanelOpen.get()) {
                        captureVisualMediaCrop(
                            pkg = pkg,
                            appLabel = appLabel,
                            cropRect = clickedRect,
                            contextTitle = combined.ifBlank { snapshot?.bestContextTitle.orEmpty() },
                            creatorHandle = snapshot?.detectedCreatorHandle.orEmpty(),
                            tagKind = "CLICK",
                            bypassCooldown = false
                        )
                    }

                    scope.launch {
                        val displayTxt = combined.ifBlank { if (isLikelyMediaTap) "Media/GIF Click" else cls }
                        ScopeRepository.addScreenCaptures(
                            listOf(ScreenUiCapture(pkg, appLabel, if (isLikelyMediaTap) "MEDIA_CLICK" else "BTN", viewId.ifBlank { cls }, cls, displayTxt))
                        )
                        if (displayTxt.length >= 2) {
                            inspectTextArtifactsAsync(pkg, appLabel, displayTxt, "CLICK:$displayTxt")
                        }
                        ScopeRepository.flushNow()
                        if (viewId.contains("search", true) || viewId.contains("suggest", true) || viewId.contains("keyword", true)) {
                            scheduleLiveSearchReplay(pkg, appLabel, displayTxt, delayMs = 200L)
                        } else {
                            if (snapshot != null) {
                                RealContentResolver.resolveScreenContextReal(pkg, appLabel, snapshot.visibleLabels, displayTxt)
                            }
                            if (displayTxt.length >= 2) {
                                LiveActionEngine.onUserTappedButton(pkg, appLabel, displayTxt, viewId)
                            }
                            val firstHost = ScopeRepository.firstPartyEndpoints.value
                                .firstOrNull { it.packageName == pkg && !SdkNoiseFilter.isAdOrSdkHost(it.host) }?.host
                                ?: ScopeRepository.entries.value
                                    .firstOrNull { it.packageName == pkg && it.host.contains('.') && !SdkNoiseFilter.isAdOrSdkHost(it.host) }?.host
                            if (!firstHost.isNullOrBlank()) {
                                HiddenWebDiscoveryEngine.discoverHiddenForDomain(firstHost, pkg, appLabel, force = false)
                            }
                            if (isLikelyMediaTap && !ScopeRepository.overlayPanelOpen.get()) {
                                delay(520L)
                                val postRoot = findUnderlyingAppRoot()
                                if (postRoot != null && postRoot.packageName?.toString() == pkg) {
                                    val postSnap = collectLightTreeSnapshot(postRoot, pkg, appLabel)
                                    val hero = postSnap.largestMediaRect
                                    if (hero != null && hero.width() >= 200 && hero.height() >= 200) {
                                        captureVisualMediaCrop(
                                            pkg = pkg,
                                            appLabel = appLabel,
                                            cropRect = hero,
                                            contextTitle = postSnap.bestContextTitle.ifBlank { displayTxt },
                                            creatorHandle = postSnap.detectedCreatorHandle,
                                            tagKind = "VIEWED",
                                            bypassCooldown = false
                                        )
                                    }
                                    RealContentResolver.resolveScreenContextReal(pkg, appLabel, postSnap.visibleLabels, postSnap.bestContextTitle)
                                }
                            }
                        }
                    }
                }
                AccessibilityEvent.TYPE_VIEW_SCROLLED -> {
                    val now = System.currentTimeMillis()
                    if (now - lastScrollAt >= 600L) {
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
                    val minInterval = if (event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) 320L else 800L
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
        val detectedCreatorHandle: String,
        val bestContextTitle: String,
        val largestMediaRect: Rect?
    )

    private fun collectLightTreeSnapshot(
        root: AccessibilityNodeInfo,
        pkg: String,
        appLabel: String
    ): LightTreeSnapshot {
        val captured = ArrayList<ScreenUiCapture>(40)
        val visibleLabels = ArrayList<String>(28)
        val seen = HashSet<String>()
        val textDump = StringBuilder(2048)
        var detectedSearchQuery: String? = null
        var largestRect: Rect? = null
        var largestArea = 0L
        var visitedNodes = 0
        val tmpRect = Rect()

        val screenWidth = resources.displayMetrics.widthPixels
        val screenHeight = resources.displayMetrics.heightPixels

        fun walk(node: AccessibilityNodeInfo?, depth: Int) {
            if (node == null || depth > 13 || visitedNodes >= 240) return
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

                // Track the main viewed ImageView/GIF on screen (skipping full-screen backgrounds & tiny icons)
                if (cls.contains("Image", true) || cls.contains("Drawee", true) || cls.contains("Lottie", true) || cls.contains("Video", true) || cls.contains("Player", true) || cls.contains("Texture", true) || cls.contains("Surface", true) || cls.contains("Gif", true) || viewId.contains("sticker", true) || viewId.contains("photo", true) || viewId.contains("pin", true) || viewId.contains("media", true) || viewId.contains("thumb", true)) {
                    node.getBoundsInScreen(tmpRect)
                    val w = tmpRect.width()
                    val h = tmpRect.height()
                    val area = w.toLong() * h.toLong()
                    if (w in 180..(screenWidth - 8) && h in 180..(screenHeight * 3 / 4) && tmpRect.top >= 40 && area > largestArea) {
                        largestArea = area
                        largestRect = Rect(tmpRect)
                    }
                }

                if (value.length in 2..240 && seen.add(value)) {
                    if (captured.size < 45) {
                        val kind = when {
                            isEditable -> "SEARCH_BAR"
                            cls.contains("Image", true) -> "IMAGE_UI"
                            isClickableBtn -> "BUTTON"
                            else -> "VISIBLE"
                        }
                        captured.add(ScreenUiCapture(pkg, appLabel, kind, viewId.ifBlank { cls }, cls, value))
                    }
                    if (visibleLabels.size < 28) visibleLabels.add(value)
                    if (textDump.length < 4000) textDump.append(value).append('\n')

                    if (isEditable && detectedSearchQuery == null && txt.length in 2..80) {
                        val low = txt.lowercase()
                        if (low !in setOf("buscar", "search", "buscar stickers", "search stickers", "escribir", "buscar...")) {
                            detectedSearchQuery = txt
                        }
                    }
                }

                val childCount = minOf(node.childCount, 22)
                for (i in 0 until childCount) {
                    walk(node.getChild(i), depth + 1)
                }
            } catch (_: Throwable) {
            }
        }

        walk(root, 0)
        if (largestRect != null) lastMediaBoundsRect = largestRect
        val handle = RealContentResolver.extractProbableHandles(visibleLabels).firstOrNull().orEmpty()
        val bestTitle = visibleLabels.firstOrNull {
            it.length in 3..50 &&
                !it.equals(handle, true) &&
                it.lowercase() !in setOf("inicio", "buscar", "crear", "perfil", "seguir", "siguiendo", "paquetes", "stickers", "cuentas", "para ti", "creador", "tendencias", "añadir a whatsapp", "cancelar", "ver más >")
        } ?: handle

        return LightTreeSnapshot(
            captures = captured,
            textBlob = textDump.toString(),
            visibleLabels = visibleLabels,
            detectedSearchQuery = detectedSearchQuery,
            detectedCreatorHandle = handle,
            bestContextTitle = bestTitle,
            largestMediaRect = largestRect
        )
    }

    private fun dispatchSnapshotProcessing(
        pkg: String,
        appLabel: String,
        snapshot: LightTreeSnapshot,
        forceReplaySearch: Boolean,
        triggeredByScroll: Boolean
    ) {
        // Auto-capture real viewed hero image/GIF when user enters a new media detail screen (e.g. sticker or pin view)!
        val mediaRect = snapshot.largestMediaRect
        val screenSig = "$pkg|${snapshot.detectedCreatorHandle}|${snapshot.bestContextTitle}|${mediaRect?.width() ?: 0}x${mediaRect?.height() ?: 0}"
        if (mediaRect != null && !triggeredByScroll && !ScopeRepository.overlayPanelOpen.get() && screenSig != lastCapturedScreenSig) {
            if (mediaRect.width() >= 220 && mediaRect.height() >= 220) {
                lastCapturedScreenSig = screenSig
                captureVisualMediaCrop(
                    pkg = pkg,
                    appLabel = appLabel,
                    cropRect = mediaRect,
                    contextTitle = snapshot.bestContextTitle,
                    creatorHandle = snapshot.detectedCreatorHandle,
                    tagKind = "VIEWED",
                    bypassCooldown = false
                )
            }
        }

        scope.launch(Dispatchers.Default) {
            try {
                if (snapshot.captures.isNotEmpty()) {
                    ScopeRepository.addScreenCaptures(snapshot.captures)
                    inspectTextArtifactsAsync(pkg, appLabel, snapshot.textBlob, if (triggeredByScroll) "SCROLL-UI" else "SCREEN-UI")
                }
                val q = snapshot.detectedSearchQuery
                if (!q.isNullOrBlank()) {
                    scheduleLiveSearchReplay(pkg, appLabel, q, delayMs = if (forceReplaySearch) 120L else 500L)
                } else if (snapshot.detectedCreatorHandle.isNotBlank() || snapshot.visibleLabels.isNotEmpty()) {
                    RealContentResolver.resolveScreenContextReal(pkg, appLabel, snapshot.visibleLabels, snapshot.bestContextTitle)
                    if (triggeredByScroll) {
                        LiveActionEngine.onUserScrolledFeed(pkg, appLabel, snapshot.visibleLabels)
                    }
                }
                ScopeRepository.flushNow()
            } catch (_: Throwable) {}
        }
    }

    private fun captureVisualMediaCrop(
        pkg: String,
        appLabel: String,
        cropRect: Rect?,
        contextTitle: String,
        creatorHandle: String,
        tagKind: String,
        bypassCooldown: Boolean,
        onComplete: ((Boolean) -> Unit)? = null
    ) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            onComplete?.invoke(false)
            return
        }
        val now = System.currentTimeMillis()
        if (!bypassCooldown && now - lastScreenshotAt < 2200L) {
            onComplete?.invoke(false)
            return
        }
        lastScreenshotAt = now

        try {
            takeScreenshot(
                Display.DEFAULT_DISPLAY,
                mainExecutor,
                object : TakeScreenshotCallback {
                    override fun onSuccess(screenshot: ScreenshotResult) {
                        scope.launch(Dispatchers.IO) {
                            var savedOk = false
                            try {
                                val hwBuf = screenshot.hardwareBuffer
                                val cs = screenshot.colorSpace
                                val wrapped = Bitmap.wrapHardwareBuffer(hwBuf, cs)
                                val fullBmp = wrapped?.copy(Bitmap.Config.ARGB_8888, false)
                                wrapped?.recycle()
                                hwBuf.close()

                                if (fullBmp != null) {
                                    val cropped = if (cropRect != null && cropRect.width() >= 96 && cropRect.height() >= 96) {
                                        val left = cropRect.left.coerceIn(0, maxOf(0, fullBmp.width - 1))
                                        val top = cropRect.top.coerceIn(0, maxOf(0, fullBmp.height - 1))
                                        val w = cropRect.width().coerceIn(1, fullBmp.width - left)
                                        val h = cropRect.height().coerceIn(1, fullBmp.height - top)
                                        if (w >= 80 && h >= 80) Bitmap.createBitmap(fullBmp, left, top, w, h) else fullBmp
                                    } else {
                                        fullBmp
                                    }

                                    val bos = ByteArrayOutputStream(32768)
                                    cropped.compress(Bitmap.CompressFormat.PNG, 95, bos)
                                    val pngBytes = bos.toByteArray()
                                    val wPx = cropped.width
                                    val hPx = cropped.height
                                    if (cropped !== fullBmp) cropped.recycle()
                                    fullBmp.recycle()

                                    if (pngBytes.size in 1500..(4 * 1024 * 1024)) {
                                        val sha = MessageDigest.getInstance("SHA-256").digest(pngBytes).joinToString("") { "%02x".format(it) }
                                        val shortHash = sha.take(10)
                                        val id = "livecap|$pkg|$shortHash"
                                        val slug = contextTitle.replace(Regex("[^A-Za-z0-9_-]"), "_").take(18).ifBlank { tagKind.lowercase() }
                                        RemoteAssetLoader.putLiveBinary(id, pngBytes)

                                        val shareHint = when {
                                            creatorHandle.isNotBlank() && pkg.contains("sticker", true) -> "https://sticker.ly/user/$creatorHandle"
                                            creatorHandle.isNotBlank() && pkg.contains("pinterest", true) -> "https://www.pinterest.com/$creatorHandle/"
                                            else -> ""
                                        }
                                        val mediaItem = MediaAssetItem(
                                            id = id,
                                            packageName = pkg,
                                            appName = appLabel,
                                            label = "${tagKind}_${slug}_$shortHash.png",
                                            mediaType = "IMAGE",
                                            formatExt = "png",
                                            sourceKind = "LIVE_CAPTURE",
                                            urlOrEntryPath = shareHint.ifBlank { "capture://$pkg/$tagKind/$shortHash.png" },
                                            sizeBytes = pngBytes.size.toLong(),
                                            isLiveReal = true,
                                            mimeType = "image/png",
                                            width = wPx,
                                            height = hPx,
                                            cdnProvider = "Live Screen Capture ($tagKind)",
                                            sha256 = sha,
                                            contextTitle = contextTitle.ifBlank { "$appLabel $tagKind" }.take(100),
                                            authorOrSource = creatorHandle.ifBlank { appLabel },
                                            shareUrl = shareHint,
                                            analyzedDeep = true
                                        )
                                        ScopeRepository.addMedia(listOf(mediaItem))
                                        ScopeRepository.flushNow()
                                        savedOk = true
                                    }
                                }
                            } catch (_: Throwable) {
                            } finally {
                                onComplete?.invoke(savedOk)
                            }
                        }
                    }

                    override fun onFailure(errorCode: Int) {
                        onComplete?.invoke(false)
                    }
                }
            )
        } catch (_: Throwable) {
            onComplete?.invoke(false)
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
