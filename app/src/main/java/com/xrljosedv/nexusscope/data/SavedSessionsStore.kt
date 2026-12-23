package com.xrljosedv.nexusscope.data

import android.content.Context
import com.google.gson.Gson
import com.google.gson.GsonBuilder
import com.xrljosedv.nexusscope.model.ApkCreatorInfo
import com.xrljosedv.nexusscope.model.AppScanSummary
import com.xrljosedv.nexusscope.model.CaptureEntry
import com.xrljosedv.nexusscope.model.ClientKeystoreFinding
import com.xrljosedv.nexusscope.model.CryptoSslFinding
import com.xrljosedv.nexusscope.model.DexConstantFinding
import com.xrljosedv.nexusscope.model.ArscResourceEntry
import com.xrljosedv.nexusscope.model.ExternalOsintInfo
import com.xrljosedv.nexusscope.model.HiddenWebFinding
import com.xrljosedv.nexusscope.model.FirstPartyApiEndpoint
import com.xrljosedv.nexusscope.model.ManifestMetaEntry
import com.xrljosedv.nexusscope.model.RealCredentialFinding
import com.xrljosedv.nexusscope.model.MtlsMethodTrace
import com.xrljosedv.nexusscope.model.CookieItem
import com.xrljosedv.nexusscope.model.HeaderFinding
import com.xrljosedv.nexusscope.model.MediaAssetItem
import com.xrljosedv.nexusscope.model.ScreenUiCapture
import com.xrljosedv.nexusscope.model.SearchQueryFinding
import com.xrljosedv.nexusscope.model.SessionIdFinding
import java.io.File

object SavedSessionsStore {

    data class SavedApkIndexItem(
        val packageName: String,
        val appName: String,
        val versionName: String,
        val savedAt: Long,
        val totalEntries: Int,
        val liveCount: Int,
        val apisCount: Int,
        val headersCount: Int,
        val tokensCount: Int,
        val mediaCount: Int
    )

    data class SavedApkSnapshot(
        val index: SavedApkIndexItem,
        val summary: AppScanSummary?,
        val creator: ApkCreatorInfo?,
        val entries: List<CaptureEntry>,
        val headers: List<HeaderFinding>,
        val media: List<MediaAssetItem>,
        val cookies: List<CookieItem>,
        val sessionIds: List<SessionIdFinding>,
        val searches: List<SearchQueryFinding>,
        val screens: List<ScreenUiCapture> = emptyList(),
        val clientKeystores: List<ClientKeystoreFinding> = emptyList(),
        val cryptoSsl: List<CryptoSslFinding> = emptyList(),
        val dexConstants: List<DexConstantFinding> = emptyList(),
        val mtlsTraces: List<MtlsMethodTrace> = emptyList(),
        val firstPartyEps: List<FirstPartyApiEndpoint> = emptyList(),
        val realCredentials: List<RealCredentialFinding> = emptyList(),
        val manifestMeta: List<ManifestMetaEntry> = emptyList(),
        val arscResources: List<ArscResourceEntry> = emptyList(),
        val externalOsint: ExternalOsintInfo? = null,
        val hiddenWebs: List<HiddenWebFinding> = emptyList()
    )

    private val gson: Gson = GsonBuilder().disableHtmlEscaping().create()
    private val fileLock = Any()

    private fun storeDir(context: Context): File {
        return File(context.filesDir, "saved_apks").apply { mkdirs() }
    }

    private fun safeFileName(packageName: String): String {
        val clean = packageName.replace(Regex("[^A-Za-z0-9._-]"), "_")
        return "${clean.take(120)}.json"
    }

    fun savePackageSnapshot(context: Context, packageName: String) {
        if (packageName.isBlank() || packageName == "playground") return
        synchronized(fileLock) {
            try {
                val entries = ScopeRepository.entries.value.filter { it.packageName == packageName }.takeLast(900)
                val headers = ScopeRepository.headers.value.filter { it.packageName == packageName }.takeLast(200)
                val media = ScopeRepository.media.value.filter { it.packageName == packageName }.takeLast(240)
                val searches = ScopeRepository.searchQueries.value.filter { it.packageName == packageName }.takeLast(120)
                val sids = ScopeRepository.sessionIds.value.filter { it.packageName == packageName }.takeLast(120)
                val screens = ScopeRepository.screenCaptures.value.filter { it.packageName == packageName }.takeLast(200)
                val keystores = ScopeRepository.clientKeystores.value.filter { it.packageName == packageName }.takeLast(24)
                val cryptoSsl = ScopeRepository.cryptoSslFindings.value.filter { it.packageName == packageName }.takeLast(120)
                val dexConsts = ScopeRepository.dexConstants.value.filter { it.packageName == packageName }.takeLast(150)
                val mtlsTr = ScopeRepository.mtlsMethodTraces.value.filter { it.packageName == packageName }.takeLast(60)
                val fpEps = ScopeRepository.firstPartyEndpoints.value.filter { it.packageName == packageName }.takeLast(120)
                val realCr = ScopeRepository.realCredentials.value.filter { it.packageName == packageName }.takeLast(200)
                val mfstM = ScopeRepository.manifestMetadata.value.filter { it.packageName == packageName }.takeLast(100)
                val arscR = ScopeRepository.arscResources.value.filter { it.packageName == packageName }.takeLast(150)
                val osintItem = ScopeRepository.externalOsint.value.firstOrNull { it.packageName == packageName }
                val hiddenW = ScopeRepository.hiddenWebFindings.value.filter { it.packageName == packageName }.takeLast(120)
                val summary = ScopeRepository.summaries.value.firstOrNull { it.packageName == packageName }
                val creator = ScopeRepository.creators.value.firstOrNull { it.packageName == packageName }
                if (entries.isEmpty() && media.isEmpty() && headers.isEmpty() && screens.isEmpty()) return

                val appName = summary?.appName
                    ?: creator?.appName
                    ?: entries.firstOrNull()?.appName
                    ?: packageName
                val versionName = summary?.versionName ?: creator?.versionName ?: "1.0"
                val cookies = ScopeRepository.cookies.value.filter { it.appName.equals(appName, true) }.takeLast(120)

                val index = SavedApkIndexItem(
                    packageName = packageName,
                    appName = appName,
                    versionName = versionName,
                    savedAt = System.currentTimeMillis(),
                    totalEntries = entries.size,
                    liveCount = entries.count { "LIVE" in it.tags },
                    apisCount = entries.count { "API" in it.tags && "NOISE" !in it.tags },
                    headersCount = headers.size,
                    tokensCount = entries.sumOf { it.tokens.size } + cookies.count { it.isAuth },
                    mediaCount = media.size
                )

                val snapshot = SavedApkSnapshot(
                    index = index,
                    summary = summary,
                    creator = creator,
                    entries = entries,
                    headers = headers,
                    media = media,
                    cookies = cookies,
                    sessionIds = sids,
                    searches = searches,
                    screens = screens,
                    clientKeystores = keystores,
                    cryptoSsl = cryptoSsl,
                    dexConstants = dexConsts,
                    mtlsTraces = mtlsTr,
                    firstPartyEps = fpEps,
                    realCredentials = realCr,
                    manifestMeta = mfstM,
                    arscResources = arscR,
                    externalOsint = osintItem,
                    hiddenWebs = hiddenW
                )

                val target = File(storeDir(context), safeFileName(packageName))
                target.writeText(gson.toJson(snapshot), Charsets.UTF_8)
            } catch (_: Exception) {
            }
        }
    }

    fun listSavedApks(context: Context): List<SavedApkIndexItem> {
        synchronized(fileLock) {
            val out = ArrayList<SavedApkIndexItem>()
            val files = storeDir(context).listFiles { f -> f.isFile && f.name.endsWith(".json") } ?: return emptyList()
            for (f in files) {
                try {
                    val snap = gson.fromJson(f.readText(Charsets.UTF_8), SavedApkSnapshot::class.java)
                    if (snap?.index != null) out.add(snap.index)
                } catch (_: Exception) {
                }
            }
            return out.sortedByDescending { it.savedAt }
        }
    }

    fun loadPackageSnapshot(context: Context, packageName: String): SavedApkSnapshot? {
        synchronized(fileLock) {
            val file = File(storeDir(context), safeFileName(packageName))
            if (!file.exists()) return null
            return try {
                gson.fromJson(file.readText(Charsets.UTF_8), SavedApkSnapshot::class.java)
            } catch (_: Exception) {
                null
            }
        }
    }

    fun deletePackageSnapshot(context: Context, packageName: String): Boolean {
        synchronized(fileLock) {
            val file = File(storeDir(context), safeFileName(packageName))
            return file.exists() && file.delete()
        }
    }

    fun restoreAllIntoRepository(context: Context) {
        val list = listSavedApks(context).take(8)
        for (item in list) {
            val snap = loadPackageSnapshot(context, item.packageName) ?: continue
            applySnapshotToRepository(snap)
        }
    }

    fun applySnapshotToRepository(snap: SavedApkSnapshot) {
        snap.creator?.let { ScopeRepository.putCreatorInfo(it) }
        snap.summary?.let { ScopeRepository.markScanningFinish(it.packageName, it) }
        if (snap.headers.isNotEmpty()) ScopeRepository.addHeaders(snap.headers)
        if (snap.media.isNotEmpty()) ScopeRepository.addMedia(snap.media)
        if (snap.cookies.isNotEmpty()) ScopeRepository.addCookies(snap.cookies)
        if (snap.sessionIds.isNotEmpty()) ScopeRepository.addSessionIds(snap.sessionIds)
        if (snap.searches.isNotEmpty()) ScopeRepository.addSearchQueries(snap.searches)
        if (snap.entries.isNotEmpty()) ScopeRepository.addBatch(snap.entries)
        if (!snap.screens.isNullOrEmpty()) ScopeRepository.addScreenCaptures(snap.screens)
        if (!snap.clientKeystores.isNullOrEmpty()) ScopeRepository.addClientKeystores(snap.clientKeystores)
        if (!snap.cryptoSsl.isNullOrEmpty()) ScopeRepository.addCryptoSslFindings(snap.cryptoSsl)
        if (!snap.dexConstants.isNullOrEmpty()) ScopeRepository.addDexConstants(snap.dexConstants)
        if (!snap.mtlsTraces.isNullOrEmpty()) ScopeRepository.addMtlsMethodTraces(snap.mtlsTraces)
        if (!snap.firstPartyEps.isNullOrEmpty()) ScopeRepository.addFirstPartyEndpoints(snap.firstPartyEps)
        if (!snap.realCredentials.isNullOrEmpty()) ScopeRepository.addRealCredentials(snap.realCredentials)
        if (!snap.manifestMeta.isNullOrEmpty()) ScopeRepository.addManifestMetadata(snap.manifestMeta)
        if (!snap.arscResources.isNullOrEmpty()) ScopeRepository.addArscResources(snap.arscResources)
        snap.externalOsint?.let { ScopeRepository.putExternalOsint(it) }
        if (!snap.hiddenWebs.isNullOrEmpty()) ScopeRepository.addHiddenWebFindings(snap.hiddenWebs)
    }
}
