package com.nexusscope.data

import android.content.Context
import com.nexusscope.database.AppEntity
import com.nexusscope.database.CaptureSessionEntity
import com.nexusscope.database.ConnectionEntity
import com.nexusscope.database.DnsQueryEntity
import com.nexusscope.database.ErrorEventEntity
import com.nexusscope.database.NexusScopeDatabase
import com.nexusscope.model.CaptureRuntimeStatus
import com.nexusscope.utils.AppPackageHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

class NexusTrafficRepository private constructor(context: Context) {

    private val appContext = context.applicationContext
    private val db = NexusScopeDatabase.getInstance(appContext)
    private val appDao = db.appDao()
    private val sessionDao = db.captureSessionDao()
    private val connectionDao = db.connectionDao()
    private val dnsDao = db.dnsQueryDao()
    private val errorDao = db.errorEventDao()

    private val writeMutex = Mutex()
    private var insertsSinceTrim = 0

    private val _runtimeStatus = MutableStateFlow(CaptureRuntimeStatus())
    val runtimeStatus: StateFlow<CaptureRuntimeStatus> = _runtimeStatus.asStateFlow()

    val appsFlow: Flow<List<AppEntity>> = appDao.observeAllApps()
    val selectedAppCountFlow: Flow<Int> = appDao.observeSelectedCount()
    val recentConnectionsFlow: Flow<List<ConnectionEntity>> = connectionDao.observeRecentConnections(300)
    val recentDnsFlow: Flow<List<DnsQueryEntity>> = dnsDao.observeRecentDns(250)
    val sessionsFlow: Flow<List<CaptureSessionEntity>> = sessionDao.observeSessions()
    val errorsFlow: Flow<List<ErrorEventEntity>> = errorDao.observeErrors()

    val totalConnectionsCountFlow: Flow<Int> = connectionDao.observeTotalCount()
    val httpsConnectionsCountFlow: Flow<Int> = connectionDao.observeHttpsCount()
    val httpConnectionsCountFlow: Flow<Int> = connectionDao.observeHttpCount()
    val dnsCountFlow: Flow<Int> = dnsDao.observeTotalCount()
    val totalBytesSentFlow: Flow<Long> = connectionDao.observeTotalBytesSent()
    val totalBytesReceivedFlow: Flow<Long> = connectionDao.observeTotalBytesReceived()
    val errorCountFlow: Flow<Int> = errorDao.observeErrorCount()

    fun updateRuntimeStatus(transform: (CaptureRuntimeStatus) -> CaptureRuntimeStatus) {
        _runtimeStatus.value = transform(_runtimeStatus.value)
    }

    suspend fun syncInstalledApps() = withContext(Dispatchers.IO) {
        try {
            val previouslySelected = appDao.getSelectedPackageNames().toSet()
            val installed = AppPackageHelper.loadInstalledApps(appContext)
            val entities = installed.map { meta ->
                AppEntity(
                    packageName = meta.packageName,
                    appName = meta.appName,
                    uid = meta.uid,
                    isSystemApp = meta.isSystemApp,
                    isSelected = meta.packageName in previouslySelected
                )
            }
            appDao.upsertAll(entities)
        } catch (ex: Exception) {
            recordError(null, "AppSync", "No se pudieron cargar aplicaciones instaladas", ex.message)
        }
    }

    suspend fun setAppSelected(packageName: String, selected: Boolean) = withContext(Dispatchers.IO) {
        appDao.updateSelection(packageName, selected)
    }

    suspend fun clearSelectedApps() = withContext(Dispatchers.IO) {
        appDao.clearAllSelections()
    }

    suspend fun getSelectedPackageNames(): List<String> = withContext(Dispatchers.IO) {
        appDao.getSelectedPackageNames()
    }

    suspend fun startCaptureSession(selectedPackages: List<String>): Long = withContext(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        val id = sessionDao.insertSession(
            CaptureSessionEntity(
                startedAt = now,
                selectedPackagesCsv = selectedPackages.joinToString(","),
                status = "ACTIVE"
            )
        )
        updateRuntimeStatus {
            it.copy(
                isRunning = true,
                activeSessionId = id,
                startedAtMillis = now,
                selectedAppCount = selectedPackages.size,
                lastErrorMessage = null
            )
        }
        id
    }

    suspend fun finishCaptureSession(sessionId: Long, status: String = "COMPLETED") = withContext(Dispatchers.IO) {
        try {
            val connCount = connectionDao.countForSession(sessionId)
            val dnsCount = dnsDao.countForSession(sessionId)
            val sent = connectionDao.sumSentForSession(sessionId)
            val recv = connectionDao.sumReceivedForSession(sessionId)
            sessionDao.finalizeSession(
                id = sessionId,
                finishedAt = System.currentTimeMillis(),
                status = status,
                connCount = connCount,
                dnsCount = dnsCount,
                sent = sent,
                received = recv
            )
        } catch (_: Exception) {
        } finally {
            updateRuntimeStatus {
                it.copy(isRunning = false, activeConnectionsCount = 0)
            }
        }
    }

    suspend fun recordObservedConnection(connection: ConnectionEntity) = withContext(Dispatchers.IO) {
        writeMutex.withLock {
            try {
                val dedupSince = connection.timestamp - DEDUP_WINDOW_MS
                val existing = connectionDao.findRecentDuplicate(connection.dedupKey, dedupSince)
                if (existing != null) {
                    connectionDao.mergeUpdate(
                        id = existing.id,
                        addSent = connection.bytesSent,
                        addReceived = connection.bytesReceived,
                        timestamp = connection.timestamp,
                        domain = connection.domain,
                        httpMethod = connection.httpMethod,
                        httpPath = connection.httpPath,
                        httpStatusCode = connection.httpStatusCode,
                        contentType = connection.contentType,
                        tlsVersion = connection.tlsVersion,
                        tlsAlpn = connection.tlsAlpn,
                        metadata = connection.metadata
                    )
                } else {
                    connectionDao.insert(connection)
                }
                insertsSinceTrim++
                if (insertsSinceTrim >= 50) {
                    insertsSinceTrim = 0
                    connectionDao.trimToLimit(MAX_CONNECTION_ROWS)
                    val sId = connection.sessionId
                    sessionDao.updateSessionCounters(
                        id = sId,
                        connCount = connectionDao.countForSession(sId),
                        dnsCount = dnsDao.countForSession(sId),
                        sent = connectionDao.sumSentForSession(sId),
                        received = connectionDao.sumReceivedForSession(sId)
                    )
                }
            } catch (ex: Exception) {
                errorDao.insert(
                    ErrorEventEntity(
                        sessionId = connection.sessionId,
                        component = "Database",
                        message = "Error almacenando conexión",
                        detail = ex.message
                    )
                )
            }
        }
    }

    suspend fun recordDnsQuery(
        sessionId: Long,
        domain: String,
        appName: String,
        packageName: String,
        resolvedIp: String?,
        queryType: String
    ) = withContext(Dispatchers.IO) {
        writeMutex.withLock {
            try {
                val now = System.currentTimeMillis()
                val existing = dnsDao.findRecentDuplicate(domain, packageName, now - DNS_DEDUP_WINDOW_MS)
                if (existing != null) {
                    dnsDao.updateResolvedIp(existing.id, resolvedIp, now)
                } else {
                    dnsDao.insert(
                        DnsQueryEntity(
                            sessionId = sessionId,
                            domain = domain,
                            appName = appName,
                            packageName = packageName,
                            resolvedIp = resolvedIp,
                            queryType = queryType,
                            timestamp = now
                        )
                    )
                    dnsDao.trimToLimit(MAX_DNS_ROWS)
                }
            } catch (_: Exception) {
            }
        }
    }

    suspend fun recordError(
        sessionId: Long?,
        component: String,
        message: String,
        detail: String? = null
    ) = withContext(Dispatchers.IO) {
        try {
            errorDao.insert(
                ErrorEventEntity(
                    sessionId = sessionId,
                    component = component,
                    message = message,
                    detail = detail
                )
            )
            errorDao.trimToLimit(MAX_ERROR_ROWS)
            updateRuntimeStatus { it.copy(lastErrorMessage = "$component: $message") }
        } catch (_: Exception) {
        }
    }

    suspend fun getConnectionById(id: Long): ConnectionEntity? = withContext(Dispatchers.IO) {
        connectionDao.getById(id)
    }

    suspend fun getConnectionsPaged(page: Int, pageSize: Int, sessionId: Long? = null): List<ConnectionEntity> =
        withContext(Dispatchers.IO) {
            val offset = maxOf(0, page) * pageSize
            if (sessionId != null) {
                connectionDao.getSessionConnectionsPaged(sessionId, pageSize, offset)
            } else {
                connectionDao.getConnectionsPaged(pageSize, offset)
            }
        }

    suspend fun getSessionById(sessionId: Long): CaptureSessionEntity? = withContext(Dispatchers.IO) {
        sessionDao.getSessionById(sessionId)
    }

    suspend fun getLatestSession(): CaptureSessionEntity? = withContext(Dispatchers.IO) {
        sessionDao.getLatestSession()
    }

    suspend fun getExportConnections(sessionId: Long?): List<ConnectionEntity> = withContext(Dispatchers.IO) {
        if (sessionId != null) connectionDao.getAllForSession(sessionId) else connectionDao.getAllForExport(MAX_CONNECTION_ROWS)
    }

    suspend fun getExportDns(sessionId: Long?): List<DnsQueryEntity> = withContext(Dispatchers.IO) {
        if (sessionId != null) dnsDao.getAllForSession(sessionId) else dnsDao.getAllForExport(MAX_DNS_ROWS)
    }

    suspend fun clearAllHistory() = withContext(Dispatchers.IO) {
        writeMutex.withLock {
            connectionDao.clearAll()
            dnsDao.clearAll()
            sessionDao.clearAll()
            errorDao.clearAll()
        }
    }

    companion object {
        const val MAX_CONNECTION_ROWS = 3000
        const val MAX_DNS_ROWS = 1500
        const val MAX_ERROR_ROWS = 300
        private const val DEDUP_WINDOW_MS = 12_000L
        private const val DNS_DEDUP_WINDOW_MS = 15_000L

        @Volatile
        private var INSTANCE: NexusTrafficRepository? = null

        fun getInstance(context: Context): NexusTrafficRepository {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: NexusTrafficRepository(context.applicationContext).also { INSTANCE = it }
            }
        }
    }
}
