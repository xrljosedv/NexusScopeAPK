package com.nexusscope.database

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface AppDao {
    @Query("SELECT * FROM monitored_apps ORDER BY isSelected DESC, isSystemApp ASC, appName ASC")
    fun observeAllApps(): Flow<List<AppEntity>>

    @Query("SELECT packageName FROM monitored_apps WHERE isSelected = 1")
    suspend fun getSelectedPackageNames(): List<String>

    @Query("SELECT COUNT(*) FROM monitored_apps WHERE isSelected = 1")
    fun observeSelectedCount(): Flow<Int>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(apps: List<AppEntity>)

    @Query("UPDATE monitored_apps SET isSelected = :selected, updatedAt = :updatedAt WHERE packageName = :packageName")
    suspend fun updateSelection(packageName: String, selected: Boolean, updatedAt: Long = System.currentTimeMillis())

    @Query("UPDATE monitored_apps SET isSelected = 0")
    suspend fun clearAllSelections()
}

@Dao
interface CaptureSessionDao {
    @Insert
    suspend fun insertSession(session: CaptureSessionEntity): Long

    @Query("SELECT * FROM capture_sessions ORDER BY startedAt DESC LIMIT 50")
    fun observeSessions(): Flow<List<CaptureSessionEntity>>

    @Query("SELECT * FROM capture_sessions WHERE id = :id LIMIT 1")
    suspend fun getSessionById(id: Long): CaptureSessionEntity?

    @Query("SELECT * FROM capture_sessions ORDER BY startedAt DESC LIMIT 1")
    suspend fun getLatestSession(): CaptureSessionEntity?

    @Query("UPDATE capture_sessions SET finishedAt = :finishedAt, status = :status, connectionCount = :connCount, dnsCount = :dnsCount, totalBytesSent = :sent, totalBytesReceived = :received WHERE id = :id")
    suspend fun finalizeSession(
        id: Long,
        finishedAt: Long,
        status: String,
        connCount: Int,
        dnsCount: Int,
        sent: Long,
        received: Long
    )

    @Query("UPDATE capture_sessions SET connectionCount = :connCount, dnsCount = :dnsCount, totalBytesSent = :sent, totalBytesReceived = :received WHERE id = :id")
    suspend fun updateSessionCounters(id: Long, connCount: Int, dnsCount: Int, sent: Long, received: Long)

    @Query("DELETE FROM capture_sessions")
    suspend fun clearAll()
}

@Dao
interface ConnectionDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(connection: ConnectionEntity): Long

    @Query("SELECT * FROM network_connections ORDER BY timestamp DESC LIMIT :limit")
    fun observeRecentConnections(limit: Int = 250): Flow<List<ConnectionEntity>>

    @Query("SELECT * FROM network_connections WHERE id = :id LIMIT 1")
    suspend fun getById(id: Long): ConnectionEntity?

    @Query("SELECT * FROM network_connections WHERE dedupKey = :dedupKey AND timestamp >= :sinceMillis ORDER BY timestamp DESC LIMIT 1")
    suspend fun findRecentDuplicate(dedupKey: String, sinceMillis: Long): ConnectionEntity?

    @Query("UPDATE network_connections SET bytesSent = bytesSent + :addSent, bytesReceived = bytesReceived + :addReceived, timestamp = :timestamp, domain = COALESCE(:domain, domain), httpMethod = COALESCE(:httpMethod, httpMethod), httpPath = COALESCE(:httpPath, httpPath), httpStatusCode = COALESCE(:httpStatusCode, httpStatusCode), contentType = COALESCE(:contentType, contentType), tlsVersion = COALESCE(:tlsVersion, tlsVersion), tlsAlpn = COALESCE(:tlsAlpn, tlsAlpn), metadata = COALESCE(:metadata, metadata) WHERE id = :id")
    suspend fun mergeUpdate(
        id: Long,
        addSent: Long,
        addReceived: Long,
        timestamp: Long,
        domain: String?,
        httpMethod: String?,
        httpPath: String?,
        httpStatusCode: Int?,
        contentType: String?,
        tlsVersion: String?,
        tlsAlpn: String?,
        metadata: String?
    )

    @Query("SELECT * FROM network_connections ORDER BY timestamp DESC LIMIT :limit OFFSET :offset")
    suspend fun getConnectionsPaged(limit: Int, offset: Int): List<ConnectionEntity>

    @Query("SELECT * FROM network_connections WHERE sessionId = :sessionId ORDER BY timestamp DESC LIMIT :limit OFFSET :offset")
    suspend fun getSessionConnectionsPaged(sessionId: Long, limit: Int, offset: Int): List<ConnectionEntity>

    @Query("SELECT * FROM network_connections WHERE sessionId = :sessionId ORDER BY timestamp ASC")
    suspend fun getAllForSession(sessionId: Long): List<ConnectionEntity>

    @Query("SELECT * FROM network_connections ORDER BY timestamp ASC LIMIT :limit")
    suspend fun getAllForExport(limit: Int = 3000): List<ConnectionEntity>

    @Query("SELECT COUNT(*) FROM network_connections")
    fun observeTotalCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM network_connections WHERE protocol = 'HTTPS'")
    fun observeHttpsCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM network_connections WHERE protocol = 'HTTP'")
    fun observeHttpCount(): Flow<Int>

    @Query("SELECT COALESCE(SUM(bytesSent), 0) FROM network_connections")
    fun observeTotalBytesSent(): Flow<Long>

    @Query("SELECT COALESCE(SUM(bytesReceived), 0) FROM network_connections")
    fun observeTotalBytesReceived(): Flow<Long>

    @Query("SELECT COUNT(*) FROM network_connections WHERE sessionId = :sessionId")
    suspend fun countForSession(sessionId: Long): Int

    @Query("SELECT COALESCE(SUM(bytesSent), 0) FROM network_connections WHERE sessionId = :sessionId")
    suspend fun sumSentForSession(sessionId: Long): Long

    @Query("SELECT COALESCE(SUM(bytesReceived), 0) FROM network_connections WHERE sessionId = :sessionId")
    suspend fun sumReceivedForSession(sessionId: Long): Long

    @Query("DELETE FROM network_connections WHERE id NOT IN (SELECT id FROM network_connections ORDER BY timestamp DESC LIMIT :maxRows)")
    suspend fun trimToLimit(maxRows: Int)

    @Query("DELETE FROM network_connections")
    suspend fun clearAll()
}

@Dao
interface DnsQueryDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(query: DnsQueryEntity): Long

    @Query("SELECT * FROM dns_queries ORDER BY timestamp DESC LIMIT :limit")
    fun observeRecentDns(limit: Int = 250): Flow<List<DnsQueryEntity>>

    @Query("SELECT * FROM dns_queries WHERE domain = :domain AND packageName = :packageName AND timestamp >= :sinceMillis LIMIT 1")
    suspend fun findRecentDuplicate(domain: String, packageName: String, sinceMillis: Long): DnsQueryEntity?

    @Query("UPDATE dns_queries SET resolvedIp = COALESCE(:resolvedIp, resolvedIp), timestamp = :timestamp WHERE id = :id")
    suspend fun updateResolvedIp(id: Long, resolvedIp: String?, timestamp: Long)

    @Query("SELECT * FROM dns_queries WHERE sessionId = :sessionId ORDER BY timestamp ASC")
    suspend fun getAllForSession(sessionId: Long): List<DnsQueryEntity>

    @Query("SELECT * FROM dns_queries ORDER BY timestamp ASC LIMIT :limit")
    suspend fun getAllForExport(limit: Int = 1500): List<DnsQueryEntity>

    @Query("SELECT COUNT(*) FROM dns_queries")
    fun observeTotalCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM dns_queries WHERE sessionId = :sessionId")
    suspend fun countForSession(sessionId: Long): Int

    @Query("DELETE FROM dns_queries WHERE id NOT IN (SELECT id FROM dns_queries ORDER BY timestamp DESC LIMIT :maxRows)")
    suspend fun trimToLimit(maxRows: Int)

    @Query("DELETE FROM dns_queries")
    suspend fun clearAll()
}

@Dao
interface ErrorEventDao {
    @Insert
    suspend fun insert(event: ErrorEventEntity): Long

    @Query("SELECT * FROM error_events ORDER BY timestamp DESC LIMIT 100")
    fun observeErrors(): Flow<List<ErrorEventEntity>>

    @Query("SELECT COUNT(*) FROM error_events")
    fun observeErrorCount(): Flow<Int>

    @Query("DELETE FROM error_events WHERE id NOT IN (SELECT id FROM error_events ORDER BY timestamp DESC LIMIT :maxRows)")
    suspend fun trimToLimit(maxRows: Int)

    @Query("DELETE FROM error_events")
    suspend fun clearAll()
}
