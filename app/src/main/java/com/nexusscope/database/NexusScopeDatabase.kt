package com.nexusscope.database

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(
    entities = [
        AppEntity::class,
        CaptureSessionEntity::class,
        ConnectionEntity::class,
        DnsQueryEntity::class,
        ErrorEventEntity::class
    ],
    version = 1,
    exportSchema = false
)
abstract class NexusScopeDatabase : RoomDatabase() {

    abstract fun appDao(): AppDao
    abstract fun captureSessionDao(): CaptureSessionDao
    abstract fun connectionDao(): ConnectionDao
    abstract fun dnsQueryDao(): DnsQueryDao
    abstract fun errorEventDao(): ErrorEventDao

    companion object {
        @Volatile
        private var INSTANCE: NexusScopeDatabase? = null

        fun getInstance(context: Context): NexusScopeDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    NexusScopeDatabase::class.java,
                    "nexusscope_traffic.db"
                )
                    .fallbackToDestructiveMigration()
                    .build()
                    .also { INSTANCE = it }
            }
        }
    }
}
