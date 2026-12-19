package com.xrljosedv.nexusscope.engine

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.util.Base64
import android.util.LruCache
import android.view.View
import android.widget.ImageView
import android.widget.TextView
import com.xrljosedv.nexusscope.NexusScopeApp
import com.xrljosedv.nexusscope.model.MediaAssetItem
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.brotli.BrotliInterceptor
import java.util.concurrent.TimeUnit
import java.util.zip.ZipFile

object RemoteAssetLoader {

    private val mediaClient: OkHttpClient = OkHttpClient.Builder()
        .addInterceptor(BrotliInterceptor)
        .connectTimeout(7, TimeUnit.SECONDS)
        .readTimeout(12, TimeUnit.SECONDS)
        .followRedirects(true)
        .build()

    private val memoryCache = object : LruCache<String, Bitmap>(32 * 1024) {
        override fun sizeOf(key: String, value: Bitmap): Int = value.byteCount / 1024
    }

    private val liveBinaryCache = object : LruCache<String, ByteArray>(24 * 1024) {
        override fun sizeOf(key: String, value: ByteArray): Int = maxOf(1, value.size / 1024)
    }

    fun putLiveBinary(id: String, bytes: ByteArray) {
        if (bytes.isNotEmpty() && bytes.size <= 4 * 1024 * 1024) {
            liveBinaryCache.put(id, bytes)
        }
    }

    fun getLiveBinary(id: String): ByteArray? = liveBinaryCache.get(id)

    fun clearTransientCaches() {
        try { memoryCache.evictAll() } catch (_: Exception) {}
        try { liveBinaryCache.evictAll() } catch (_: Exception) {}
    }

    fun loadCustomWallpaper(context: Context, scope: CoroutineScope, imageView: ImageView) {
        val cacheFile = File(context.cacheDir, "nexus_custom_bg_v5.jpg")
        if (cacheFile.exists() && cacheFile.length() > 1000) {
            decodeFileInto(cacheFile, 1280)?.let { imageView.setImageBitmap(it) }
            return
        }
        scope.launch(Dispatchers.IO) {
            val bmp = downloadAndCache(NexusScopeApp.CUSTOM_BG_URL, cacheFile, 1280)
            if (bmp != null) withContext(Dispatchers.Main) { imageView.setImageBitmap(bmp) }
        }
    }

    fun loadCustomIcon(context: Context, scope: CoroutineScope, imageView: ImageView) {
        val cacheFile = File(context.cacheDir, "nexus_custom_icon_v5.png")
        if (cacheFile.exists() && cacheFile.length() > 500) {
            decodeFileInto(cacheFile, 256)?.let { imageView.setImageBitmap(it) }
            return
        }
        scope.launch(Dispatchers.IO) {
            val bmp = downloadAndCache(NexusScopeApp.CUSTOM_ICON_URL, cacheFile, 256)
            if (bmp != null) withContext(Dispatchers.Main) { imageView.setImageBitmap(bmp) }
        }
    }

    fun loadMediaThumb(
        item: MediaAssetItem,
        maxDim: Int,
        scope: CoroutineScope,
        target: ImageView,
        fallbackLabel: TextView? = null
    ) {
        val key = "${item.id}_$maxDim"
        target.tag = key
        val cached = memoryCache.get(key)
        if (cached != null) {
            target.setImageBitmap(cached)
            fallbackLabel?.visibility = View.GONE
            return
        }
        target.setImageBitmap(null)
        fallbackLabel?.visibility = View.VISIBLE
        fallbackLabel?.text = when (item.mediaType) {
            "VIDEO" -> "▶ VIDEO"
            "AUDIO" -> "♪ AUDIO"
            "SVG" -> "◇ SVG"
            "GIF" -> "✦ GIF"
            "BASE64" -> "B64"
            else -> item.formatExt.uppercase().ifBlank { "IMG" }
        }
        if (item.mediaType in setOf("VIDEO", "AUDIO", "SVG")) return

        scope.launch(Dispatchers.IO) {
            val bmp = when (item.sourceKind) {
                "LIVE_BIN", "LIVE_CAPTURE" -> liveBinaryCache.get(item.id)?.let { decodeSampledBytes(it, maxDim) }
                "URL" -> liveBinaryCache.get(item.id)?.let { decodeSampledBytes(it, maxDim) }
                    ?: fetchRemoteBitmap(item.urlOrEntryPath, maxDim)
                "APK" -> extractApkBitmap(item.apkPath, item.urlOrEntryPath, maxDim)
                "BASE64" -> decodeBase64Bitmap(item.inlineData.ifEmpty { item.urlOrEntryPath }, maxDim)
                else -> null
            }
            if (bmp != null) {
                memoryCache.put(key, bmp)
                withContext(Dispatchers.Main) {
                    if (target.tag == key) {
                        target.setImageBitmap(bmp)
                        fallbackLabel?.visibility = View.GONE
                    }
                }
            }
        }
    }

    fun readMediaBytes(item: MediaAssetItem): ByteArray? {
        liveBinaryCache.get(item.id)?.let { return it }
        return try {
            when (item.sourceKind) {
                "URL" -> {
                    val rb = Request.Builder()
                        .url(item.urlOrEntryPath)
                        .header("User-Agent", "Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 Chrome/128.0.0.0 Mobile Safari/537.36")
                        .header("Accept", "image/avif,image/webp,image/apng,image/*,video/*,audio/*,*/*;q=0.8")
                    DeepMediaEngine.buildRefererForUrl(item.urlOrEntryPath)?.let { rb.header("Referer", it) }
                    mediaClient.newCall(rb.build()).execute().use { resp ->
                        if (!resp.isSuccessful) null else resp.body?.bytes()
                    }
                }
                "APK" -> {
                    ZipFile(item.apkPath).use { zip ->
                        val ze = zip.getEntry(item.urlOrEntryPath) ?: return null
                        zip.getInputStream(ze).use { it.readBytes() }
                    }
                }
                "BASE64" -> {
                    val raw = item.inlineData.ifEmpty { item.urlOrEntryPath }
                    Base64.decode(raw.substringAfter("base64,", raw).trim(), Base64.DEFAULT)
                }
                "SVG_INLINE" -> item.inlineData.toByteArray(Charsets.UTF_8)
                else -> null
            }
        } catch (_: Exception) { null }
    }

    fun buildPreviewHtml(item: MediaAssetItem, bytes: ByteArray?): String {
        val bg = "background:repeating-conic-gradient(#121a2d 0% 25%, #0c1222 0% 50%) 50% / 18px 18px;"
        val head = "<!doctype html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>" +
            "<style>html,body{margin:0;padding:8px;width:100%;height:100%;box-sizing:border-box;display:flex;align-items:center;justify-content:center;$bg}" +
            "img,video,svg{max-width:100%;max-height:226px;border-radius:10px;object-fit:contain;box-shadow:0 6px 24px rgba(0,0,0,.55)}" +
            "audio{width:95%}</style></head><body>"

        val bin = bytes ?: liveBinaryCache.get(item.id)
        val body = when {
            item.sourceKind == "SVG_INLINE" -> item.inlineData
            item.mediaType == "SVG" && bin != null -> String(bin, Charsets.UTF_8)
            item.mediaType == "VIDEO" && bin != null -> {
                val b64 = Base64.encodeToString(bin, Base64.NO_WRAP)
                val mime = if (item.formatExt.equals("webm", true)) "video/webm" else "video/mp4"
                "<video controls autoplay muted playsinline loop src='data:$mime;base64,$b64'></video>"
            }
            item.mediaType == "VIDEO" && item.sourceKind == "URL" ->
                "<video controls autoplay muted playsinline loop src='${escAttr(item.urlOrEntryPath)}'></video>"
            item.mediaType == "AUDIO" && bin != null -> {
                val b64 = Base64.encodeToString(bin, Base64.NO_WRAP)
                "<audio controls src='data:audio/mpeg;base64,$b64'></audio>"
            }
            item.mediaType == "AUDIO" && item.sourceKind == "URL" ->
                "<audio controls autoplay src='${escAttr(item.urlOrEntryPath)}'></audio>"
            bin != null -> {
                val b64 = Base64.encodeToString(bin, Base64.NO_WRAP)
                "<img src='data:${mimeForExt(item.formatExt)};base64,$b64' />"
            }
            item.sourceKind == "BASE64" -> "<img src='${escAttr(item.inlineData.ifEmpty { item.urlOrEntryPath })}' />"
            item.sourceKind == "URL" -> "<img src='${escAttr(item.urlOrEntryPath)}' />"
            else -> "<div style='color:#94a3b8;font-family:monospace;font-size:12px'>Sin vista previa</div>"
        }
        return "$head$body</body></html>"
    }

    fun mimeForExt(ext: String): String = MediaSniffer.mimeForExt(ext)

    private fun legacyMimeForExt(ext: String): String {
        return when (ext.lowercase()) {
            "jpg", "jpeg" -> "image/jpeg"
            "gif" -> "image/gif"
            "webp" -> "image/webp"
            "svg" -> "image/svg+xml"
            "avif" -> "image/avif"
            "bmp" -> "image/bmp"
            "ico" -> "image/x-icon"
            "mp4" -> "video/mp4"
            "webm" -> "video/webm"
            "mov" -> "video/quicktime"
            "m3u8" -> "application/vnd.apple.mpegurl"
            "mp3" -> "audio/mpeg"
            "wav" -> "audio/wav"
            "ogg" -> "audio/ogg"
            "m4a" -> "audio/mp4"
            else -> "image/png"
        }
    }

    private fun escAttr(s: String): String = s.replace("&", "&amp;").replace("'", "&#39;").replace("\"", "&quot;")

    private fun decodeBase64Bitmap(dataUri: String, maxDim: Int): Bitmap? {
        return try {
            val b64 = dataUri.substringAfter("base64,", dataUri).trim()
            decodeSampledBytes(Base64.decode(b64, Base64.DEFAULT), maxDim)
        } catch (_: Exception) { null }
    }

    private fun extractApkBitmap(apkPath: String, entryPath: String, maxDim: Int): Bitmap? {
        if (apkPath.isBlank() || entryPath.isBlank()) return null
        return try {
            ZipFile(apkPath).use { zip ->
                val ze = zip.getEntry(entryPath) ?: return null
                decodeSampledBytes(zip.getInputStream(ze).use { it.readBytes() }, maxDim)
            }
        } catch (_: Exception) { null }
    }

    private fun fetchRemoteBitmap(url: String, maxDim: Int): Bitmap? {
        return try {
            val rb = Request.Builder()
                .url(url)
                .header("User-Agent", "Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 Chrome/128.0.0.0 Mobile Safari/537.36")
                .header("Accept", "image/avif,image/webp,image/apng,image/*,*/*;q=0.8")
            DeepMediaEngine.buildRefererForUrl(url)?.let { rb.header("Referer", it) }
            mediaClient.newCall(rb.build()).execute().use { resp ->
                if (!resp.isSuccessful) return null
                val bytes = resp.body?.bytes() ?: return null
                decodeSampledBytes(bytes, maxDim)
            }
        } catch (_: Exception) { null }
    }

    private fun downloadAndCache(url: String, dest: File, maxDim: Int): Bitmap? {
        return try {
            val req = Request.Builder().url(url).header("User-Agent", "Mozilla/5.0").build()
            mediaClient.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return null
                val bytes = resp.body?.bytes() ?: return null
                if (bytes.size < 100) return null
                FileOutputStream(dest).use { it.write(bytes) }
                decodeSampledBytes(bytes, maxDim)
            }
        } catch (_: Exception) { null }
    }

    private fun decodeFileInto(file: File, maxDim: Int): Bitmap? {
        return try { decodeSampledBytes(file.readBytes(), maxDim) } catch (_: Exception) { null }
    }

    private fun decodeSampledBytes(bytes: ByteArray, maxDim: Int): Bitmap? {
        if (bytes.isEmpty()) return null
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
        var sample = 1
        while (bounds.outWidth / sample > maxDim || bounds.outHeight / sample > maxDim) sample *= 2
        return BitmapFactory.decodeByteArray(bytes, 0, bytes.size, BitmapFactory.Options().apply { inSampleSize = sample })
    }
}
