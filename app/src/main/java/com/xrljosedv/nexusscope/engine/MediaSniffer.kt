package com.xrljosedv.nexusscope.engine

object MediaSniffer {

    private val IMAGE_EXTS = setOf(
        "png", "jpg", "jpeg", "jfif", "pjpeg", "pjp", "webp", "avif", "heic", "heif",
        "bmp", "dib", "ico", "cur", "tif", "tiff", "jxl", "apng", "tga", "psd", "raw", "dng", "cr2", "nef"
    )
    private val GIF_EXTS = setOf("gif", "gifv", "tgs", "lottie")
    private val SVG_EXTS = setOf("svg", "svgz")
    private val VIDEO_EXTS = setOf(
        "mp4", "m4v", "webm", "mov", "mkv", "avi", "flv", "f4v", "wmv", "asf",
        "3gp", "3g2", "ts", "m2ts", "mts", "m4s", "m3u8", "mpd", "ogv", "mpg", "mpeg", "vob", "rmvb", "hevc", "h264", "h265"
    )
    private val AUDIO_EXTS = setOf(
        "mp3", "m4a", "aac", "wav", "ogg", "oga", "opus", "flac", "wma",
        "amr", "mid", "midi", "aif", "aiff", "alac", "ac3", "dts", "caf", "weba", "mp2", "ra"
    )

    private val JSON_MEDIA_KEY_URL_RE = Regex(
        """["']((?:image|img|photo|pic|thumb|thumbnail|avatar|icon|cover|poster|banner|logo|sticker|preview|snapshot|gif|video|play|stream|download|audio|sound|voice|music|media|resource|file)[A-Za-z0-9_.-]*)["']\s*:\s*["'](https?://[^"'\s<>]{8,600})["']""",
        RegexOption.IGNORE_CASE
    )

    fun classify(url: String, contentType: String = "", magicBytes: ByteArray? = null): Pair<String, String>? {
        val u = url.trim()
        if (u.startsWith("data:", true)) {
            val mime = u.substringAfter("data:").substringBefore(";").lowercase()
            return classifyMime(mime) ?: ("BASE64" to "bin")
        }

        val ct = contentType.substringBefore(";").trim().lowercase()
        classifyMime(ct)?.let { return it }

        if (magicBytes != null && magicBytes.size >= 4) {
            sniffMagicBytes(magicBytes)?.let { return it }
        }

        val cleanPath = u.substringBefore("?").substringBefore("#").lowercase()
        val ext = cleanPath.substringAfterLast('/', "").substringAfterLast('.', "")
        if (ext.isNotEmpty() && ext.length <= 6) {
            when (ext) {
                in SVG_EXTS -> return "SVG" to "svg"
                in GIF_EXTS -> return "GIF" to ext
                in VIDEO_EXTS -> return "VIDEO" to ext
                in AUDIO_EXTS -> return "AUDIO" to ext
                in IMAGE_EXTS -> return "IMAGE" to ext
            }
        }

        val queryLow = u.substringAfter("?", "").lowercase()
        if (queryLow.isNotEmpty()) {
            val fmtMatch = Regex("""(?:format|fmt|ext|type|mime)=(png|jpe?g|webp|avif|heic|gif|svg|mp4|webm|mov|m3u8|mpd|mp3|m4a|ogg|opus|wav|flac)""").find(queryLow)
            if (fmtMatch != null) {
                val f = fmtMatch.groupValues[1]
                when (f) {
                    in SVG_EXTS -> return "SVG" to "svg"
                    in GIF_EXTS -> return "GIF" to f
                    in VIDEO_EXTS -> return "VIDEO" to f
                    in AUDIO_EXTS -> return "AUDIO" to f
                    in IMAGE_EXTS -> return "IMAGE" to f
                }
            }
        }

        return null
    }

    fun classifyMime(mime: String): Pair<String, String>? {
        if (mime.isBlank()) return null
        return when {
            mime.contains("svg") -> "SVG" to "svg"
            mime == "image/gif" -> "GIF" to "gif"
            mime == "image/webp" -> "IMAGE" to "webp"
            mime == "image/avif" -> "IMAGE" to "avif"
            mime == "image/heic" || mime == "image/heif" -> "IMAGE" to "heic"
            mime == "image/jpeg" || mime == "image/jpg" -> "IMAGE" to "jpg"
            mime == "image/png" || mime == "image/apng" -> "IMAGE" to "png"
            mime == "image/bmp" -> "IMAGE" to "bmp"
            mime.contains("icon") -> "IMAGE" to "ico"
            mime == "image/tiff" -> "IMAGE" to "tiff"
            mime.startsWith("image/") -> "IMAGE" to mime.substringAfter("image/").substringBefore("+").ifBlank { "png" }
            mime.contains("mpegurl") || mime.contains("vnd.apple.mpegurl") -> "VIDEO" to "m3u8"
            mime.contains("dash+xml") -> "VIDEO" to "mpd"
            mime == "video/webm" -> "VIDEO" to "webm"
            mime == "video/quicktime" -> "VIDEO" to "mov"
            mime == "video/x-matroska" -> "VIDEO" to "mkv"
            mime == "video/x-flv" -> "VIDEO" to "flv"
            mime == "video/mp2t" -> "VIDEO" to "ts"
            mime == "video/3gpp" -> "VIDEO" to "3gp"
            mime.startsWith("video/") -> "VIDEO" to mime.substringAfter("video/").substringBefore("+").ifBlank { "mp4" }
            mime == "audio/mpeg" -> "AUDIO" to "mp3"
            mime == "audio/mp4" || mime == "audio/x-m4a" -> "AUDIO" to "m4a"
            mime == "audio/ogg" || mime == "audio/opus" -> "AUDIO" to "ogg"
            mime == "audio/wav" || mime == "audio/x-wav" -> "AUDIO" to "wav"
            mime == "audio/flac" -> "AUDIO" to "flac"
            mime == "audio/aac" -> "AUDIO" to "aac"
            mime == "audio/webm" -> "AUDIO" to "weba"
            mime.startsWith("audio/") -> "AUDIO" to mime.substringAfter("audio/").substringBefore("+").ifBlank { "mp3" }
            else -> null
        }
    }

    fun sniffMagicBytes(bytes: ByteArray): Pair<String, String>? {
        if (bytes.size < 4) return null
        val b0 = bytes[0].toInt() and 0xFF
        val b1 = bytes[1].toInt() and 0xFF
        val b2 = bytes[2].toInt() and 0xFF
        val b3 = bytes[3].toInt() and 0xFF

        // PNG: 89 50 4E 47
        if (b0 == 0x89 && b1 == 0x50 && b2 == 0x4E && b3 == 0x47) return "IMAGE" to "png"
        // JPEG: FF D8 FF
        if (b0 == 0xFF && b1 == 0xD8 && b2 == 0xFF) return "IMAGE" to "jpg"
        // GIF87a / GIF89a
        if (b0 == 0x47 && b1 == 0x49 && b2 == 0x46 && b3 == 0x38) return "GIF" to "gif"
        // BMP: BM
        if (b0 == 0x42 && b1 == 0x4D) return "IMAGE" to "bmp"
        // ICO: 00 00 01 00
        if (b0 == 0x00 && b1 == 0x00 && b2 == 0x01 && b3 == 0x00) return "IMAGE" to "ico"
        // TIFF: II* / MM*
        if ((b0 == 0x49 && b1 == 0x49 && b2 == 0x2A && b3 == 0x00) || (b0 == 0x4D && b1 == 0x4D && b2 == 0x00 && b3 == 0x2A)) return "IMAGE" to "tiff"
        // RIFF (WEBP / WAV / AVI)
        if (bytes.size >= 12 && b0 == 0x52 && b1 == 0x49 && b2 == 0x46 && b3 == 0x46) {
            val tag = String(bytes, 8, 4, Charsets.US_ASCII)
            when (tag) {
                "WEBP" -> {
                    val head = String(bytes, 0, minOf(bytes.size, 64), Charsets.ISO_8859_1)
                    return if (head.contains("ANIM")) "GIF" to "webp" else "IMAGE" to "webp"
                }
                "WAVE" -> return "AUDIO" to "wav"
                "AVI " -> return "VIDEO" to "avi"
            }
        }
        // ISO BMFF (ftyp): MP4, MOV, M4A, AVIF, HEIC, 3GP
        if (bytes.size >= 12 && bytes[4] == 'f'.code.toByte() && bytes[5] == 't'.code.toByte() && bytes[6] == 'y'.code.toByte() && bytes[7] == 'p'.code.toByte()) {
            val brand = String(bytes, 8, 4, Charsets.US_ASCII).lowercase()
            return when {
                brand.startsWith("avif") || brand.startsWith("avis") -> "IMAGE" to "avif"
                brand.startsWith("heic") || brand.startsWith("heix") || brand.startsWith("mif1") -> "IMAGE" to "heic"
                brand.startsWith("m4a") -> "AUDIO" to "m4a"
                brand.startsWith("qt") -> "VIDEO" to "mov"
                brand.startsWith("3gp") -> "VIDEO" to "3gp"
                else -> "VIDEO" to "mp4"
            }
        }
        // EBML: WebM / MKV
        if (b0 == 0x1A && b1 == 0x45 && b2 == 0xDF && b3 == 0xA3) {
            val head = String(bytes, 0, minOf(bytes.size, 64), Charsets.ISO_8859_1).lowercase()
            return if (head.contains("webm")) "VIDEO" to "webm" else "VIDEO" to "mkv"
        }
        // FLV
        if (b0 == 0x46 && b1 == 0x4C && b2 == 0x56) return "VIDEO" to "flv"
        // OGG / OPUS
        if (b0 == 0x4F && b1 == 0x67 && b2 == 0x67 && b3 == 0x53) return "AUDIO" to "ogg"
        // FLAC
        if (b0 == 0x66 && b1 == 0x4C && b2 == 0x61 && b3 == 0x43) return "AUDIO" to "flac"
        // MP3 (ID3 or MPEG frame sync)
        if ((b0 == 0x49 && b1 == 0x44 && b2 == 0x33) || (b0 == 0xFF && (b1 and 0xE0) == 0xE0 && (b1 and 0x06) != 0)) {
            return "AUDIO" to "mp3"
        }
        // Text-based media (SVG, HLS, DASH)
        val textHead = String(bytes, 0, minOf(bytes.size, 256), Charsets.UTF_8).trimStart()
        if (textHead.startsWith("#EXTM3U")) return "VIDEO" to "m3u8"
        if (textHead.contains("<MPD", true)) return "VIDEO" to "mpd"
        if (textHead.startsWith("<svg", true) || (textHead.startsWith("<?xml", true) && textHead.contains("<svg", true))) {
            return "SVG" to "svg"
        }
        return null
    }

    fun extractExtensionlessMediaUrlsFromJson(text: String): List<Triple<String, String, String>> {
        if (text.length < 15) return emptyList()
        val cleaned = text.replace("\\/", "/")
        val out = ArrayList<Triple<String, String, String>>()
        val seen = HashSet<String>()
        for (m in JSON_MEDIA_KEY_URL_RE.findAll(cleaned)) {
            if (out.size >= 80) break
            val key = m.groupValues[1].lowercase()
            val url = m.groupValues[2].trimEnd('.', ',', ';', ')', '"', '\'', '>', '\\')
            if (DeviceFilter.isDeviceOsNoiseUrl(url) || !seen.add(url)) continue
            val known = classify(url)
            if (known != null) {
                out.add(Triple(url, known.first, known.second))
            } else {
                val inferred = when {
                    key.contains("gif") -> "GIF" to "gif"
                    key.contains("video") || key.contains("play") || key.contains("stream") -> "VIDEO" to "mp4"
                    key.contains("audio") || key.contains("sound") || key.contains("voice") || key.contains("music") -> "AUDIO" to "mp3"
                    key.contains("svg") -> "SVG" to "svg"
                    else -> "IMAGE" to "webp"
                }
                out.add(Triple(url, inferred.first, inferred.second))
            }
        }
        return out
    }

    fun mimeForExt(ext: String): String {
        return when (ext.lowercase()) {
            "jpg", "jpeg", "jfif" -> "image/jpeg"
            "gif", "gifv" -> "image/gif"
            "webp" -> "image/webp"
            "svg", "svgz" -> "image/svg+xml"
            "avif" -> "image/avif"
            "heic", "heif" -> "image/heic"
            "bmp" -> "image/bmp"
            "ico", "cur" -> "image/x-icon"
            "tif", "tiff" -> "image/tiff"
            "mp4", "m4v" -> "video/mp4"
            "webm" -> "video/webm"
            "mov" -> "video/quicktime"
            "mkv" -> "video/x-matroska"
            "avi" -> "video/x-msvideo"
            "flv" -> "video/x-flv"
            "3gp" -> "video/3gpp"
            "ts", "m2ts" -> "video/mp2t"
            "m3u8" -> "application/vnd.apple.mpegurl"
            "mpd" -> "application/dash+xml"
            "mp3" -> "audio/mpeg"
            "wav" -> "audio/wav"
            "ogg", "oga", "opus" -> "audio/ogg"
            "m4a" -> "audio/mp4"
            "aac" -> "audio/aac"
            "flac" -> "audio/flac"
            "weba" -> "audio/webm"
            else -> "image/png"
        }
    }
}
