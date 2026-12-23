package com.xrljosedv.nexusscope.engine

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

object DexRetrofitParser {

    data class RetrofitEndpoint(
        val method: String,
        val path: String,
        val headers: List<String>,
        val queryParams: List<String>,
        val fieldParams: List<String>,
        val headerParams: List<String>,
        val partParams: List<String>,
        val isMultipart: Boolean,
        val className: String,
        val methodName: String = "",
        val pathParams: List<String> = emptyList()
    )

    data class DexExactRouteSweep(
        val retrofitEndpoints: List<RetrofitEndpoint>,
        val exactRelativePaths: List<Pair<String, String>>,
        val exactFullUrls: List<String>,
        val signingHints: List<String>
    )

    private val HTTP_ANNO_MAP = mapOf(
        "Lretrofit2/http/GET;" to "GET",
        "Lretrofit2/http/POST;" to "POST",
        "Lretrofit2/http/PUT;" to "PUT",
        "Lretrofit2/http/DELETE;" to "DELETE",
        "Lretrofit2/http/PATCH;" to "PATCH",
        "Lretrofit2/http/HEAD;" to "HEAD",
        "Lretrofit2/http/OPTIONS;" to "OPTIONS",
        "Lretrofit2/http/HTTP;" to "HTTP",
        "Lretrofit/http/GET;" to "GET",
        "Lretrofit/http/POST;" to "POST",
        "Lretrofit/http/PUT;" to "PUT",
        "Lretrofit/http/DELETE;" to "DELETE",
        "Lretrofit/http/PATCH;" to "PATCH"
    )

    private val EXACT_ROUTE_RE = Regex(
        """^/?(?:(?:api|rest|rpc|graphql|gql|oauth|auth|v[0-9]{1,2}|app|client|mobile|web|h5|open|public|gateway|service|svc|server|ai|chat|bot|llm|drama|playlet|short|series|episode|episodes|chapter|chapters|video|videos|movie|movies|stream|media|play|search|query|suggest|recommend|feed|home|index|discover|rank|hot|trending|category|categories|tag|tags|detail|info|list|item|items|user|users|member|account|profile|device|session|token|login|logout|register|sign|pay|order|vip|config|setting|settings|init|boot|check|update|version|upload|download|file|files|image|images|sticker|stickers|pack|packs|translate|tts|asr|voice|audio|speak|ask|completion|completions|conversation|message|messages)/[A-Za-z0-9_\-./{}:?=&%]{1,160})$""",
        RegexOption.IGNORE_CASE
    )

    private val OBFUSCATED_ANNO_PATH_RE = Regex(
        """^(?:https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{6,260}|/?[a-zA-Z0-9_\-.]+(?:/[a-zA-Z0-9_\-.{}]+){1,8}(?:\?[a-zA-Z0-9_\-=&%{}]+)?)$"""
    )

    private val NOISE_PATH_RE = Regex(
        """^(?:/?(?:android|androidx|java|javax|kotlin|kotlinx|com/google|com/android|com/facebook|org/apache|org/slf4j|META-INF|res/|assets/|lib/|proc/|sys/|dev/|data/|system/|storage/|sdcard/|usr/|etc/|var/|tmp/|vendor/|apex/|dalvik|okhttp3|retrofit2|kotlin/)|\.(?:png|jpg|jpeg|webp|gif|svg|ico|xml|ttf|otf|woff2?|css|so|dex|class|jar|apk|zip|pro)$)""",
        RegexOption.IGNORE_CASE
    )

    private val FULL_URL_RE = Regex("""(?:https?|wss?)://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{6,450}""", RegexOption.IGNORE_CASE)

    private val SIGN_HINT_RE = Regex(
        """(?:HmacSHA1|HmacSHA256|HmacSHA512|HmacMD5|SHA256withRSA|AES/CBC|AES/GCM|AES/ECB|PBKDF2|x-sign|x-signature|x-timestamp|x-nonce|x-app-key|x-api-key|x-access-token|x-auth-token|x-device-id|x-token|sign_key|app_secret|client_secret)""",
        RegexOption.IGNORE_CASE
    )

    fun extractRetrofitEndpoints(dexBytes: ByteArray): List<RetrofitEndpoint> {
        return extractExactRoutesFromDex(dexBytes).retrofitEndpoints
    }

    fun extractExactRoutesFromDex(dexBytes: ByteArray): DexExactRouteSweep {
        val out = ArrayList<RetrofitEndpoint>()
        val relRoutes = LinkedHashSet<Pair<String, String>>()
        val fullUrls = LinkedHashSet<String>()
        val signingHints = LinkedHashSet<String>()

        if (dexBytes.size < 112 ||
            dexBytes[0] != 'd'.code.toByte() ||
            dexBytes[1] != 'e'.code.toByte() ||
            dexBytes[2] != 'x'.code.toByte() ||
            dexBytes[3] != '\n'.code.toByte()
        ) {
            return DexExactRouteSweep(out, emptyList(), emptyList(), emptyList())
        }

        try {
            val buf = ByteBuffer.wrap(dexBytes).order(ByteOrder.LITTLE_ENDIAN)
            val stringIdsSize = buf.getInt(56)
            val stringIdsOff = buf.getInt(60)
            val typeIdsSize = buf.getInt(64)
            val typeIdsOff = buf.getInt(68)
            val methodIdsSize = buf.getInt(88)
            val methodIdsOff = buf.getInt(92)
            val classDefsSize = buf.getInt(96)
            val classDefsOff = buf.getInt(100)

            if (stringIdsSize <= 0 || typeIdsSize <= 0 || classDefsSize <= 0) {
                return DexExactRouteSweep(out, emptyList(), emptyList(), emptyList())
            }
            if (stringIdsOff + stringIdsSize * 4 > dexBytes.size ||
                typeIdsOff + typeIdsSize * 4 > dexBytes.size ||
                classDefsOff + classDefsSize * 32 > dexBytes.size
            ) {
                return DexExactRouteSweep(out, emptyList(), emptyList(), emptyList())
            }

            val stringCache = HashMap<Int, String>(4096)
            fun getString(idx: Int): String? {
                if (idx < 0 || idx >= stringIdsSize) return null
                stringCache[idx]?.let { return it }
                val off = buf.getInt(stringIdsOff + idx * 4)
                if (off <= 0 || off >= dexBytes.size) return null
                val s = readMutf8(dexBytes, off) ?: return null
                if (stringCache.size < 45000) stringCache[idx] = s
                return s
            }

            fun getTypeName(typeIdx: Int): String? {
                if (typeIdx < 0 || typeIdx >= typeIdsSize) return null
                val strIdx = buf.getInt(typeIdsOff + typeIdx * 4)
                return getString(strIdx)
            }

            fun getMethodName(methodIdx: Int): String {
                if (methodIdx < 0 || methodIdx >= methodIdsSize || methodIdsOff + methodIdx * 8 + 8 > dexBytes.size) return ""
                val nameIdx = buf.getInt(methodIdsOff + methodIdx * 8 + 4)
                return getString(nameIdx) ?: ""
            }

            val strLimit = minOf(stringIdsSize, 180000)
            for (si in 0 until strLimit) {
                val off = buf.getInt(stringIdsOff + si * 4)
                if (off <= 0 || off >= dexBytes.size) continue
                val s = readMutf8(dexBytes, off) ?: continue
                if (s.length < 4 || s.length > 500) continue
                if (s.contains("://")) {
                    for (m in FULL_URL_RE.findAll(s)) {
                        val u = m.value.trimEnd('.', ',', ';', ')', '"', '\'', '>', '\\')
                        if (fullUrls.size < 600 && !SdkNoiseFilter.isAdOrSdkHost(u)) {
                            fullUrls.add(u)
                        }
                    }
                } else if (s.contains("/") && s.length in 5..180 && !s.contains(" ") && !NOISE_PATH_RE.containsMatchIn(s)) {
                    if (EXACT_ROUTE_RE.matches(s) && relRoutes.size < 600) {
                        val norm = if (s.startsWith("/")) s else "/$s"
                        relRoutes.add(norm to guessMethodFromPath(norm))
                    }
                }
                if (signingHints.size < 80 && SIGN_HINT_RE.containsMatchIn(s)) {
                    signingHints.add(s.take(140))
                }
            }

            val maxClasses = minOf(classDefsSize, 45000)
            for (c in 0 until maxClasses) {
                val cOff = classDefsOff + c * 32
                val classTypeIdx = buf.getInt(cOff)
                val accessFlags = buf.getInt(cOff + 4)
                val annotationsOff = buf.getInt(cOff + 20)
                if (annotationsOff <= 0 || annotationsOff + 16 > dexBytes.size) continue

                val clsDesc = getTypeName(classTypeIdx) ?: continue
                if (SdkNoiseFilter.isThirdPartyClassDescriptor(clsDesc)) continue

                val isInterfaceOrAbstract = (accessFlags and 0x0200) != 0 || (accessFlags and 0x0400) != 0
                val classAnnotationsOff = buf.getInt(annotationsOff)
                val fieldsSize = buf.getInt(annotationsOff + 4)
                val methodsSize = buf.getInt(annotationsOff + 8)
                val paramsSize = buf.getInt(annotationsOff + 12)
                if (methodsSize <= 0 || methodsSize > 4000) continue

                val classHeaders = ArrayList<String>()
                if (classAnnotationsOff > 0) {
                    parseAnnotationSet(dexBytes, buf, classAnnotationsOff, ::getString, ::getTypeName, false) { annoType, vals ->
                        if (annoType == "Lretrofit2/http/Headers;" || annoType == "Lretrofit/http/Headers;") {
                            classHeaders.addAll(vals)
                        }
                    }
                }

                val paramMap = HashMap<Int, List<MutableList<String>>>()
                val methodsTableOff = annotationsOff + 16 + fieldsSize * 8
                val paramsTableOff = methodsTableOff + methodsSize * 8

                if (paramsSize in 1..4000 && paramsTableOff + paramsSize * 8 <= dexBytes.size) {
                    for (p in 0 until paramsSize) {
                        val methodIdx = buf.getInt(paramsTableOff + p * 8)
                        val refListOff = buf.getInt(paramsTableOff + p * 8 + 4)
                        if (refListOff <= 0 || refListOff + 4 > dexBytes.size) continue
                        val refCount = buf.getInt(refListOff)
                        if (refCount <= 0 || refCount > 32 || refListOff + 4 + refCount * 4 > dexBytes.size) continue
                        val qList = ArrayList<String>()
                        val fList = ArrayList<String>()
                        val hList = ArrayList<String>()
                        val pList = ArrayList<String>()
                        val pathList = ArrayList<String>()
                        for (r in 0 until refCount) {
                            val setOff = buf.getInt(refListOff + 4 + r * 4)
                            if (setOff <= 0) continue
                            parseAnnotationSet(dexBytes, buf, setOff, ::getString, ::getTypeName, isInterfaceOrAbstract) { annoType, vals ->
                                when (annoType) {
                                    "Lretrofit2/http/Query;", "Lretrofit/http/Query;" -> qList.addAll(vals)
                                    "Lretrofit2/http/Field;", "Lretrofit/http/Field;" -> fList.addAll(vals)
                                    "Lretrofit2/http/Header;", "Lretrofit/http/Header;" -> hList.addAll(vals)
                                    "Lretrofit2/http/Part;", "Lretrofit/http/Part;", "Lretrofit2/http/PartMap;" -> pList.addAll(vals)
                                    "Lretrofit2/http/Path;", "Lretrofit/http/Path;" -> pathList.addAll(vals)
                                    else -> {
                                        if (isInterfaceOrAbstract && vals.size == 1 && vals[0].matches(Regex("^[a-zA-Z][a-zA-Z0-9_\\-]{1,30}$"))) {
                                            if (!annoType.startsWith("Lkotlin/") && !annoType.startsWith("Landroidx/") && !annoType.startsWith("Landroid/") && !annoType.startsWith("Lorg/jetbrains/")) {
                                                qList.add(vals[0])
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if (qList.isNotEmpty() || fList.isNotEmpty() || hList.isNotEmpty() || pList.isNotEmpty() || pathList.isNotEmpty()) {
                            paramMap[methodIdx] = listOf(qList, fList, hList, pList, pathList)
                        }
                    }
                }

                if (methodsTableOff + methodsSize * 8 > dexBytes.size) continue
                for (m in 0 until methodsSize) {
                    val methodIdx = buf.getInt(methodsTableOff + m * 8)
                    val setOff = buf.getInt(methodsTableOff + m * 8 + 4)
                    if (setOff <= 0) continue

                    var foundMethod: String? = null
                    var foundPath: String? = null
                    var isMultipart = false
                    val methodHeaders = ArrayList<String>(classHeaders)
                    val mName = getMethodName(methodIdx)

                    parseAnnotationSet(dexBytes, buf, setOff, ::getString, ::getTypeName, isInterfaceOrAbstract) { annoType, vals ->
                        val httpM = HTTP_ANNO_MAP[annoType]
                        if (httpM != null && vals.isNotEmpty()) {
                            if (httpM == "HTTP") {
                                foundMethod = vals.firstOrNull { it.uppercase() in setOf("GET", "POST", "PUT", "DELETE", "PATCH") }?.uppercase() ?: "GET"
                                foundPath = vals.firstOrNull { it.contains("/") || it.length > 4 } ?: vals.first()
                            } else {
                                foundMethod = httpM
                                foundPath = vals.first()
                            }
                        } else if (annoType == "Lretrofit2/http/Headers;" || annoType == "Lretrofit/http/Headers;") {
                            methodHeaders.addAll(vals)
                        } else if (annoType == "Lretrofit2/http/Multipart;" || annoType == "Lretrofit/http/Multipart;") {
                            isMultipart = true
                        } else if (isInterfaceOrAbstract && foundPath == null && vals.isNotEmpty()) {
                            if (!annoType.startsWith("Lkotlin/") && !annoType.startsWith("Ldalvik/") && !annoType.startsWith("Landroid/") && !annoType.startsWith("Landroidx/") && !annoType.startsWith("Lorg/jetbrains/") && !annoType.startsWith("Lcom/google/")) {
                                val cand = vals.firstOrNull { v ->
                                    v.length in 4..200 &&
                                        !v.contains(" ") &&
                                        !NOISE_PATH_RE.containsMatchIn(v) &&
                                        (v.startsWith("http://", true) || v.startsWith("https://", true) || (v.contains("/") && OBFUSCATED_ANNO_PATH_RE.matches(v)))
                                }
                                if (cand != null) {
                                    foundPath = cand
                                    val hint = "$annoType $mName $cand"
                                    foundMethod = guessMethodFromPath(hint)
                                }
                            }
                        }
                    }

                    if (!foundMethod.isNullOrBlank() && !foundPath.isNullOrBlank()) {
                        val pLists = paramMap[methodIdx]
                        val clsName = clsDesc.removePrefix("L").removeSuffix(";").replace('/', '.')
                        val parts = pLists?.getOrNull(3)?.distinct() ?: emptyList()
                        val fields = pLists?.getOrNull(1)?.distinct() ?: emptyList()
                        val finalMethod = if (fields.isNotEmpty() || isMultipart || parts.isNotEmpty()) "POST" else foundMethod!!
                        out.add(
                            RetrofitEndpoint(
                                method = finalMethod,
                                path = foundPath!!,
                                headers = methodHeaders.distinct(),
                                queryParams = pLists?.getOrNull(0)?.distinct() ?: emptyList(),
                                fieldParams = fields,
                                headerParams = pLists?.getOrNull(2)?.distinct() ?: emptyList(),
                                partParams = parts,
                                isMultipart = isMultipart || parts.isNotEmpty(),
                                className = clsName,
                                methodName = mName,
                                pathParams = pLists?.getOrNull(4)?.distinct() ?: emptyList()
                            )
                        )
                        if (out.size >= 1200) break
                    }
                }
                if (out.size >= 1200) break
            }
        } catch (_: Throwable) {
        }

        return DexExactRouteSweep(out, relRoutes.toList(), fullUrls.toList(), signingHints.toList())
    }

    private fun guessMethodFromPath(hint: String): String {
        val low = hint.lowercase()
        return when {
            low.contains("delete") || low.contains("remove") -> "DELETE"
            low.contains("update") && !low.contains("check") -> "PUT"
            low.contains("post") || low.contains("search") || low.contains("login") ||
                low.contains("auth") || low.contains("register") || low.contains("create") ||
                low.contains("submit") || low.contains("send") || low.contains("chat") ||
                low.contains("ask") || low.contains("completion") || low.contains("upload") ||
                low.contains("report") || low.contains("token") || low.contains("pay") -> "POST"
            else -> "GET"
        }
    }

    fun readStreamToBytes(input: InputStream, maxBytes: Int = 26 * 1024 * 1024): ByteArray {
        val bos = ByteArrayOutputStream(minOf(maxBytes, 65536))
        val buffer = ByteArray(16384)
        var total = 0
        while (total < maxBytes) {
            val r = input.read(buffer, 0, minOf(buffer.size, maxBytes - total))
            if (r <= 0) break
            bos.write(buffer, 0, r)
            total += r
        }
        return bos.toByteArray()
    }

    private fun parseAnnotationSet(
        data: ByteArray,
        buf: ByteBuffer,
        setOff: Int,
        getString: (Int) -> String?,
        getTypeName: (Int) -> String?,
        allowObfuscated: Boolean,
        onAnno: (String, List<String>) -> Unit
    ) {
        if (setOff <= 0 || setOff + 4 > data.size) return
        val size = buf.getInt(setOff)
        if (size <= 0 || size > 64 || setOff + 4 + size * 4 > data.size) return
        for (i in 0 until size) {
            val itemOff = buf.getInt(setOff + 4 + i * 4)
            if (itemOff <= 0 || itemOff + 2 >= data.size) continue
            val pos = IntArray(1) { itemOff + 1 }
            val typeIdx = readUleb128(data, pos)
            val elemSize = readUleb128(data, pos)
            val annoType = getTypeName(typeIdx) ?: continue
            val isKnown = HTTP_ANNO_MAP.containsKey(annoType) ||
                annoType.startsWith("Lretrofit2/http/") ||
                annoType.startsWith("Lretrofit/http/")
            val relevant = isKnown || (allowObfuscated && elemSize in 1..4 && !annoType.startsWith("Ldalvik/") && !annoType.startsWith("Lkotlin/Metadata;"))
            if (!relevant || elemSize > 16) continue
            if (elemSize == 0) {
                onAnno(annoType, emptyList())
                continue
            }

            val strings = ArrayList<String>()
            for (e in 0 until elemSize) {
                readUleb128(data, pos)
                readEncodedValueStrings(data, pos, getString, strings, 0)
            }
            if (strings.isNotEmpty()) onAnno(annoType, strings)
        }
    }

    private fun readEncodedValueStrings(
        data: ByteArray,
        pos: IntArray,
        getString: (Int) -> String?,
        out: MutableList<String>,
        depth: Int
    ) {
        if (depth > 4 || pos[0] >= data.size) return
        val header = data[pos[0]++].toInt() and 0xFF
        val valueType = header and 0x1F
        val valueArg = (header ushr 5) and 0x07
        when (valueType) {
            0x17 -> {
                val strIdx = readLittleEndianUnsigned(data, pos, valueArg + 1)
                getString(strIdx)?.let { if (it.isNotEmpty()) out.add(it) }
            }
            0x1C -> {
                val arrLen = readUleb128(data, pos)
                val safeLen = minOf(arrLen, 32)
                for (i in 0 until safeLen) readEncodedValueStrings(data, pos, getString, out, depth + 1)
            }
            0x1D -> {
                readUleb128(data, pos)
                val cnt = readUleb128(data, pos)
                for (i in 0 until minOf(cnt, 16)) {
                    readUleb128(data, pos)
                    readEncodedValueStrings(data, pos, getString, out, depth + 1)
                }
            }
            0x1E, 0x1F -> {}
            else -> {
                pos[0] = minOf(data.size, pos[0] + valueArg + 1)
            }
        }
    }

    private fun readUleb128(data: ByteArray, pos: IntArray): Int {
        var result = 0
        var shift = 0
        var count = 0
        while (pos[0] < data.size && count < 5) {
            val b = data[pos[0]++].toInt() and 0xFF
            result = result or ((b and 0x7F) shl shift)
            if ((b and 0x80) == 0) break
            shift += 7
            count++
        }
        return result
    }

    private fun readLittleEndianUnsigned(data: ByteArray, pos: IntArray, byteCount: Int): Int {
        var res = 0
        for (i in 0 until byteCount) {
            if (pos[0] >= data.size) break
            res = res or ((data[pos[0]++].toInt() and 0xFF) shl (8 * i))
        }
        return res
    }

    private fun readMutf8(data: ByteArray, startOffset: Int): String? {
        val pos = IntArray(1) { startOffset }
        val utf16Len = readUleb128(data, pos)
        if (utf16Len <= 0 || utf16Len > 8192 || pos[0] >= data.size) return null
        val start = pos[0]
        var end = start
        val maxEnd = minOf(data.size, start + utf16Len * 3 + 4)
        while (end < maxEnd && data[end].toInt() != 0) end++
        if (end <= start) return null
        return try { String(data, start, end - start, Charsets.UTF_8) } catch (_: Exception) { null }
    }
}
