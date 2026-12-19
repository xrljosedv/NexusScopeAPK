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
        val className: String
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

    fun extractRetrofitEndpoints(dexBytes: ByteArray): List<RetrofitEndpoint> {
        val out = ArrayList<RetrofitEndpoint>()
        if (dexBytes.size < 112) return out
        if (dexBytes[0] != 'd'.code.toByte() || dexBytes[1] != 'e'.code.toByte() || dexBytes[2] != 'x'.code.toByte() || dexBytes[3] != '\n'.code.toByte()) {
            return out
        }
        try {
            val buf = ByteBuffer.wrap(dexBytes).order(ByteOrder.LITTLE_ENDIAN)
            val stringIdsSize = buf.getInt(56)
            val stringIdsOff = buf.getInt(60)
            val typeIdsSize = buf.getInt(64)
            val typeIdsOff = buf.getInt(68)
            val classDefsSize = buf.getInt(96)
            val classDefsOff = buf.getInt(100)

            if (stringIdsSize <= 0 || typeIdsSize <= 0 || classDefsSize <= 0) return out
            if (stringIdsOff + stringIdsSize * 4 > dexBytes.size) return out
            if (typeIdsOff + typeIdsSize * 4 > dexBytes.size) return out
            if (classDefsOff + classDefsSize * 32 > dexBytes.size) return out

            val stringCache = HashMap<Int, String>(4096)
            fun getString(idx: Int): String? {
                if (idx < 0 || idx >= stringIdsSize) return null
                stringCache[idx]?.let { return it }
                val off = buf.getInt(stringIdsOff + idx * 4)
                if (off <= 0 || off >= dexBytes.size) return null
                val s = readMutf8(dexBytes, off) ?: return null
                if (stringCache.size < 65000) stringCache[idx] = s
                return s
            }

            fun getTypeName(typeIdx: Int): String? {
                if (typeIdx < 0 || typeIdx >= typeIdsSize) return null
                val strIdx = buf.getInt(typeIdsOff + typeIdx * 4)
                return getString(strIdx)
            }

            var hasRetrofitTypes = false
            for (t in 0 until typeIdsSize) {
                val tn = getTypeName(t) ?: continue
                if (tn.startsWith("Lretrofit2/http/") || tn.startsWith("Lretrofit/http/")) {
                    hasRetrofitTypes = true
                    break
                }
            }
            if (!hasRetrofitTypes) return out

            val maxClasses = minOf(classDefsSize, 40000)
            for (c in 0 until maxClasses) {
                val cOff = classDefsOff + c * 32
                val classTypeIdx = buf.getInt(cOff)
                val annotationsOff = buf.getInt(cOff + 20)
                if (annotationsOff <= 0 || annotationsOff + 16 > dexBytes.size) continue

                val classAnnotationsOff = buf.getInt(annotationsOff)
                val fieldsSize = buf.getInt(annotationsOff + 4)
                val methodsSize = buf.getInt(annotationsOff + 8)
                val paramsSize = buf.getInt(annotationsOff + 12)
                if (methodsSize <= 0 || methodsSize > 4000) continue

                val classHeaders = ArrayList<String>()
                if (classAnnotationsOff > 0) {
                    parseAnnotationSet(dexBytes, buf, classAnnotationsOff, ::getString, ::getTypeName) { annoType, vals ->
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
                        for (r in 0 until refCount) {
                            val setOff = buf.getInt(refListOff + 4 + r * 4)
                            if (setOff <= 0) continue
                            parseAnnotationSet(dexBytes, buf, setOff, ::getString, ::getTypeName) { annoType, vals ->
                                when (annoType) {
                                    "Lretrofit2/http/Query;", "Lretrofit/http/Query;" -> qList.addAll(vals)
                                    "Lretrofit2/http/Field;", "Lretrofit/http/Field;" -> fList.addAll(vals)
                                    "Lretrofit2/http/Header;", "Lretrofit/http/Header;" -> hList.addAll(vals)
                                    "Lretrofit2/http/Part;", "Lretrofit/http/Part;", "Lretrofit2/http/PartMap;" -> pList.addAll(vals)
                                }
                            }
                        }
                        if (qList.isNotEmpty() || fList.isNotEmpty() || hList.isNotEmpty() || pList.isNotEmpty()) {
                            paramMap[methodIdx] = listOf(qList, fList, hList, pList)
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

                    parseAnnotationSet(dexBytes, buf, setOff, ::getString, ::getTypeName) { annoType, vals ->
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
                        }
                    }

                    if (!foundMethod.isNullOrBlank() && !foundPath.isNullOrBlank()) {
                        val pLists = paramMap[methodIdx]
                        val clsName = getTypeName(classTypeIdx)?.removePrefix("L")?.removeSuffix(";")?.replace('/', '.') ?: "RetrofitApi"
                        val parts = pLists?.getOrNull(3)?.distinct() ?: emptyList()
                        out.add(
                            RetrofitEndpoint(
                                method = foundMethod!!,
                                path = foundPath!!,
                                headers = methodHeaders.distinct(),
                                queryParams = pLists?.getOrNull(0)?.distinct() ?: emptyList(),
                                fieldParams = pLists?.getOrNull(1)?.distinct() ?: emptyList(),
                                headerParams = pLists?.getOrNull(2)?.distinct() ?: emptyList(),
                                partParams = parts,
                                isMultipart = isMultipart || parts.isNotEmpty(),
                                className = clsName
                            )
                        )
                        if (out.size >= 800) return out
                    }
                }
            }
        } catch (_: Exception) {
        }
        return out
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
            val relevant = HTTP_ANNO_MAP.containsKey(annoType) ||
                annoType.startsWith("Lretrofit2/http/") ||
                annoType.startsWith("Lretrofit/http/")
            if (!relevant || elemSize > 16) continue
            if (elemSize == 0) { onAnno(annoType, emptyList()); continue }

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
