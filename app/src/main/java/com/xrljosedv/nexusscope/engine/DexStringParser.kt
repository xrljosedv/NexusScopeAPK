package com.xrljosedv.nexusscope.engine

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

object DexStringParser {

    fun extractDexStrings(input: InputStream, maxBytes: Int = 26 * 1024 * 1024, onString: (String) -> Unit) {
        val data = readLimited(input, maxBytes)
        if (data.size < 112) return
        if (data[0] != 'd'.code.toByte() || data[1] != 'e'.code.toByte() || data[2] != 'x'.code.toByte() || data[3] != '\n'.code.toByte()) {
            extractPrintableStrings(data, 5, onString)
            return
        }
        val buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
        val stringIdsSize = buf.getInt(56)
        val stringIdsOff = buf.getInt(60)
        if (stringIdsSize <= 0 || stringIdsOff <= 0 || stringIdsOff + stringIdsSize * 4 > data.size) return
        val limit = minOf(stringIdsSize, 360000)
        for (i in 0 until limit) {
            val dataOff = buf.getInt(stringIdsOff + i * 4)
            if (dataOff <= 0 || dataOff >= data.size) continue
            val str = readMutf8(data, dataOff)
            if (str != null && str.length >= 4) onString(str)
        }
    }

    fun extractBinaryXmlAndArscStrings(input: InputStream, maxBytes: Int = 18 * 1024 * 1024, onString: (String) -> Unit) {
        val data = readLimited(input, maxBytes)
        extractPrintableStrings(data, 5, onString)
        extractUtf16LeStrings(data, 5, onString)
    }

    fun extractTextStreamLines(input: InputStream, maxBytes: Int = 5 * 1024 * 1024, onChunk: (String) -> Unit) {
        val data = readLimited(input, maxBytes)
        if (data.isEmpty()) return
        onChunk(String(data, Charsets.UTF_8))
    }

    fun extractNativePrintableStrings(input: InputStream, maxBytes: Int = 10 * 1024 * 1024, onString: (String) -> Unit) {
        val data = readLimited(input, maxBytes)
        extractPrintableStrings(data, 8, onString)
    }

    private fun readLimited(input: InputStream, maxBytes: Int): ByteArray {
        val bos = ByteArrayOutputStream(minOf(maxBytes, 65536))
        val buffer = ByteArray(16384)
        var total = 0
        while (total < maxBytes) {
            val read = input.read(buffer, 0, minOf(buffer.size, maxBytes - total))
            if (read <= 0) break
            bos.write(buffer, 0, read)
            total += read
        }
        return bos.toByteArray()
    }

    private fun readMutf8(data: ByteArray, startOffset: Int): String? {
        var pos = startOffset
        var shift = 0
        var utf16Len = 0
        var iterations = 0
        while (pos < data.size && iterations < 5) {
            val b = data[pos++].toInt() and 0xFF
            utf16Len = utf16Len or ((b and 0x7F) shl shift)
            if ((b and 0x80) == 0) break
            shift += 7
            iterations++
        }
        if (utf16Len <= 0 || utf16Len > 12000 || pos >= data.size) return null
        val start = pos
        var end = start
        val maxEnd = minOf(data.size, start + utf16Len * 3 + 4)
        while (end < maxEnd && data[end].toInt() != 0) end++
        if (end <= start) return null
        return try { String(data, start, end - start, Charsets.UTF_8) } catch (_: Exception) { null }
    }

    private fun extractPrintableStrings(data: ByteArray, minLen: Int, onString: (String) -> Unit) {
        val sb = StringBuilder(128)
        var i = 0
        val n = data.size
        while (i < n) {
            val b = data[i].toInt() and 0xFF
            if (b in 32..126) {
                if (sb.length < 4096) sb.append(b.toChar())
            } else {
                if (sb.length >= minLen) onString(sb.toString())
                sb.setLength(0)
            }
            i++
        }
        if (sb.length >= minLen) onString(sb.toString())
    }

    private fun extractUtf16LeStrings(data: ByteArray, minLen: Int, onString: (String) -> Unit) {
        val sb = StringBuilder(128)
        var i = 0
        val n = data.size - 1
        while (i < n) {
            val lo = data[i].toInt() and 0xFF
            val hi = data[i + 1].toInt() and 0xFF
            if (hi == 0 && lo in 32..126) {
                if (sb.length < 4096) sb.append(lo.toChar())
                i += 2
            } else {
                if (sb.length >= minLen) onString(sb.toString())
                sb.setLength(0)
                i += 2
            }
        }
        if (sb.length >= minLen) onString(sb.toString())
    }
}
