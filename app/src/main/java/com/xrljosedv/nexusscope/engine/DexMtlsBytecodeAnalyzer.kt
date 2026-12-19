package com.xrljosedv.nexusscope.engine

import android.util.Base64
import com.xrljosedv.nexusscope.model.DexConstantFinding
import com.xrljosedv.nexusscope.model.FirstPartyApiEndpoint
import com.xrljosedv.nexusscope.model.MtlsMethodTrace
import java.nio.ByteBuffer
import java.nio.ByteOrder

object DexMtlsBytecodeAnalyzer {

    data class DexMtlsResult(
        val constants: List<DexConstantFinding>,
        val methodTraces: List<MtlsMethodTrace>,
        val firstPartyEndpoints: List<FirstPartyApiEndpoint>,
        val prioritizedPasswordCandidates: List<Pair<String, String>>,
        val discoveredTokens: List<Pair<String, String>>,
        val discoveredUrls: List<String>
    )

    private data class MethodMeta(
        val methodIdx: Int,
        val classDesc: String,
        val readableClass: String,
        val methodName: String,
        val codeOff: Int
    )

    private data class ScanUnitResult(
        val refStrings: List<String>,
        val decodedArrays: List<String>,
        val rawByteArrays: List<ByteArray>,
        val calledMethodIds: List<Int>,
        val calledMethodNames: List<String>,
        val referencedFieldIds: List<Int>,
        val disassembly: List<String>,
        val hitMtls: Boolean,
        val hitFirstPartyUrl: Boolean,
        val httpMethodHint: String
    )

    private val MTLS_STRING_RE = Regex(
        """(?:\.pfx|\.p12|\.bks|\.jks|\.pem|pkcs12|keystore|keymanagerfactory|trustmanagerfactory|sslcontext|mtls|client\.pfx|client_cert|passphrase|pfx_pass)""",
        RegexOption.IGNORE_CASE
    )

    private val MTLS_OWNER_RE = Regex(
        """(?:Ljava/security/KeyStore;|Ljavax/net/ssl/KeyManagerFactory;|Ljavax/net/ssl/TrustManagerFactory;|Ljavax/net/ssl/SSLContext;|Ljavax/crypto/spec/SecretKeySpec;|Lokhttp3/OkHttpClient\x24Builder;|Ljavax/net/ssl/HttpsURLConnection;)"""
    )

    private val URL_RE = Regex("""https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{6,400}""", RegexOption.IGNORE_CASE)
    private val ROUTE_PATH_RE = Regex("""^/?(?:[a-zA-Z0-9_\-.]+/)*[a-zA-Z0-9_\-.{}]+(?:\?[a-zA-Z0-9_\-=&%{}]+)?$""")
    private val KNOWN_API_WORDS_RE = Regex(
        """(?:api|v[1-9]|tts|voz|voice|speak|speech|audio|synth|generate|convert|text|search|auth|login|token|user|pack|sticker|download|upload|stream|config|status|health|graphql|rpc|rest|predict|render|create|query|list|feed|item)""",
        RegexOption.IGNORE_CASE
    )
    private val JSON_BODY_KEY_RE = Regex("""^[a-z][a-zA-Z0-9_]{1,28}$""")

    fun analyzeDex(
        dexBytes: ByteArray,
        dexName: String,
        packageName: String,
        appName: String
    ): DexMtlsResult {
        val constants = ArrayList<DexConstantFinding>()
        val traces = ArrayList<MtlsMethodTrace>()
        val firstPartyEps = ArrayList<FirstPartyApiEndpoint>()
        val pwdCandidates = ArrayList<Pair<String, String>>()
        val pwdSeen = HashSet<String>()
        val tokens = ArrayList<Pair<String, String>>()
        val urls = LinkedHashSet<String>()

        fun addPwd(value: String, source: String) {
            val v = value.trim()
            if (!SdkNoiseFilter.isValidPasswordCandidate(v)) return
            if (pwdSeen.add(v) && pwdCandidates.size < 4500) {
                pwdCandidates.add(v to source)
                decodeVariantsIntoCandidates(v, source, pwdCandidates, pwdSeen)
            }
        }

        if (dexBytes.size < 112 ||
            dexBytes[0] != 'd'.code.toByte() || dexBytes[1] != 'e'.code.toByte() ||
            dexBytes[2] != 'x'.code.toByte() || dexBytes[3] != '\n'.code.toByte()
        ) {
            return DexMtlsResult(constants, traces, firstPartyEps, pwdCandidates, tokens, urls.toList())
        }

        try {
            val buf = ByteBuffer.wrap(dexBytes).order(ByteOrder.LITTLE_ENDIAN)
            val stringIdsSize = buf.getInt(56)
            val stringIdsOff = buf.getInt(60)
            val typeIdsSize = buf.getInt(64)
            val typeIdsOff = buf.getInt(68)
            val fieldIdsSize = buf.getInt(80)
            val fieldIdsOff = buf.getInt(84)
            val methodIdsSize = buf.getInt(88)
            val methodIdsOff = buf.getInt(92)
            val classDefsSize = buf.getInt(96)
            val classDefsOff = buf.getInt(100)

            if (stringIdsSize <= 0 || typeIdsSize <= 0 || classDefsSize <= 0) {
                return DexMtlsResult(constants, traces, firstPartyEps, pwdCandidates, tokens, urls.toList())
            }
            if (stringIdsOff + stringIdsSize * 4 > dexBytes.size ||
                typeIdsOff + typeIdsSize * 4 > dexBytes.size ||
                classDefsOff + classDefsSize * 32 > dexBytes.size
            ) {
                return DexMtlsResult(constants, traces, firstPartyEps, pwdCandidates, tokens, urls.toList())
            }

            val strCache = HashMap<Int, String>(8192)
            fun getString(idx: Int): String? {
                if (idx < 0 || idx >= stringIdsSize) return null
                strCache[idx]?.let { return it }
                val off = buf.getInt(stringIdsOff + idx * 4)
                if (off <= 0 || off >= dexBytes.size) return null
                val s = readMutf8(dexBytes, off) ?: return null
                if (strCache.size < 90000) strCache[idx] = s
                return s
            }

            fun getTypeName(typeIdx: Int): String? {
                if (typeIdx < 0 || typeIdx >= typeIdsSize) return null
                return getString(buf.getInt(typeIdsOff + typeIdx * 4))
            }

            fun getFieldRef(fieldIdx: Int): Pair<String, String>? {
                if (fieldIdx < 0 || fieldIdx >= fieldIdsSize || fieldIdsOff + fieldIdx * 8 + 8 > dexBytes.size) return null
                val clsIdx = buf.getShort(fieldIdsOff + fieldIdx * 8).toInt() and 0xFFFF
                val nameIdx = buf.getInt(fieldIdsOff + fieldIdx * 8 + 4)
                val owner = getTypeName(clsIdx) ?: return null
                val name = getString(nameIdx) ?: return null
                return owner to name
            }

            fun getMethodRef(methodIdx: Int): Pair<String, String>? {
                if (methodIdx < 0 || methodIdx >= methodIdsSize || methodIdsOff + methodIdx * 8 + 8 > dexBytes.size) return null
                val clsIdx = buf.getShort(methodIdsOff + methodIdx * 8).toInt() and 0xFFFF
                val nameIdx = buf.getInt(methodIdsOff + methodIdx * 8 + 4)
                val owner = getTypeName(clsIdx) ?: return null
                val name = getString(nameIdx) ?: return null
                return owner to name
            }

            // Index mTLS & resource-loading method IDs across the entire DEX!
            val mtlsMethodIds = HashSet<Int>(128)
            val rawResMethodIds = HashSet<Int>(16)
            val sbAppendMethodIds = HashSet<Int>(16)
            if (methodIdsSize > 0 && methodIdsOff + methodIdsSize * 8 <= dexBytes.size) {
                val mLimit = minOf(methodIdsSize, 130000)
                for (mi in 0 until mLimit) {
                    val mOff = methodIdsOff + mi * 8
                    val clsTypeIdx = buf.getShort(mOff).toInt() and 0xFFFF
                    val owner = getTypeName(clsTypeIdx) ?: continue
                    val mName = getString(buf.getInt(mOff + 4)) ?: continue
                    if (MTLS_OWNER_RE.containsMatchIn(owner) && mName in setOf("load", "init", "getInstance", "getKey", "<init>", "sslSocketFactory", "setSSLSocketFactory")) {
                        mtlsMethodIds.add(mi)
                    } else if ((owner == "Landroid/content/res/Resources;" && mName == "openRawResource") ||
                        (owner == "Landroid/content/res/AssetManager;" && mName == "open")
                    ) {
                        rawResMethodIds.add(mi)
                    } else if (owner == "Ljava/lang/StringBuilder;" && mName == "append") {
                        sbAppendMethodIds.add(mi)
                    }
                }
            }

            // PASS 1: Index EVERY non-third-party class (INCLUDING single-letter R8/ProGuard obfuscated classes like La/b;!)
            val methodMetaById = HashMap<Int, MethodMeta>(4096)
            val clinitByClass = HashMap<String, Int>(2048)
            val staticFieldValuesByKey = HashMap<String, String>(2048)
            val methodsByClass = HashMap<String, MutableList<MethodMeta>>(2048)
            val allNonSdkMethods = ArrayList<MethodMeta>(4096)

            val maxClasses = minOf(classDefsSize, 65000)
            for (c in 0 until maxClasses) {
                val cOff = classDefsOff + c * 32
                val clsTypeIdx = buf.getInt(cOff)
                val classDataOff = buf.getInt(cOff + 24)
                val staticValuesOff = buf.getInt(cOff + 28)

                val clsDesc = getTypeName(clsTypeIdx) ?: continue
                if (SdkNoiseFilter.isThirdPartyClassDescriptor(clsDesc)) continue
                if (classDataOff <= 0 || classDataOff >= dexBytes.size) continue

                val readableClass = clsDesc.removePrefix("L").removeSuffix(";").replace('/', '.')
                val pos = IntArray(1) { classDataOff }
                val staticFieldsCount = readUleb128(dexBytes, pos)
                val instanceFieldsCount = readUleb128(dexBytes, pos)
                val directMethodsCount = readUleb128(dexBytes, pos)
                val virtualMethodsCount = readUleb128(dexBytes, pos)
                if (staticFieldsCount > 3000 || instanceFieldsCount > 3000 || directMethodsCount > 3000 || virtualMethodsCount > 3000) continue

                val staticFieldNames = ArrayList<String>(minOf(staticFieldsCount, 250))
                var fAcc = 0
                for (sf in 0 until staticFieldsCount) {
                    fAcc += readUleb128(dexBytes, pos)
                    readUleb128(dexBytes, pos)
                    if (sf < 250) staticFieldNames.add(getFieldRef(fAcc)?.second ?: "f_$sf")
                }
                for (inf in 0 until instanceFieldsCount) {
                    readUleb128(dexBytes, pos)
                    readUleb128(dexBytes, pos)
                }

                if (staticValuesOff > 0 && staticValuesOff < dexBytes.size && staticFieldNames.isNotEmpty()) {
                    val svPos = IntArray(1) { staticValuesOff }
                    val arrSize = minOf(readUleb128(dexBytes, svPos), staticFieldNames.size)
                    for (si in 0 until arrSize) {
                        val strVal = readEncodedValueAsString(dexBytes, svPos, ::getString)
                        if (!strVal.isNullOrBlank()) {
                            val fName = staticFieldNames[si]
                            staticFieldValuesByKey["$clsDesc->$fName"] = strVal
                            val hasUrl = strVal.contains("http://", true) || strVal.contains("https://", true)
                            val isSensitiveField = fName.contains("pass", true) || fName.contains("pwd", true) ||
                                fName.contains("pfx", true) || fName.contains("cert", true) ||
                                fName.contains("token", true) || fName.contains("auth", true) ||
                                fName.contains("api", true) || fName.contains("url", true) ||
                                fName.contains("secret", true) || fName.contains("host", true) ||
                                readableClass.endsWith("BuildConfig")
                            if ((isSensitiveField || hasUrl || MTLS_STRING_RE.containsMatchIn(strVal)) &&
                                !SdkNoiseFilter.isOidOrNativeSymbolNoise(strVal) &&
                                constants.size < 450
                            ) {
                                constants.add(DexConstantFinding(packageName, appName, readableClass, fName, strVal.take(300), dexName))
                            }
                            if (isSensitiveField) addPwd(strVal, "static:$readableClass.$fName")
                            if ((fName.contains("token", true) || fName.contains("auth", true) || fName.contains("apikey", true)) && SdkNoiseFilter.isValidAuthTokenCandidate(strVal)) {
                                tokens.add("$readableClass.$fName" to strVal)
                            }
                            for (um in URL_RE.findAll(strVal)) {
                                if (!SdkNoiseFilter.isAdOrSdkHost(um.value)) urls.add(um.value)
                            }
                        }
                    }
                }

                val totalMethods = directMethodsCount + virtualMethodsCount
                var mAcc = 0
                val clsMethodList = methodsByClass.getOrPut(clsDesc) { ArrayList() }
                for (mi in 0 until totalMethods) {
                    if (mi == directMethodsCount) mAcc = 0
                    mAcc += readUleb128(dexBytes, pos)
                    readUleb128(dexBytes, pos)
                    val codeOff = readUleb128(dexBytes, pos)
                    if (codeOff <= 0 || codeOff + 16 > dexBytes.size) continue
                    val mName = getMethodRef(mAcc)?.second ?: "m_$mi"
                    val meta = MethodMeta(mAcc, clsDesc, readableClass, mName, codeOff)
                    methodMetaById[mAcc] = meta
                    clsMethodList.add(meta)
                    allNonSdkMethods.add(meta)
                    if (mName == "<clinit>") clinitByClass[clsDesc] = codeOff
                }
            }

            // PASS 2: Scan EVERY non-SDK method in the DEX (obfuscated or unobfuscated!)
            val mtlsHitMethods = ArrayList<Pair<MethodMeta, ScanUnitResult>>()
            val firstPartyApiClasses = LinkedHashMap<String, MutableSet<String>>()
            val firstPartyApiHits = ArrayList<Pair<MethodMeta, ScanUnitResult>>()

            for (meta in allNonSdkMethods) {
                val res = scanMethodCodeItem(
                    dexBytes = dexBytes,
                    buf = buf,
                    codeOff = meta.codeOff,
                    getString = ::getString,
                    getMethodRef = ::getMethodRef,
                    getFieldRef = ::getFieldRef,
                    mtlsMethodIds = mtlsMethodIds,
                    rawResMethodIds = rawResMethodIds,
                    sbAppendMethodIds = sbAppendMethodIds,
                    captureDisassembly = false
                ) ?: continue

                if (res.hitMtls) {
                    mtlsHitMethods.add(meta to res)
                }
                if (res.hitFirstPartyUrl) {
                    firstPartyApiHits.add(meta to res)
                    val hostSet = firstPartyApiClasses.getOrPut(meta.classDesc) { LinkedHashSet() }
                    for (s in res.refStrings) {
                        for (um in URL_RE.findAll(s)) {
                            if (!SdkNoiseFilter.isAdOrSdkHost(um.value)) {
                                urls.add(um.value)
                                val h = PatternEngine.extractHost(um.value)
                                if (h.isNotBlank()) hostSet.add(h)
                            }
                        }
                    }
                }
            }

            // PASS 3: Deep 2-hop Call-Graph + <clinit> + Static Field + 2-Array XOR + Disassembly for EVERY mTLS method!
            val visitedMtlsMethods = HashSet<Int>()
            for ((meta, _) in mtlsHitMethods.take(50)) {
                val fullScan = scanMethodCodeItem(
                    dexBytes = dexBytes,
                    buf = buf,
                    codeOff = meta.codeOff,
                    getString = ::getString,
                    getMethodRef = ::getMethodRef,
                    getFieldRef = ::getFieldRef,
                    mtlsMethodIds = mtlsMethodIds,
                    rawResMethodIds = rawResMethodIds,
                    sbAppendMethodIds = sbAppendMethodIds,
                    captureDisassembly = true
                ) ?: continue

                val aggregatedStrings = LinkedHashSet<String>(fullScan.refStrings)
                val aggregatedDecoded = LinkedHashSet<String>(fullScan.decodedArrays)
                val aggregatedByteArrays = ArrayList<ByteArray>(fullScan.rawByteArrays)
                val aggregatedDisasm = ArrayList<String>(fullScan.disassembly)

                // Resolve referenced static fields (sget-object) directly
                for (fId in fullScan.referencedFieldIds) {
                    val fRef = getFieldRef(fId) ?: continue
                    val fKey = "${fRef.first}->${fRef.second}"
                    staticFieldValuesByKey[fKey]?.let { v ->
                        aggregatedStrings.add(v)
                        addPwd(v, "sget:${fRef.first.removePrefix("L").removeSuffix(";").replace('/', '.')}.${fRef.second}")
                    }
                    // Also inspect <clinit> of the field's owner class!
                    val ownerClinitOff = clinitByClass[fRef.first]
                    if (ownerClinitOff != null) {
                        scanMethodCodeItem(dexBytes, buf, ownerClinitOff, ::getString, ::getMethodRef, ::getFieldRef, mtlsMethodIds, rawResMethodIds, sbAppendMethodIds, false)?.let { clRes ->
                            aggregatedStrings.addAll(clRes.refStrings)
                            aggregatedDecoded.addAll(clRes.decodedArrays)
                            aggregatedByteArrays.addAll(clRes.rawByteArrays)
                        }
                    }
                }

                // Follow ALL methods of the SAME class (often R8 keeps password getter / init helpers in same class)
                methodsByClass[meta.classDesc]?.take(30)?.forEach { sibling ->
                    if (sibling.methodIdx != meta.methodIdx) {
                        scanMethodCodeItem(dexBytes, buf, sibling.codeOff, ::getString, ::getMethodRef, ::getFieldRef, mtlsMethodIds, rawResMethodIds, sbAppendMethodIds, false)?.let { sibRes ->
                            aggregatedStrings.addAll(sibRes.refStrings)
                            aggregatedDecoded.addAll(sibRes.decodedArrays)
                            aggregatedByteArrays.addAll(sibRes.rawByteArrays)
                        }
                    }
                }

                // Follow 1-hop AND 2-hop called non-SDK helper methods (e.g., StringFog / obfuscated decryptor!)
                val hop1Queue = fullScan.calledMethodIds.filter { it in methodMetaById && visitedMtlsMethods.add(it) }.take(25)
                val hop2Ids = LinkedHashSet<Int>()
                for (h1Id in hop1Queue) {
                    val h1Meta = methodMetaById[h1Id] ?: continue
                    val h1Res = scanMethodCodeItem(dexBytes, buf, h1Meta.codeOff, ::getString, ::getMethodRef, ::getFieldRef, mtlsMethodIds, rawResMethodIds, sbAppendMethodIds, true) ?: continue
                    aggregatedStrings.addAll(h1Res.refStrings)
                    aggregatedDecoded.addAll(h1Res.decodedArrays)
                    aggregatedByteArrays.addAll(h1Res.rawByteArrays)
                    if (aggregatedDisasm.size < 140) {
                        aggregatedDisasm.add("--- helper ${h1Meta.readableClass}.${h1Meta.methodName} ---")
                        aggregatedDisasm.addAll(h1Res.disassembly.take(30))
                    }
                    for (fId in h1Res.referencedFieldIds) {
                        val fRef = getFieldRef(fId) ?: continue
                        staticFieldValuesByKey["${fRef.first}->${fRef.second}"]?.let { v ->
                            aggregatedStrings.add(v)
                            addPwd(v, "hop1-sget:${fRef.second}")
                        }
                    }
                    h1Res.calledMethodIds.filter { it in methodMetaById }.take(10).forEach { hop2Ids.add(it) }
                }

                for (h2Id in hop2Ids.take(20)) {
                    val h2Meta = methodMetaById[h2Id] ?: continue
                    val h2Res = scanMethodCodeItem(dexBytes, buf, h2Meta.codeOff, ::getString, ::getMethodRef, ::getFieldRef, mtlsMethodIds, rawResMethodIds, sbAppendMethodIds, false) ?: continue
                    aggregatedStrings.addAll(h2Res.refStrings)
                    aggregatedDecoded.addAll(h2Res.decodedArrays)
                    aggregatedByteArrays.addAll(h2Res.rawByteArrays)
                }

                // 2-Array XOR cracker (cracks StringFog & 2-array byte[]^key[] obfuscators automatically!)
                if (aggregatedByteArrays.size in 2..16) {
                    for (i in aggregatedByteArrays.indices) {
                        for (j in aggregatedByteArrays.indices) {
                            if (i == j) continue
                            val a = aggregatedByteArrays[i]
                            val b = aggregatedByteArrays[j]
                            if (a.size in 4..96 && b.size in 2..64) {
                                val out = ByteArray(a.size)
                                var allPrint = true
                                for (k in a.indices) {
                                    val x = (a[k].toInt() and 0xFF) xor (b[k % b.size].toInt() and 0xFF)
                                    if (x !in 32..126) { allPrint = false; break }
                                    out[k] = x.toByte()
                                }
                                if (allPrint) {
                                    val s = String(out, Charsets.US_ASCII).trim()
                                    if (s.length >= 4) aggregatedDecoded.add(s)
                                }
                            }
                        }
                    }
                }

                val srcTag = "mtls:${meta.readableClass}.${meta.methodName}"
                for (s in aggregatedStrings) {
                    addPwd(s, srcTag)
                    for (um in URL_RE.findAll(s)) {
                        if (!SdkNoiseFilter.isAdOrSdkHost(um.value)) urls.add(um.value)
                    }
                    if (SdkNoiseFilter.isValidAuthTokenCandidate(s) && (s.startsWith("Bearer ", true) || s.startsWith("eyJ") || Regex("^[A-Za-z0-9_\\-]{24,180}$").matches(s))) {
                        tokens.add(srcTag to s)
                    }
                }
                for (d in aggregatedDecoded) {
                    addPwd(d, "decoded:$srcTag")
                    for (um in URL_RE.findAll(d)) {
                        if (!SdkNoiseFilter.isAdOrSdkHost(um.value)) urls.add(um.value)
                    }
                }

                if (traces.size < 120) {
                    traces.add(
                        MtlsMethodTrace(
                            packageName = packageName,
                            appName = appName,
                            className = meta.readableClass,
                            methodName = meta.methodName,
                            sourceDex = dexName,
                            referencedStrings = aggregatedStrings.take(60),
                            decodedPayloads = aggregatedDecoded.take(40),
                            calledMethods = fullScan.calledMethodNames.take(30),
                            disassembly = aggregatedDisasm.take(160)
                        )
                    )
                }
            }

            // PASS 4: Extract First-Party API Blueprints (exact routes, headers, JSON keys in same classes as first-party hosts!)
            val seenEpKeys = HashSet<String>()
            for ((meta, res) in firstPartyApiHits.take(120)) {
                val hosts = firstPartyApiClasses[meta.classDesc].orEmpty()
                val primaryHost = hosts.firstOrNull() ?: continue
                val clsStrings = LinkedHashSet<String>(res.refStrings)
                methodsByClass[meta.classDesc]?.take(25)?.forEach { sib ->
                    scanMethodCodeItem(dexBytes, buf, sib.codeOff, ::getString, ::getMethodRef, ::getFieldRef, mtlsMethodIds, rawResMethodIds, sbAppendMethodIds, false)?.let { sRes ->
                        clsStrings.addAll(sRes.refStrings)
                    }
                }
                res.calledMethodIds.take(10).forEach { cid ->
                    methodMetaById[cid]?.let { cm ->
                        scanMethodCodeItem(dexBytes, buf, cm.codeOff, ::getString, ::getMethodRef, ::getFieldRef, mtlsMethodIds, rawResMethodIds, sbAppendMethodIds, false)?.let { cRes ->
                            clsStrings.addAll(cRes.refStrings)
                        }
                    }
                }

                val classHeaders = ArrayList<String>()
                val classBodyKeys = ArrayList<String>()
                val classRoutes = LinkedHashSet<String>()

                for (s in clsStrings) {
                    val t = s.trim()
                    if (t.isEmpty() || SdkNoiseFilter.isOidOrNativeSymbolNoise(t)) continue
                    if (t.startsWith("http://", true) || t.startsWith("https://", true)) {
                        if (!SdkNoiseFilter.isAdOrSdkHost(t)) {
                            urls.add(t)
                            classRoutes.add(t)
                        }
                    } else if (t.length in 2..120 && (t.startsWith("/") || (t.contains("/") && KNOWN_API_WORDS_RE.containsMatchIn(t))) && ROUTE_PATH_RE.matches(t) && !t.contains(".so") && !t.contains(".dex")) {
                        val norm = if (t.startsWith("/")) t else "/$t"
                        classRoutes.add(norm)
                    } else if (t.equals("Authorization", true) || t.equals("X-Api-Key", true) || t.equals("X-Auth-Token", true) || t.equals("User-Agent", true) || t.equals("Content-Type", true) || t.startsWith("X-", true)) {
                        if (classHeaders.size < 20) classHeaders.add(t)
                    } else if (JSON_BODY_KEY_RE.matches(t) && t.length in 3..26 && t !in setOf("get", "post", "put", "http", "https", "utf", "json", "null", "true", "false")) {
                        if (classBodyKeys.size < 30) classBodyKeys.add(t)
                    }
                }

                if (classRoutes.isEmpty()) classRoutes.add("https://$primaryHost/")
                for (r in classRoutes.take(25)) {
                    val fullUrl = if (r.startsWith("http://", true) || r.startsWith("https://", true)) r else "https://$primaryHost$r"
                    val pathPart = if (r.startsWith("http", true)) "/" + r.substringAfter("://").substringAfter("/", "") else r
                    val k = "$primaryHost|$pathPart|${res.httpMethodHint}"
                    if (seenEpKeys.add(k) && firstPartyEps.size < 200) {
                        firstPartyEps.add(
                            FirstPartyApiEndpoint(
                                packageName = packageName,
                                appName = appName,
                                host = primaryHost,
                                path = pathPart,
                                fullUrl = fullUrl,
                                method = res.httpMethodHint,
                                className = meta.readableClass,
                                methodName = meta.methodName,
                                headers = classHeaders.distinct(),
                                bodyKeys = classBodyKeys.distinct(),
                                sourceDex = dexName
                            )
                        )
                    }
                }
            }
        } catch (_: Throwable) {
        }

        return DexMtlsResult(constants, traces, firstPartyEps, pwdCandidates, tokens.distinctBy { it.second }, urls.toList())
    }

    private fun scanMethodCodeItem(
        dexBytes: ByteArray,
        buf: ByteBuffer,
        codeOff: Int,
        getString: (Int) -> String?,
        getMethodRef: (Int) -> Pair<String, String>?,
        getFieldRef: (Int) -> Pair<String, String>?,
        mtlsMethodIds: Set<Int>,
        rawResMethodIds: Set<Int>,
        sbAppendMethodIds: Set<Int>,
        captureDisassembly: Boolean
    ): ScanUnitResult? {
        val insnsSize = buf.getInt(codeOff + 12)
        if (insnsSize <= 0 || insnsSize > 16384) return null
        val insnsStart = codeOff + 16
        if (insnsStart + insnsSize * 2 > dexBytes.size) return null

        val refStrings = LinkedHashSet<String>()
        val decodedArrays = LinkedHashSet<String>()
        val rawByteArrays = ArrayList<ByteArray>()
        val calledMethodIds = LinkedHashSet<Int>()
        val calledMethodNames = LinkedHashSet<String>()
        val referencedFieldIds = LinkedHashSet<Int>()
        val disassembly = ArrayList<String>()

        var hitMtls = false
        var hitFirstPartyUrl = false
        var httpMethodHint = "GET"

        // Mini-emulator state for reconstructing char[]/byte[] built via const + aput-char/aput-byte AND StringBuilder!
        val intRegs = HashMap<Int, Int>(32)
        val strRegs = HashMap<Int, String>(32)
        val charArrayBuilders = HashMap<Int, MutableMap<Int, Int>>()
        val sbFragments = ArrayList<String>(16)

        var pc = 0
        while (pc < insnsSize) {
            val unit0 = buf.getShort(insnsStart + pc * 2).toInt() and 0xFFFF
            val op = unit0 and 0xFF
            when (op) {
                0x12 -> { // const/4 vA, #+B (1 unit)
                    val regA = (unit0 ushr 8) and 0x0F
                    var lit = (unit0 ushr 12) and 0x0F
                    if (lit >= 8) lit -= 16
                    intRegs[regA] = lit
                    pc += 1
                }
                0x13 -> { // const/16 vAA, #+BBBB (2 units)
                    val regA = (unit0 ushr 8) and 0xFF
                    if (pc + 1 < insnsSize) {
                        val lit = buf.getShort(insnsStart + (pc + 1) * 2).toInt()
                        intRegs[regA] = lit
                        if (captureDisassembly && disassembly.size < 100 && lit in 32..126) {
                            disassembly.add("const/16 v$regA, $lit ('${lit.toChar()}')")
                        }
                    }
                    pc += 2
                }
                0x14 -> { // const vAA, #+BBBBBBBB (3 units)
                    val regA = (unit0 ushr 8) and 0xFF
                    if (pc + 2 < insnsSize) {
                        val lit = buf.getInt(insnsStart + (pc + 1) * 2)
                        intRegs[regA] = lit
                        if (captureDisassembly && disassembly.size < 100 && (lit ushr 24) == 0x7f) {
                            disassembly.add("const v$regA, 0x${lit.toString(16)} (R.id/raw)")
                        }
                    }
                    pc += 3
                }
                0x1a -> { // const-string vAA, string@BBBB (2 units)
                    val regA = (unit0 ushr 8) and 0xFF
                    if (pc + 1 < insnsSize) {
                        val sIdx = buf.getShort(insnsStart + (pc + 1) * 2).toInt() and 0xFFFF
                        getString(sIdx)?.let { s ->
                            if (s.isNotEmpty() && s.length <= 512) {
                                strRegs[regA] = s
                                refStrings.add(s)
                                if (captureDisassembly && disassembly.size < 100) {
                                    disassembly.add("const-string v$regA, \"${s.take(120).replace("\n", "\\n")}\"")
                                }
                                if (MTLS_STRING_RE.containsMatchIn(s)) hitMtls = true
                                if (s.equals("POST", true)) httpMethodHint = "POST"
                                else if (s.equals("PUT", true)) httpMethodHint = "PUT"
                                else if (s.equals("DELETE", true)) httpMethodHint = "DELETE"
                                if ((s.contains("http://", true) || s.contains("https://", true)) && !SdkNoiseFilter.isAdOrSdkHost(s)) {
                                    hitFirstPartyUrl = true
                                }
                            }
                        }
                    }
                    pc += 2
                }
                0x1b -> { // const-string/jumbo vAA, string@BBBBBBBB (3 units)
                    val regA = (unit0 ushr 8) and 0xFF
                    if (pc + 2 < insnsSize) {
                        val sIdx = buf.getInt(insnsStart + (pc + 1) * 2)
                        getString(sIdx)?.let { s ->
                            if (s.isNotEmpty() && s.length <= 512) {
                                strRegs[regA] = s
                                refStrings.add(s)
                                if (captureDisassembly && disassembly.size < 100) {
                                    disassembly.add("const-string/jumbo v$regA, \"${s.take(120).replace("\n", "\\n")}\"")
                                }
                                if (MTLS_STRING_RE.containsMatchIn(s)) hitMtls = true
                                if ((s.contains("http://", true) || s.contains("https://", true)) && !SdkNoiseFilter.isAdOrSdkHost(s)) {
                                    hitFirstPartyUrl = true
                                }
                            }
                        }
                    }
                    pc += 3
                }
                0x26 -> { // fill-array-data vAA, +BBBBBBBB (3 units)
                    if (pc + 2 < insnsSize) {
                        val relOff = buf.getInt(insnsStart + (pc + 1) * 2)
                        val payloadPc = pc + relOff
                        if (payloadPc in 0 until insnsSize) {
                            extractArrayDataStrings(dexBytes, buf, insnsStart, payloadPc, insnsSize, decodedArrays, rawByteArrays)
                            if (captureDisassembly && disassembly.size < 100) {
                                disassembly.add("fill-array-data (decoded=${decodedArrays.take(3).joinToString(",")})")
                            }
                        }
                    }
                    pc += 3
                }
                0x4e, 0x50 -> { // aput-byte (0x4e) / aput-char (0x50) vAA, vBB, vCC (2 units)
                    if (pc + 1 < insnsSize) {
                        val valReg = (unit0 ushr 8) and 0xFF
                        val unit1 = buf.getShort(insnsStart + (pc + 1) * 2).toInt() and 0xFFFF
                        val arrReg = unit1 and 0xFF
                        val idxReg = (unit1 ushr 8) and 0xFF
                        val charVal = intRegs[valReg]
                        val arrIdx = intRegs[idxReg]
                        if (charVal != null && arrIdx != null && arrIdx in 0..95 && charVal in 32..126) {
                            charArrayBuilders.getOrPut(arrReg) { LinkedHashMap() }[arrIdx] = charVal
                        }
                    }
                    pc += 2
                }
                0x60, 0x62 -> { // sget / sget-object vAA, field@BBBB (2 units)
                    if (pc + 1 < insnsSize) {
                        val fIdx = buf.getShort(insnsStart + (pc + 1) * 2).toInt() and 0xFFFF
                        referencedFieldIds.add(fIdx)
                        if (captureDisassembly && disassembly.size < 100) {
                            val fr = getFieldRef(fIdx)
                            if (fr != null) disassembly.add("sget-object v${(unit0 ushr 8) and 0xFF}, ${fr.first}->${fr.second}")
                        }
                    }
                    pc += 2
                }
                0x6e, 0x6f, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78 -> { // invoke-* (3 units)
                    if (pc + 2 < insnsSize) {
                        val mIdx = buf.getShort(insnsStart + (pc + 1) * 2).toInt() and 0xFFFF
                        val unit2 = buf.getShort(insnsStart + (pc + 2) * 2).toInt() and 0xFFFF
                        if (mIdx in mtlsMethodIds) hitMtls = true
                        if (mIdx in rawResMethodIds) {
                            // Resources.openRawResource or AssetManager.open often loads client.pfx
                            if (refStrings.any { it.contains("pfx", true) || it.contains("p12", true) || it.contains("pkcs", true) || it.contains("client", true) }) {
                                hitMtls = true
                            }
                        }
                        if (mIdx in sbAppendMethodIds && op in setOf(0x6e, 0x70)) {
                            // invoke-virtual {vC, vD}, StringBuilder.append(String) -> vD is in bits 4..7 of unit2
                            val argReg = (unit2 ushr 4) and 0x0F
                            strRegs[argReg]?.let { frag ->
                                if (frag.length <= 64 && sbFragments.size < 20) sbFragments.add(frag)
                            }
                        }
                        val mRef = getMethodRef(mIdx)
                        if (mRef != null) {
                            if (mRef.second.equals("post", true)) httpMethodHint = "POST"
                            if (!SdkNoiseFilter.isThirdPartyClassDescriptor(mRef.first)) {
                                calledMethodIds.add(mIdx)
                            }
                            val readableCall = "${mRef.first.removePrefix("L").removeSuffix(";").replace('/', '.')}.${mRef.second}()"
                            if (mIdx in mtlsMethodIds || mIdx in rawResMethodIds || !SdkNoiseFilter.isThirdPartyClassDescriptor(mRef.first)) {
                                calledMethodNames.add(readableCall)
                            }
                            if (captureDisassembly && disassembly.size < 100) {
                                disassembly.add("invoke $readableCall")
                            }
                        }
                    }
                    pc += 3
                }
                0x00 -> {
                    when (unit0) {
                        0x0100 -> {
                            val sz = if (pc + 1 < insnsSize) buf.getShort(insnsStart + (pc + 1) * 2).toInt() and 0xFFFF else 0
                            pc += 4 + sz * 2
                        }
                        0x0200 -> {
                            val sz = if (pc + 1 < insnsSize) buf.getShort(insnsStart + (pc + 1) * 2).toInt() and 0xFFFF else 0
                            pc += 2 + sz * 4
                        }
                        0x0300 -> {
                            if (pc + 3 < insnsSize) {
                                val elemW = buf.getShort(insnsStart + (pc + 1) * 2).toInt() and 0xFFFF
                                val elemCnt = buf.getInt(insnsStart + (pc + 2) * 2)
                                val byteLen = elemW.toLong() * elemCnt.toLong()
                                val units = ((byteLen + 1L) / 2L).toInt().coerceIn(0, insnsSize)
                                pc += 4 + units
                            } else pc += 1
                        }
                        else -> pc += 1
                    }
                }
                else -> pc += opcodeUnitLength(op)
            }
        }

        // Flush reconstructed char[]/byte[] built via aput-char/aput-byte!
        for ((_, idxMap) in charArrayBuilders) {
            if (idxMap.size >= 4) {
                val maxI = idxMap.keys.maxOrNull() ?: continue
                if (maxI < 96) {
                    val sb = StringBuilder(maxI + 1)
                    var complete = true
                    for (k in 0..maxI) {
                        val c = idxMap[k]
                        if (c == null) { complete = false; break }
                        sb.append(c.toChar())
                    }
                    if (complete && sb.length >= 4) {
                        decodedArrays.add(sb.toString())
                    }
                }
            }
        }

        // Flush StringBuilder concatenations!
        if (sbFragments.size >= 2) {
            val joined = sbFragments.joinToString("")
            if (joined.length in 4..180) {
                decodedArrays.add(joined)
                if ((joined.startsWith("http://", true) || joined.startsWith("https://", true)) && !SdkNoiseFilter.isAdOrSdkHost(joined)) {
                    hitFirstPartyUrl = true
                }
            }
        }

        if (!hitMtls && !hitFirstPartyUrl && refStrings.isEmpty() && decodedArrays.isEmpty()) return null
        return ScanUnitResult(
            refStrings = refStrings.toList(),
            decodedArrays = decodedArrays.toList(),
            rawByteArrays = rawByteArrays,
            calledMethodIds = calledMethodIds.toList(),
            calledMethodNames = calledMethodNames.toList(),
            referencedFieldIds = referencedFieldIds.toList(),
            disassembly = disassembly,
            hitMtls = hitMtls,
            hitFirstPartyUrl = hitFirstPartyUrl,
            httpMethodHint = httpMethodHint
        )
    }

    private fun extractArrayDataStrings(
        dexBytes: ByteArray,
        buf: ByteBuffer,
        insnsStart: Int,
        payloadPc: Int,
        insnsSize: Int,
        outDecoded: MutableSet<String>,
        outRawBytes: MutableList<ByteArray>
    ) {
        if (payloadPc + 4 > insnsSize) return
        val ident = buf.getShort(insnsStart + payloadPc * 2).toInt() and 0xFFFF
        if (ident != 0x0300) return
        val elemWidth = buf.getShort(insnsStart + (payloadPc + 1) * 2).toInt() and 0xFFFF
        val elemCount = buf.getInt(insnsStart + (payloadPc + 2) * 2)
        if (elemCount !in 4..128) return
        val dataOff = insnsStart + (payloadPc + 4) * 2
        val byteLen = elemWidth * elemCount
        if (byteLen <= 0 || dataOff + byteLen > dexBytes.size) return

        when (elemWidth) {
            1 -> {
                val raw = dexBytes.copyOfRange(dataOff, dataOff + byteLen)
                if (outRawBytes.size < 12) outRawBytes.add(raw)
                if (raw.all { (it.toInt() and 0xFF) in 32..126 }) {
                    outDecoded.add(String(raw, Charsets.US_ASCII))
                } else {
                    // Single-byte XOR (keys 1..255)
                    for (k in 1..255) {
                        var ok = true
                        val dec = ByteArray(raw.size)
                        for (i in raw.indices) {
                            val b = (raw[i].toInt() and 0xFF) xor k
                            if (b !in 33..126) { ok = false; break }
                            dec[i] = b.toByte()
                        }
                        if (ok) {
                            val cand = String(dec, Charsets.US_ASCII)
                            if (cand.count { it.isLetterOrDigit() } >= cand.length * 0.65) {
                                outDecoded.add(cand)
                                if (outDecoded.size >= 36) break
                            }
                        }
                    }
                    // Caesar shift (+k / -k)
                    for (shift in 1..64) {
                        var okSub = true
                        val decSub = ByteArray(raw.size)
                        for (i in raw.indices) {
                            val b = ((raw[i].toInt() and 0xFF) - shift) and 0xFF
                            if (b !in 33..126) { okSub = false; break }
                            decSub[i] = b.toByte()
                        }
                        if (okSub) {
                            val cand = String(decSub, Charsets.US_ASCII)
                            if (cand.count { it.isLetterOrDigit() } >= cand.length * 0.7) {
                                outDecoded.add(cand)
                                if (outDecoded.size >= 48) break
                            }
                        }
                    }
                }
            }
            2 -> {
                val chars = CharArray(elemCount) { i -> (buf.getShort(dataOff + i * 2).toInt() and 0xFFFF).toChar() }
                if (chars.all { it.code in 32..126 }) outDecoded.add(String(chars))
            }
            4 -> {
                val ints = IntArray(elemCount) { i -> buf.getInt(dataOff + i * 4) }
                if (ints.all { it in 32..126 }) {
                    outDecoded.add(String(ints.map { it.toChar() }.toCharArray()))
                }
            }
        }
    }

    private fun decodeVariantsIntoCandidates(
        raw: String,
        source: String,
        out: MutableList<Pair<String, String>>,
        seen: MutableSet<String>
    ) {
        if (raw.length in 8..160 && Regex("""^[A-Za-z0-9+/_-]+={0,2}$""").matches(raw)) {
            try {
                val norm = raw.replace('-', '+').replace('_', '/')
                val padded = norm + "=".repeat((4 - norm.length % 4) % 4)
                val dec = String(Base64.decode(padded, Base64.DEFAULT), Charsets.UTF_8).trim()
                if (dec.length in 3..80 && dec.all { it.code in 32..126 } && SdkNoiseFilter.isValidPasswordCandidate(dec) && seen.add(dec)) {
                    out.add(dec to "b64($source)")
                }
            } catch (_: Exception) {}
        }
        if (raw.length in 8..128 && raw.length % 2 == 0 && Regex("""^[0-9a-fA-F]+$""").matches(raw)) {
            try {
                val bytes = ByteArray(raw.length / 2) { idx -> raw.substring(idx * 2, idx * 2 + 2).toInt(16).toByte() }
                val dec = String(bytes, Charsets.UTF_8).trim()
                if (dec.length in 3..64 && dec.all { it.code in 32..126 } && SdkNoiseFilter.isValidPasswordCandidate(dec) && seen.add(dec)) {
                    out.add(dec to "hex($source)")
                }
            } catch (_: Exception) {}
        }
    }

    private fun opcodeUnitLength(op: Int): Int {
        return when (op) {
            0x00, 0x01, 0x04, 0x07, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12,
            0x1d, 0x1e, 0x21, 0x27, 0x28, 0x3e, 0x3f, 0x40, 0x41, 0x42, 0x43, 0x73,
            in 0x7b..0x8f, in 0xb0..0xcf -> 1
            0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1a, 0x1c, 0x1f, 0x20, 0x22, 0x23,
            0x29, 0x2d, 0x2e, 0x2f, 0x30, 0x31, in 0x32..0x3d, in 0x44..0x6d,
            in 0x90..0xaf, in 0xd0..0xe2 -> 2
            0x03, 0x06, 0x09, 0x14, 0x17, 0x1b, 0x24, 0x25, 0x26, 0x2a, 0x2b, 0x2c,
            in 0x6e..0x72, in 0x74..0x78, 0xfa, 0xfc -> 3
            0x18 -> 5
            else -> 1
        }
    }

    private fun readEncodedValueAsString(data: ByteArray, pos: IntArray, getString: (Int) -> String?): String? {
        if (pos[0] >= data.size) return null
        val header = data[pos[0]++].toInt() and 0xFF
        val valueType = header and 0x1F
        val valueArg = (header ushr 5) and 0x07
        return when (valueType) {
            0x17 -> getString(readLittleEndianUnsigned(data, pos, valueArg + 1))
            0x1C -> {
                val len = readUleb128(data, pos)
                val parts = ArrayList<String>()
                for (i in 0 until minOf(len, 64)) readEncodedValueAsString(data, pos, getString)?.let { parts.add(it) }
                if (parts.isNotEmpty()) parts.joinToString(",") else null
            }
            0x1D -> {
                readUleb128(data, pos)
                val cnt = readUleb128(data, pos)
                for (i in 0 until minOf(cnt, 32)) {
                    readUleb128(data, pos)
                    readEncodedValueAsString(data, pos, getString)
                }
                null
            }
            0x1E, 0x1F -> null
            else -> {
                pos[0] = minOf(data.size, pos[0] + valueArg + 1)
                null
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
