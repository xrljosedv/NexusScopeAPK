package com.xrljosedv.nexusscope.engine

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.os.Build
import com.android.apksig.ApkSigner
import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.DexFileFactory
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.DexFile
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile
import com.android.tools.smali.dexlib2.immutable.ImmutableExceptionHandler
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.ImmutableTryBlock
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11n
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction35c
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction3rc
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.rewriter.DexRewriter
import com.android.tools.smali.dexlib2.rewriter.Rewriter
import com.android.tools.smali.dexlib2.rewriter.RewriterModule
import com.android.tools.smali.dexlib2.rewriter.Rewriters
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.BufferedInputStream
import java.io.File
import java.io.FileOutputStream
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Date
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

data class PatchResult(
    val packageName: String,
    val signedApk: File,
    val patchedMethods: Int,
    val dexFilesProcessed: Int,
    val isSplitApp: Boolean,
    val splitApksSigned: List<File>
)

object OnDeviceSslPatcher {

    private const val PAYLOAD_PREFIX = "Lcom/xrljosedv/nexusscope/patcher/NexusSslBypassPayload"
    private const val PAYLOAD_CLASS = "Lcom/xrljosedv/nexusscope/patcher/NexusSslBypassPayload;"

    private val bcProvider = BouncyCastleProvider()
    private val random = SecureRandom()

    private val INSTALL_GLOBAL_REF = ImmutableMethodReference(
        PAYLOAD_CLASS, "installGlobal", emptyList(), "V"
    )
    private val HOOK_OKHTTP_REF = ImmutableMethodReference(
        PAYLOAD_CLASS, "hookOkHttpBuilder", listOf("Ljava/lang/Object;"), "V"
    )
    private val SSL_PROCEED_REF = ImmutableMethodReference(
        "Landroid/webkit/SslErrorHandler;", "proceed", emptyList(), "V"
    )

    fun patchInstalledApp(context: Context, packageName: String, outputDir: File): PatchResult {
        outputDir.mkdirs()
        val pm = context.packageManager
        val appInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.getApplicationInfo(packageName, 0)
        }

        val baseApk = File(appInfo.publicSourceDir ?: appInfo.sourceDir)
        val splitApks = (appInfo.splitPublicSourceDirs ?: appInfo.splitSourceDirs)
            ?.map { File(it) }
            ?.filter { it.exists() && it.canRead() }
            .orEmpty()

        val (privKey, cert) = generateSigningCert()
        val payloadClasses = extractPayloadClassesFromSelf(context)

        val workDir = File(context.cacheDir, "ssl_patch_${packageName}_${System.currentTimeMillis()}")
        workDir.mkdirs()

        try {
            val unsignedBase = File(workDir, "base-unsigned.apk")
            val signedBase = File(outputDir, "${packageName}-nexus-unpinned.apk")

            val (patchedCount, dexProcessed) = repackAndPatchBaseApk(
                sourceApk = baseApk,
                destUnsignedApk = unsignedBase,
                workDir = workDir,
                payloadClasses = payloadClasses
            )

            signApk(unsignedBase, signedBase, privKey, cert)

            val signedSplits = splitApks.mapIndexed { idx, split ->
                val outSplit = File(outputDir, "${packageName}-split-$idx.apk")
                val strippedSplit = File(workDir, "split-$idx-unsigned.apk")
                copyZipWithoutSignature(split, strippedSplit)
                signApk(strippedSplit, outSplit, privKey, cert)
                outSplit
            }

            return PatchResult(
                packageName = packageName,
                signedApk = signedBase,
                patchedMethods = patchedCount,
                dexFilesProcessed = dexProcessed,
                isSplitApp = signedSplits.isNotEmpty(),
                splitApksSigned = signedSplits
            )
        } finally {
            workDir.deleteRecursively()
        }
    }

    private fun extractPayloadClassesFromSelf(context: Context): List<ClassDef> {
        val selfApk = File(context.applicationInfo.publicSourceDir ?: context.applicationInfo.sourceDir)
        val collected = mutableListOf<ClassDef>()
        ZipFile(selfApk).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                if (!entry.name.endsWith(".dex")) continue
                val dex = zip.getInputStream(entry).use { raw ->
                    DexBackedDexFile.fromInputStream(Opcodes.getDefault(), BufferedInputStream(raw, 64 * 1024))
                }
                dex.classes.filter { it.type.startsWith(PAYLOAD_PREFIX) }.forEach { collected.add(it) }
            }
        }
        check(collected.isNotEmpty()) {
            "No se encontro NexusSslBypassPayload en el APK de NexusScope."
        }
        return collected
    }

    private fun repackAndPatchBaseApk(
        sourceApk: File,
        destUnsignedApk: File,
        workDir: File,
        payloadClasses: List<ClassDef>
    ): Pair<Int, Int> {
        var patchedMethods = 0
        var maxDexIndex = 0
        var dexProcessed = 0

        ZipFile(sourceApk).use { zip ->
            ZipOutputStream(FileOutputStream(destUnsignedApk)).use { zos ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    val name = entry.name

                    if (name.startsWith("META-INF/") && (
                            name.endsWith(".SF") || name.endsWith(".RSA") ||
                                name.endsWith(".DSA") || name.endsWith(".EC") ||
                                name == "META-INF/MANIFEST.MF"
                            )
                    ) continue

                    if (name.matches(Regex("""classes\d*\.dex"""))) {
                        dexProcessed++
                        val idx = name.removePrefix("classes").removeSuffix(".dex").toIntOrNull() ?: 1
                        if (idx > maxDexIndex) maxDexIndex = idx

                        val origBytes = zip.getInputStream(entry).use { it.readBytes() }
                        val rewrittenBytes = runCatching {
                            val dex = DexBackedDexFile.fromInputStream(
                                Opcodes.getDefault(),
                                BufferedInputStream(origBytes.inputStream(), 64 * 1024)
                            )
                            val (rewrittenDex, count) = rewriteDexForSslBypass(dex)
                            if (count > 0) {
                                patchedMethods += count
                                val tempDex = File(workDir, name)
                                DexFileFactory.writeDexFile(tempDex.absolutePath, rewrittenDex)
                                tempDex.readBytes()
                            } else {
                                origBytes
                            }
                        }.getOrElse { origBytes }

                        writeEntryBytes(zos, name, rewrittenBytes, ZipEntry.DEFLATED)
                    } else {
                        val bytes = zip.getInputStream(entry).use { it.readBytes() }
                        val mustStore = name == "resources.arsc" || name.endsWith(".so") || entry.method == ZipEntry.STORED
                        writeEntryBytes(zos, name, bytes, if (mustStore) ZipEntry.STORED else ZipEntry.DEFLATED)
                    }
                }

                val nextDexName = if (maxDexIndex <= 1) "classes2.dex" else "classes${maxDexIndex + 1}.dex"
                val payloadDex = ImmutableDexFile(Opcodes.getDefault(), payloadClasses)
                val payloadDexFile = File(workDir, nextDexName)
                DexFileFactory.writeDexFile(payloadDexFile.absolutePath, payloadDex)
                writeEntryBytes(zos, nextDexName, payloadDexFile.readBytes(), ZipEntry.DEFLATED)
            }
        }

        return patchedMethods to dexProcessed
    }

    private fun rewriteDexForSslBypass(dex: DexBackedDexFile): Pair<DexFile, Int> {
        var patched = 0

        val okHttpBuilderTypes = HashSet<String>()
        val pinnerTypes = HashSet<String>()
        val trustManagerTypes = HashSet<String>()
        val hostnameVerifierTypes = HashSet<String>()
        val appSubclasses = HashSet<String>()

        for (cls in dex.classes) {
            val fields = cls.fields.map { it.type }.toSet()
            if (cls.type == "Lokhttp3/OkHttpClient\$Builder;" ||
                (fields.contains("Ljavax/net/ssl/SSLSocketFactory;") && fields.contains("Ljavax/net/ssl/X509TrustManager;"))
            ) {
                okHttpBuilderTypes.add(cls.type)
            }
            if (cls.type.contains("CertificatePinner") || hasPinnerSignature(cls)) {
                pinnerTypes.add(cls.type)
            }
            if (cls.interfaces.contains("Ljavax/net/ssl/X509TrustManager;") || cls.superclass == "Ljavax/net/ssl/X509ExtendedTrustManager;") {
                trustManagerTypes.add(cls.type)
            }
            if (cls.interfaces.contains("Ljavax/net/ssl/HostnameVerifier;")) {
                hostnameVerifierTypes.add(cls.type)
            }
            val sup = cls.superclass.orEmpty()
            if (sup == "Landroid/app/Application;" || sup == "Landroidx/multidex/MultiDexApplication;") {
                appSubclasses.add(cls.type)
            }
        }

        val rewriter = DexRewriter(object : RewriterModule() {
            override fun getMethodRewriter(rewriters: Rewriters): Rewriter<Method> {
                return Rewriter { method ->
                    val impl = method.implementation ?: return@Rewriter method
                    val cls = method.definingClass
                    val name = method.name
                    val params = method.parameterTypes.map { it.toString() }
                    val ret = method.returnType

                    if (cls in pinnerTypes && ret == "V" && (
                            name == "check" || name.startsWith("check\$") ||
                                (params.size == 2 && params[0] == "Ljava/lang/String;" && params[1] == "Ljava/util/List;")
                            )
                    ) {
                        patched++
                        return@Rewriter replaceBodyReturnVoid(method, impl)
                    }

                    if (cls in trustManagerTypes && name == "checkServerTrusted" && ret == "V") {
                        patched++
                        return@Rewriter replaceBodyReturnVoid(method, impl)
                    }

                    if (cls in hostnameVerifierTypes && name == "verify" && ret == "Z" && impl.registerCount >= 1) {
                        patched++
                        return@Rewriter replaceBodyReturnTrue(method, impl)
                    }

                    if (name == "onReceivedSslError" && params.size == 3 &&
                        params[1] == "Landroid/webkit/SslErrorHandler;" && ret == "V" &&
                        impl.registerCount >= 4 && !AccessFlags.STATIC.isSet(method.accessFlags)
                    ) {
                        patched++
                        return@Rewriter replaceWebViewSslError(method, impl)
                    }

                    if (cls in okHttpBuilderTypes && params.isEmpty() && ret.startsWith("L") &&
                        ret != "V" && !AccessFlags.STATIC.isSet(method.accessFlags) &&
                        name != "<init>" && impl.registerCount >= 1
                    ) {
                        val thisReg = impl.registerCount - 1
                        val hookInsn: Instruction = if (thisReg <= 15) {
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, thisReg, 0, 0, 0, 0, HOOK_OKHTTP_REF)
                        } else {
                            ImmutableInstruction3rc(Opcode.INVOKE_STATIC_RANGE, thisReg, 1, HOOK_OKHTTP_REF)
                        }
                        patched++
                        return@Rewriter prependAligned(method, impl, hookInsn)
                    }

                    if (cls in appSubclasses && ((name == "onCreate" && params.isEmpty()) || (name == "attachBaseContext" && params.size == 1)) && ret == "V" &&
                        !AccessFlags.STATIC.isSet(method.accessFlags)
                    ) {
                        val hookInsn = ImmutableInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, INSTALL_GLOBAL_REF)
                        patched++
                        return@Rewriter prependAligned(method, impl, hookInsn)
                    }

                    method
                }
            }
        })

        return rewriter.dexFileRewriter.rewrite(dex) to patched
    }

    private fun hasPinnerSignature(cls: ClassDef): Boolean {
        for (m in cls.methods) {
            val impl = m.implementation ?: continue
            for (insn in impl.instructions) {
                val ref = (insn as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (ref.definingClass == "Ljavax/net/ssl/SSLPeerUnverifiedException;" && ref.name == "<init>") {
                    return true
                }
            }
        }
        return false
    }

    private fun replaceBodyReturnVoid(method: Method, orig: MethodImplementation): Method {
        val newImpl = ImmutableMethodImplementation(
            orig.registerCount,
            listOf(ImmutableInstruction10x(Opcode.RETURN_VOID)),
            emptyList(),
            emptyList()
        )
        return copyMethodWithImpl(method, newImpl)
    }

    private fun replaceBodyReturnTrue(method: Method, orig: MethodImplementation): Method {
        val newImpl = ImmutableMethodImplementation(
            maxOf(orig.registerCount, 1),
            listOf(
                ImmutableInstruction11n(Opcode.CONST_4, 0, 1),
                ImmutableInstruction11x(Opcode.RETURN, 0)
            ),
            emptyList(),
            emptyList()
        )
        return copyMethodWithImpl(method, newImpl)
    }

    private fun replaceWebViewSslError(method: Method, orig: MethodImplementation): Method {
        val handlerReg = orig.registerCount - 2
        val callProceed: Instruction = if (handlerReg <= 15) {
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, handlerReg, 0, 0, 0, 0, SSL_PROCEED_REF)
        } else {
            ImmutableInstruction3rc(Opcode.INVOKE_VIRTUAL_RANGE, handlerReg, 1, SSL_PROCEED_REF)
        }
        val newImpl = ImmutableMethodImplementation(
            orig.registerCount,
            listOf(callProceed, ImmutableInstruction10x(Opcode.RETURN_VOID)),
            emptyList(),
            emptyList()
        )
        return copyMethodWithImpl(method, newImpl)
    }

    private fun prependAligned(method: Method, orig: MethodImplementation, hookInsn: Instruction): Method {
        val nop = ImmutableInstruction10x(Opcode.NOP)
        val shift = hookInsn.codeUnits + nop.codeUnits

        val newInsns = ArrayList<Instruction>()
        newInsns.add(hookInsn)
        newInsns.add(nop)
        orig.instructions.forEach { newInsns.add(it) }

        val shiftedTryBlocks = orig.tryBlocks.map { tb ->
            ImmutableTryBlock(
                tb.startCodeAddress + shift,
                tb.codeUnitCount,
                tb.exceptionHandlers.map { h ->
                    ImmutableExceptionHandler(h.exceptionType, h.handlerCodeAddress + shift)
                }
            )
        }

        val newImpl = ImmutableMethodImplementation(
            orig.registerCount,
            newInsns,
            shiftedTryBlocks,
            emptyList()
        )
        return copyMethodWithImpl(method, newImpl)
    }

    private fun copyMethodWithImpl(method: Method, newImpl: MethodImplementation): Method {
        return ImmutableMethod(
            method.definingClass,
            method.name,
            method.parameters,
            method.returnType,
            method.accessFlags,
            method.annotations,
            method.hiddenApiRestrictions,
            newImpl
        )
    }

    private fun copyZipWithoutSignature(source: File, dest: File) {
        ZipFile(source).use { zip ->
            ZipOutputStream(FileOutputStream(dest)).use { zos ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    val name = entry.name
                    if (name.startsWith("META-INF/") && (
                            name.endsWith(".SF") || name.endsWith(".RSA") ||
                                name.endsWith(".DSA") || name.endsWith(".EC") ||
                                name == "META-INF/MANIFEST.MF"
                            )
                    ) continue
                    val bytes = zip.getInputStream(entry).use { it.readBytes() }
                    val mustStore = name == "resources.arsc" || name.endsWith(".so") || entry.method == ZipEntry.STORED
                    writeEntryBytes(zos, name, bytes, if (mustStore) ZipEntry.STORED else ZipEntry.DEFLATED)
                }
            }
        }
    }

    private fun writeEntryBytes(zos: ZipOutputStream, name: String, bytes: ByteArray, method: Int) {
        val entry = ZipEntry(name)
        entry.method = method
        if (method == ZipEntry.STORED) {
            val crc = CRC32().apply { update(bytes) }.value
            entry.size = bytes.size.toLong()
            entry.compressedSize = bytes.size.toLong()
            entry.crc = crc
        }
        zos.putNextEntry(entry)
        zos.write(bytes)
        zos.closeEntry()
    }

    private fun generateSigningCert(): Pair<PrivateKey, X509Certificate> {
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(2048, random)
        val kp = kpg.generateKeyPair()

        val now = System.currentTimeMillis()
        val subject = X500Name("CN=NexusScope SSL Patcher, O=xrljosedv")
        val builder = JcaX509v3CertificateBuilder(
            subject,
            BigInteger(128, random).abs(),
            Date(now - 86_400_000L),
            Date(now + 10L * 365 * 86_400_000L),
            subject,
            kp.public
        )
        val signer = JcaContentSignerBuilder("SHA256withRSA").setProvider(bcProvider).build(kp.private)
        val cert = JcaX509CertificateConverter().setProvider(bcProvider).getCertificate(builder.build(signer))
        return kp.private to cert
    }

    private fun signApk(inputApk: File, outputApk: File, privateKey: PrivateKey, cert: X509Certificate) {
        val signerConfig = ApkSigner.SignerConfig.Builder("nexusscope", privateKey, listOf(cert)).build()
        ApkSigner.Builder(listOf(signerConfig))
            .setInputApk(inputApk)
            .setOutputApk(outputApk)
            .setV1SigningEnabled(true)
            .setV2SigningEnabled(true)
            .setV3SigningEnabled(true)
            .build()
            .sign()
    }
}

object SplitApkInstaller {

    const val ACTION_INSTALL_RESULT = "com.xrljosedv.nexusscope.INSTALL_RESULT"

    fun installPatchedResult(context: Context, result: PatchResult, callbackClass: Class<*>) {
        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        val sessionId = installer.createSession(params)
        val session = installer.openSession(sessionId)

        val allApks = listOf(result.signedApk) + result.splitApksSigned
        try {
            allApks.forEachIndexed { index, apkFile ->
                session.openWrite("apk_$index.apk", 0, apkFile.length()).use { out ->
                    apkFile.inputStream().use { input -> input.copyTo(out) }
                    session.fsync(out)
                }
            }
            val intent = Intent(context, callbackClass).apply {
                action = ACTION_INSTALL_RESULT
            }
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }
            val statusReceiver = PendingIntent.getActivity(context, sessionId, intent, flags).intentSender
            session.commit(statusReceiver)
        } finally {
            session.close()
        }
    }
}
