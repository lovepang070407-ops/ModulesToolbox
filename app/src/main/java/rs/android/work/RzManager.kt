package rs.android.work

import android.content.ContentValues
import android.content.Context
import android.provider.MediaStore
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.os.Build
import org.apache.commons.compress.archivers.tar.TarArchiveEntry
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream
import org.apache.commons.compress.archivers.tar.TarConstants
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry
import org.apache.commons.compress.archivers.zip.ZipFile
import org.apache.commons.compress.archivers.zip.ZipMethod
import org.tukaani.xz.XZInputStream
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream

data class RzStatus(
    val uid: String = "",
    val ctx: String = "",
    val kernel: String = "",
    val selinux: String = "",
    val seq: String = "-",
    val enforcing: String = "-",
    val policyload: String = "-",
    val zfTypeOk: Boolean = false,
    val monitorPid: String = "",
    val tracerPid: String = "",
    val pid1Bridge: Int = 0,
    val daemon64Pid: String = "",
    val runMode: String = "Stopped",
    val cfgMode: String = "agent",
    val zygote64Pid: String = "",
    val z64Injected: Boolean = false,
    val coreVer: String = "",
    val coreDomain: String = "",
    val mountActive: String = "none",
    val seModeActive: String = "off",
    val vfsStats: String = "",
    val ovlCount: Int = 0,
    val softRebootFailed: Boolean = false,
    val loadedModules: List<String> = emptyList()
) {
    val monitorRunning: Boolean get() = monitorPid.isNotEmpty()
    val injected: Boolean get() = z64Injected
    val vfsLoaded: Boolean get() = mountActive != "none"
}

data class ModuleItem(
    val id: String,
    val name: String,
    val version: String,
    val author: String,
    val description: String,
    val enabled: Boolean,
    val hasZygisk: Boolean,
    val hasWebUi: Boolean,
    val hasAction: Boolean,
    val hasSystem: Boolean,
    val hasSepolicy: Boolean,
    val hasScripts: Boolean,
    val hasManagerApk: Boolean,
    val hasServiceSh: Boolean
)

data class SuMgrStatus(
    val daemonPid: String = "",
    val kernelReady: Boolean = false,
    val allowUids: Set<Int> = emptySet(),
    val kernelUids: Set<Int> = emptySet()
)

data class SuAppItem(
    val packageName: String,
    val label: String,
    val uid: Int,
    val isSystem: Boolean,
    val allowed: Boolean
)

data class InstallResult(
    val result: CmdResult,
    val modId: String = "",
    val modName: String = ""
)

data class DiagExportResult(
    val ok: Boolean,
    val displayPath: String = "",
    val shareUri: Uri? = null,
    val error: String = ""
)

object RzManager {
    private const val PREF_NAME = "rs_prefs"
    private const val KEY_PAYLOAD_NAME = "payload_dir_name"
    private const val KEY_SU_STATE_NAME = "su_state_dir_name"
    private val HEX_NAME_REGEX = Regex("^[a-f0-9]{16}$")

    private fun getOrCreateRandName(context: Context, key: String): String {
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val saved = prefs.getString(key, null)
        if (saved != null && HEX_NAME_REGEX.matches(saved)) return saved
        val bytes = ByteArray(8)
        java.security.SecureRandom().nextBytes(bytes)
        val name = bytes.joinToString("") { "%02x".format(it) }
        prefs.edit().putString(key, name).apply()
        return name
    }

    fun getPayloadDir(context: Context): String =
        "/data/local/tmp/${getOrCreateRandName(context, KEY_PAYLOAD_NAME)}"

    fun getSuStateDir(context: Context): String =
        "/data/adb/.${getOrCreateRandName(context, KEY_SU_STATE_NAME)}"

    private fun ctlEnvPrefix(context: Context): String =
        "RS_PAYLOAD=${RootShell.shQuote(getPayloadDir(context))} " +
            "RS_SU_STATE=${RootShell.shQuote(getSuStateDir(context))} " +
            "RS_SELF_UID=${android.os.Process.myUid()} " +
            "RS_HIDE_ZW=${if (getHideZw(context)) 1 else 0} " +
            "RS_HIDE_UIDS=${if (getHideUids(context)) 1 else 0} " +
            "RS_SPOOF_STAT=${if (getSpoofStat(context)) 1 else 0} " +
            "RS_HIDE_MOUNTS=${if (getHideMounts(context)) 1 else 0} " +
            "RS_SE_MODE=${RootShell.shQuote(getSeMode(context))} " +
            "RS_TRACE_LOG=${if (getTraceLogEnabled(context)) 1 else 0} " +
            "RS_SKIP_NYA=${if (getSkipNya(context)) 1 else 0} " +
            "RS_SKIP_SEPOLICY=${if (getSkipSepolicy(context)) 1 else 0} " +
            "RS_SKIP_VFS=${if (getSkipVfs(context)) 1 else 0} "

    private fun ctlCmd(context: Context, args: String): String =
        "${ctlEnvPrefix(context)}sh ${RootShell.shQuote("${getPayloadDir(context)}/scripts/rz_ctl.sh")} $args"
    private const val KEY_AUTO_SCRIPTS = "auto_mod_scripts"
    private const val KEY_CORE_MODE = "nya_core_mode"
    private const val KEY_VFS_MODE = "rs_vfs_mode" // "vfs" | "overlay" | "both"
    private const val KEY_SE_MODE = "rs_se_mode"   // "bl_fast" | "kprobe"
    private const val KEY_XP_HIDE = "rs_xp_hide"
    private const val KEY_HIDE_ZW = "rs_hide_zw"
    private const val KEY_HIDE_UIDS = "rs_hide_uids"
    private const val KEY_SPOOF_STAT = "rs_spoof_stat"
    private const val KEY_HIDE_MOUNTS = "rs_hide_mounts"
    private const val KEY_TRACE_LOG = "rs_trace_log"
    private const val KEY_SKIP_NYA = "rs_skip_nya"
    private const val KEY_SKIP_SEPOLICY = "rs_skip_sepolicy"
    private const val KEY_SKIP_VFS = "rs_skip_vfs"
    private const val KEY_VERIFIED_KMI_UNAME = "verified_kmi_uname"
    private const val KEY_VERIFIED_KMI_VAL = "verified_kmi_val"
    private val MOD_ID_REGEX = Regex("^[A-Za-z0-9._-]+$")
    private val ALLOWED_REBOOT_TARGETS = setOf("", "bootloader", "fastboot", "recovery", "edl")

    private val MODE_0755 = "755".toInt(8)
    private val MODE_0644 = "644".toInt(8)
    private val MODE_0777 = "777".toInt(8)

    private fun isValidModId(id: String, forbidCore: Boolean = true): Boolean {
        if (id.isEmpty() || id == "." || id == "..") return false
        if (forbidCore && (id == "rezygisk" || id == "zygisksu")) return false
        return MOD_ID_REGEX.matches(id)
    }

    private fun normalizeEntryPath(raw: String): String {
        var s = raw.replace('\\', '/').trimStart('/')
        while (s.startsWith("./")) s = s.removePrefix("./")
        return s
    }

    private fun hasTraversalSegment(path: String): Boolean =
        path.split('/').any { it == ".." || it == "." }

    fun getAutoModScripts(context: Context): Boolean =
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).getBoolean(KEY_AUTO_SCRIPTS, true)

    fun setAutoModScripts(context: Context, value: Boolean) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putBoolean(KEY_AUTO_SCRIPTS, value).apply()
    }

    fun getCoreMode(context: Context): String =
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).getString(KEY_CORE_MODE, "agent") ?: "agent"

    fun setCoreMode(context: Context, mode: String) {
        val clean = if (mode == "ptrace") "ptrace" else "agent"
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putString(KEY_CORE_MODE, clean).apply()
    }

    fun getVfsMode(context: Context): String {
        val raw = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).getString(KEY_VFS_MODE, "vfs")
        return when (raw) {
            "overlay", "both", "vfs" -> raw
            else -> "vfs"
        }
    }

    fun setVfsMode(context: Context, mode: String) {
        val clean = when (mode) {
            "overlay", "both" -> mode
            else -> "vfs"
        }
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putString(KEY_VFS_MODE, clean).apply()
    }

    fun getSeMode(context: Context): String {
        val raw = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).getString(KEY_SE_MODE, "none")
        return when (raw) {
            "kprobe", "none", "bl_fast" -> raw
            else -> "none"
        }
    }

    fun setSeMode(context: Context, mode: String) {
        val clean = when (mode) {
            "kprobe", "none" -> mode
            else -> "bl_fast"
        }
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putString(KEY_SE_MODE, clean).apply()
    }

    fun getXpHide(context: Context): Boolean =
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).getBoolean(KEY_XP_HIDE, false)

    fun setXpHide(context: Context, value: Boolean) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putBoolean(KEY_XP_HIDE, value).apply()
    }

    fun getHideZw(context: Context): Boolean =
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).getBoolean(KEY_HIDE_ZW, false)

    fun setHideZw(context: Context, value: Boolean) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putBoolean(KEY_HIDE_ZW, value).apply()
    }

    fun getHideUids(context: Context): Boolean =
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).getBoolean(KEY_HIDE_UIDS, false)

    fun setHideUids(context: Context, value: Boolean) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putBoolean(KEY_HIDE_UIDS, value).apply()
    }

    fun getSpoofStat(context: Context): Boolean =
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).getBoolean(KEY_SPOOF_STAT, false)

    fun setSpoofStat(context: Context, value: Boolean) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putBoolean(KEY_SPOOF_STAT, value).apply()
    }

    fun getHideMounts(context: Context): Boolean =
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).getBoolean(KEY_HIDE_MOUNTS, true)

    fun setHideMounts(context: Context, value: Boolean) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putBoolean(KEY_HIDE_MOUNTS, value).apply()
    }

    fun getSkipNya(context: Context): Boolean =
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).getBoolean(KEY_SKIP_NYA, false)

    fun setSkipNya(context: Context, value: Boolean) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putBoolean(KEY_SKIP_NYA, value).apply()
    }

    fun getSkipSepolicy(context: Context): Boolean =
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).getBoolean(KEY_SKIP_SEPOLICY, false)

    fun setSkipSepolicy(context: Context, value: Boolean) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putBoolean(KEY_SKIP_SEPOLICY, value).apply()
    }

    fun getSkipVfs(context: Context): Boolean =
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).getBoolean(KEY_SKIP_VFS, false)

    fun setSkipVfs(context: Context, value: Boolean) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putBoolean(KEY_SKIP_VFS, value).apply()
    }

    fun getTraceLogEnabled(context: Context): Boolean =
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).getBoolean(KEY_TRACE_LOG, true)

    fun setTraceLogEnabled(context: Context, value: Boolean) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putBoolean(KEY_TRACE_LOG, value).apply()
    }

    fun appendAppTrace(context: Context, msg: String) {
        if (!getTraceLogEnabled(context)) return
        runCatching {
            val logFile = File(context.filesDir, "rs_trace.log")
            val prevFile = File(context.filesDir, "rs_trace.prev.log")
            if (logFile.isFile && logFile.length() > 128 * 1024L) {
                logFile.renameTo(prevFile)
            }
            val ts = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
            val line = "[$ts] [APP] $msg\n"
            FileOutputStream(logFile, true).use { fos ->
                fos.write(line.toByteArray(Charsets.UTF_8))
                fos.flush()
                fos.fd.sync()
            }
        }
    }

    fun readAppTraceTail(context: Context, maxLines: Int = 60): String {
        return runCatching {
            val logFile = File(context.filesDir, "rs_trace.log")
            if (!logFile.isFile) return@runCatching "(暂无)"
            val lines = logFile.readLines(Charsets.UTF_8)
            if (lines.isEmpty()) "(暂无)" else lines.takeLast(maxLines).joinToString("\n")
        }.getOrDefault("(读取失败)")
    }

    fun clearAppTrace(context: Context) {
        runCatching {
            File(context.filesDir, "rs_trace.log").delete()
            File(context.filesDir, "rs_trace.prev.log").delete()
        }
    }

    fun ensureTerminalHelper(context: Context): CmdResult {
        return try {
            context.assets.open("bin/rs_sud").use {
                RootShell.pushStream(it, "${getPayloadDir(context)}/bin/rs_sud", "0755")
            }
        } catch (e: Exception) {
            CmdResult(-1, "", "读取 rs_sud 失败: ${e.message}")
        }
    }

    fun pushCtlOnly(context: Context): CmdResult {
        return try {
            context.assets.open("scripts/rz_ctl.sh").use {
                RootShell.pushStream(it, "${getPayloadDir(context)}/scripts/rz_ctl.sh", "0755")
            }
        } catch (e: Exception) {
            CmdResult(-1, "", "读取控制脚本失败: ${e.message}")
        }
    }

    private data class KernelKmiSpec(
        val unameR: String,
        val candidates: List<String>
    )

    private fun saveVerifiedKmi(context: Context, unameR: String, kmi: String) {
        if (unameR.isBlank() || kmi.isBlank()) return
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_VERIFIED_KMI_UNAME, unameR)
            .putString(KEY_VERIFIED_KMI_VAL, kmi)
            .apply()
    }

    private fun resolveKernelSpec(context: Context): Pair<KernelKmiSpec?, CmdResult?> {
        val probe = RootShell.exec(
            "uname -r 2>/dev/null; echo '__RS_SEP__'; " +
                "cat /proc/version 2>/dev/null; echo '__RS_SEP__'; " +
                "getprop ro.vendor.build.version.sdk 2>/dev/null; " +
                "getprop ro.board.api_level 2>/dev/null; " +
                "getprop ro.product.first_api_level 2>/dev/null",
            5000L
        )
        if (probe.code != 0) return null to probe
        val parts = probe.stdout.split("__RS_SEP__")
        val unameR = parts.getOrNull(0)?.trim() ?: ""
        val pv = parts.getOrNull(1)?.trim()?.replace('\n', ' ') ?: ""
        val vapi = (parts.getOrNull(2) ?: "")
            .lines()
            .mapNotNull { it.trim().toIntOrNull() }
            .firstOrNull { it in 26..40 } ?: 0
        if (unameR.isEmpty()) return null to CmdResult(-1, "", "无法读取 uname -r")
        val base = KoPatcher.selectKmiCandidates(unameR, pv, vapi, Build.VERSION.SDK_INT)
        if (base.isEmpty()) {
            return null to CmdResult(-1, "", "暂不支持内核 $unameR (仅支持 GKI 5.10~6.18)")
        }
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val cachedUname = prefs.getString(KEY_VERIFIED_KMI_UNAME, "") ?: ""
        val cachedKmi = prefs.getString(KEY_VERIFIED_KMI_VAL, "") ?: ""
        val ordered = if (cachedUname == unameR && cachedKmi in base && base.first() != cachedKmi) {
            listOf(cachedKmi) + base.filter { it != cachedKmi }
        } else {
            base
        }
        return KernelKmiSpec(unameR, ordered) to null
    }

    private fun isKoInsmodFailure(res: CmdResult): Boolean {
        if (res.code == 0) return false
        val txt = res.stdout + "\n" + res.stderr
        return "insmod" in txt || "Invalid module format" in txt || "Exec format error" in txt
    }

    private fun pushKoFilesForKmi(
        context: Context,
        unameR: String,
        kmi: String,
        onProgress: (String) -> Unit
    ): CmdResult {
        onProgress("已匹配内核 $kmi，对齐 vermagic ...")
        for (koName in listOf("rz_sepolicy.ko", "rs_vfs.ko")) {
            val patched = try {
                KoPatcher.loadAndPatchKo(context, kmi, koName, unameR)
            } catch (e: Exception) {
                return CmdResult(-1, "", e.message ?: "修补 $koName 失败")
            }
            val push = RootShell.pushStream(ByteArrayInputStream(patched), "${getPayloadDir(context)}/ko/$koName", "0644")
            if (push.code != 0) return push
        }
        return CmdResult(0, kmi, "")
    }

    fun pushMatchedKos(context: Context, onProgress: (String) -> Unit): CmdResult {
        val (spec, err) = resolveKernelSpec(context)
        if (spec == null) return err ?: CmdResult(-1, "", "内核识别失败")
        return pushKoFilesForKmi(context, spec.unameR, spec.candidates.first(), onProgress)
    }

    private fun pushFullPayloadInternal(
        context: Context,
        kmiOverride: String? = null,
        unameOverride: String? = null,
        onProgress: (String) -> Unit
    ): CmdResult {
        val koRes = if (kmiOverride != null && unameOverride != null) {
            pushKoFilesForKmi(context, unameOverride, kmiOverride, onProgress)
        } else {
            pushMatchedKos(context, onProgress)
        }
        if (koRes.code != 0) return koRes

        val files = listOf(
            "scripts/rz_ctl.sh" to "0755",
            "bin/busybox" to "0755",
            "bin/resetprop" to "0755",
            "bin/rs_su" to "0755",
            "bin/rs_sud" to "0755",
            "nyazygisk/module.prop" to "0644",
            "nyazygisk/bin/zygiskd64" to "0755",
            "nyazygisk/bin/zygisk-ptrace64" to "0755",
            "nyazygisk/lib64/libzygisk.so" to "0644",
            "nyazygisk/lib64/libsys_bridge.so" to "0644",
            "nyazygisk/bin/zygiskd32" to "0755",
            "nyazygisk/bin/zygisk-ptrace32" to "0755",
            "nyazygisk/lib/libzygisk.so" to "0644"
        )
        for ((assetPath, mode) in files) {
            onProgress("正在释放 $assetPath ...")
            val res = try {
                context.assets.open(assetPath).use {
                    RootShell.pushStream(it, "${getPayloadDir(context)}/$assetPath", mode)
                }
            } catch (_: Exception) {
                if (assetPath == "bin/busybox" || assetPath == "bin/resetprop" || assetPath == "bin/rs_su" || assetPath == "bin/rs_sud" || assetPath == "nyazygisk/bin/zygiskd32" || assetPath == "nyazygisk/bin/zygisk-ptrace32" || assetPath == "nyazygisk/lib/libzygisk.so") continue
                return CmdResult(-1, "", "APK 缺少内置资源: $assetPath")
            }
            if (res.code != 0) return res
        }
        return CmdResult(0, "OK", "")
    }

    fun pushFullPayload(context: Context, onProgress: (String) -> Unit): CmdResult =
        pushFullPayloadInternal(context, onProgress = onProgress)

    fun fetchStatus(context: Context): Pair<RzStatus?, String> {
        val p = pushCtlOnly(context)
        if (p.code != 0) return null to "推送控制脚本失败: ${p.stderr}"
        val res = RootShell.exec(ctlCmd(context, "status"))
        if (res.code != 0) return null to (res.stderr.ifBlank { res.stdout })

        val map = mutableMapOf<String, String>()
        for (line in res.stdout.lines()) {
            val idx = line.indexOf('=')
            if (idx > 0) map[line.substring(0, idx)] = line.substring(idx + 1).trim()
        }

        val seParts = (map["SE_STATUS"] ?: "").split(Regex("\\s+")).filter { it.isNotEmpty() }
        val loadedList = (map["LOADED_MODS"] ?: "").split(',').map { it.trim() }.filter { it.isNotEmpty() }

        return RzStatus(
            uid = map["UID"] ?: "",
            ctx = map["CTX"] ?: "",
            kernel = map["KERNEL"] ?: "",
            selinux = map["SELINUX"] ?: "",
            seq = seParts.getOrNull(1) ?: "-",
            enforcing = seParts.getOrNull(2) ?: "-",
            policyload = seParts.getOrNull(3) ?: "-",
            zfTypeOk = map["ZF_TYPE_OK"] == "1",
            monitorPid = map["MON_PID"] ?: "",
            tracerPid = map["TRACER_PID"] ?: "",
            pid1Bridge = map["PID1_BRIDGE"]?.toIntOrNull() ?: 0,
            daemon64Pid = map["D64_PID"] ?: "",
            runMode = map["RUN_MODE"] ?: "Stopped",
            cfgMode = map["CFG_MODE"] ?: "agent",
            zygote64Pid = map["Z64_PID"] ?: "",
            z64Injected = map["Z64_INJ"] == "1",
            coreVer = map["CORE_VER"] ?: "",
            coreDomain = map["CORE_DOMAIN"] ?: "",
            mountActive = map["MOUNT_ACTIVE"] ?: "none",
            seModeActive = map["SE_MODE_ACTIVE"] ?: "off",
            vfsStats = map["VFS_STATS"] ?: "",
            ovlCount = map["OVL_COUNT"]?.toIntOrNull() ?: 0,
            softRebootFailed = map["SOFT_REBOOT_FAILED"] == "1",
            loadedModules = loadedList
        ) to ""
    }

    private fun execWithKmiFallback(
        context: Context,
        spec: KernelKmiSpec,
        firstTry: CmdResult,
        onRetryPush: (String) -> CmdResult,
        runner: () -> CmdResult
    ): CmdResult {
        if (firstTry.code == 0) {
            saveVerifiedKmi(context, spec.unameR, spec.candidates.first())
            return firstTry
        }
        if (spec.candidates.size <= 1 || !isKoInsmodFailure(firstTry)) {
            return firstTry
        }
        var last = firstTry
        for (altKmi in spec.candidates.drop(1)) {
            val repush = onRetryPush(altKmi)
            if (repush.code != 0) return repush
            last = runner()
            if (last.code == 0) {
                saveVerifiedKmi(context, spec.unameR, altKmi)
                return last
            }
            if (!isKoInsmodFailure(last)) return last
        }
        return last
    }

    fun startCore(context: Context, onProgress: (String) -> Unit): CmdResult {
        val (spec, err) = resolveKernelSpec(context)
        if (spec != null) {
            appendAppTrace(
                context,
                "startCore uname=${spec.unameR} cands=${spec.candidates} core=${getCoreMode(context)} vfs=${getVfsMode(context)} se=${getSeMode(context)} xp=${getXpHide(context)} zw=${getHideZw(context)} huid=${getHideUids(context)} stat=${getSpoofStat(context)}"
            )
        } else {
            appendAppTrace(context, "startCore kernel_probe_failed: ${err?.stderr ?: ""}")
        }
        if (spec == null) return err ?: CmdResult(-1, "", "内核识别失败")
        val push = pushFullPayloadInternal(context, spec.candidates.first(), spec.unameR, onProgress)
        if (push.code != 0) return push
        val mode = getCoreMode(context)
        val vfs = getVfsMode(context)
        val seMode = getSeMode(context)
        val xpHide = if (getXpHide(context)) "1" else "0"
        val runStart = {
            onProgress("正在应用策略补丁并启动 NyaZygisk ($mode) ...")
            RootShell.exec(ctlCmd(context, "start $mode $vfs $seMode $xpHide"), 45000L)
        }
        return execWithKmiFallback(
            context = context,
            spec = spec,
            firstTry = runStart(),
            onRetryPush = { alt ->
                onProgress("首个 KMI 加载失败，尝试回退 $alt ...")
                pushKoFilesForKmi(context, spec.unameR, alt, onProgress)
            },
            runner = runStart
        )
    }

    fun softReboot(context: Context): CmdResult {
        appendAppTrace(context, "softReboot triggered core=${getCoreMode(context)} vfs=${getVfsMode(context)} se=${getSeMode(context)} xp=${getXpHide(context)}")
        val (spec, err) = resolveKernelSpec(context)
        if (spec == null) return err ?: CmdResult(-1, "", "内核识别失败")
        val push = pushFullPayloadInternal(context, spec.candidates.first(), spec.unameR) {}
        if (push.code != 0) return push
        val autoScripts = if (getAutoModScripts(context)) "1" else "0"
        val mode = getCoreMode(context)
        val vfs = getVfsMode(context)
        val seMode = getSeMode(context)
        val xpHide = if (getXpHide(context)) "1" else "0"
        val runSoft = {
            RootShell.exec(
                ctlCmd(context, "soft_reboot $autoScripts $mode $vfs $seMode $xpHide"),
                35000L
            )
        }
        return execWithKmiFallback(
            context = context,
            spec = spec,
            firstTry = runSoft(),
            onRetryPush = { alt -> pushKoFilesForKmi(context, spec.unameR, alt) {} },
            runner = runSoft
        )
    }

    fun rebootDevice(target: String): CmdResult {
        if (target !in ALLOWED_REBOOT_TARGETS) {
            return CmdResult(-1, "", "不支持的重启目标: $target")
        }
        val cmd = if (target.isEmpty()) "/system/bin/reboot" else "/system/bin/reboot $target"
        return RootShell.exec(cmd, 10000L)
    }

    fun listModules(context: Context): List<ModuleItem> {
        val p = pushCtlOnly(context)
        if (p.code != 0) return emptyList()
        val res = RootShell.exec(ctlCmd(context, "list_modules"))
        if (res.code != 0) return emptyList()
        return res.stdout.lines()
            .filter { it.isNotBlank() }
            .mapNotNull { line ->
                val parts = line.split('\t')
                if (parts.size < 14) return@mapNotNull null
                ModuleItem(
                    id = parts[0], name = parts[1], version = parts[2], author = parts[3], description = parts[4],
                    enabled = parts[5] == "1", hasZygisk = parts[6] == "1", hasWebUi = parts[7] == "1",
                    hasAction = parts[8] == "1", hasSystem = parts[9] == "1", hasSepolicy = parts[10] == "1",
                    hasScripts = parts[11] == "1", hasManagerApk = parts[12] == "1", hasServiceSh = parts[13] == "1"
                )
            }
    }

    fun toggleModule(context: Context, id: String, enable: Boolean): CmdResult {
        if (!isValidModId(id)) return CmdResult(-1, "", "非法模块 ID")
        val p = pushCtlOnly(context)
        if (p.code != 0) return p
        return RootShell.exec(ctlCmd(context, "toggle_module ${RootShell.shQuote(id)} ${if (enable) 1 else 0}"))
    }

    fun uninstallModule(context: Context, id: String): CmdResult {
        if (!isValidModId(id)) return CmdResult(-1, "", "非法模块 ID")
        val p = pushCtlOnly(context)
        if (p.code != 0) return p
        return RootShell.exec(ctlCmd(context, "uninstall_module ${RootShell.shQuote(id)}"), 30000L)
    }

    fun installManagerApk(context: Context, id: String): CmdResult {
        if (!isValidModId(id)) return CmdResult(-1, "", "非法模块 ID")
        val p = pushCtlOnly(context)
        if (p.code != 0) return p
        return RootShell.exec(ctlCmd(context, "install_manager ${RootShell.shQuote(id)}"), 60000L)
    }

    fun runAction(context: Context, id: String): CmdResult {
        if (!isValidModId(id)) return CmdResult(-1, "", "非法模块 ID")
        val p = pushCtlOnly(context)
        if (p.code != 0) return p
        return RootShell.exec(ctlCmd(context, "run_action ${RootShell.shQuote(id)}"), 60000L)
    }

    fun runModScripts(context: Context, targetId: String = "all"): CmdResult {
        val p = pushCtlOnly(context)
        if (p.code != 0) return p
        val safe = if (targetId == "all" || isValidModId(targetId)) targetId else "all"
        return RootShell.exec(ctlCmd(context, "run_mod_scripts ${RootShell.shQuote(safe)}"), 45000L)
    }

    fun readModuleSepolicy(context: Context, id: String): String {
        if (!isValidModId(id, forbidCore = false)) return "非法模块 ID"
        val p = pushCtlOnly(context)
        if (p.code != 0) return "推送控制脚本失败: ${p.stderr}"
        return RootShell.exec(ctlCmd(context, "read_sepolicy ${RootShell.shQuote(id)}"))
            .stdout.ifBlank { "(空)" }
    }

    fun readModuleSvcLog(context: Context, id: String): String {
        if (!isValidModId(id, forbidCore = false)) return "非法模块 ID"
        val p = pushCtlOnly(context)
        if (p.code != 0) return "推送控制脚本失败: ${p.stderr}"
        return RootShell.exec(ctlCmd(context, "read_svc_log ${RootShell.shQuote(id)}"))
            .stdout.ifBlank { "(暂无脚本日志)" }
    }

    private fun isElfFile(file: File): Boolean {
        if (file.length() < 4) return false
        val magic = ByteArray(4)
        val n = FileInputStream(file).use { it.read(magic) }
        return n == 4 && magic[0] == 0x7F.toByte() && magic[1] == 'E'.code.toByte() &&
            magic[2] == 'L'.code.toByte() && magic[3] == 'F'.code.toByte()
    }

    private fun openZipEntryStream(zf: ZipFile, entry: ZipArchiveEntry): InputStream {
        return if (entry.method == ZipMethod.XZ.code) {
            XZInputStream(zf.getRawInputStream(entry))
        } else {
            zf.getInputStream(entry)
        }
    }

    private fun readEntryTextBounded(zf: ZipFile, entry: ZipArchiveEntry, maxBytes: Int = 64 * 1024): String {
        val buf = ByteArray(4096)
        val out = ByteArrayOutputStream()
        openZipEntryStream(zf, entry).use { ins ->
            while (out.size() < maxBytes) {
                val n = ins.read(buf, 0, minOf(buf.size, maxBytes - out.size()))
                if (n <= 0) break
                out.write(buf, 0, n)
            }
        }
        return out.toString(Charsets.UTF_8.name())
    }

    fun cancelModuleInstall(context: Context) {
        val qPayload = RootShell.shQuote(getPayloadDir(context))
        val cmd = """
            kill_tree() {
              local _kp=${'$'}1 _ks=${'$'}2 _ck _kids
              _kids=${'$'}(awk -v p="${'$'}_kp" '/^PPid:/ && ${'$'}2==p { split(FILENAME, a, "/"); print a[3] }' /proc/[0-9]*/status 2>/dev/null)
              for _ck in ${'$'}_kids; do kill_tree "${'$'}_ck" "${'$'}_ks"; done
              kill -"${'$'}_ks" "${'$'}_kp" 2>/dev/null || true
            }
            p=${'$'}(cat $qPayload/install.pid 2>/dev/null)
            [ -n "${'$'}p" ] && { kill_tree "${'$'}p" TERM; sleep 0.2; kill_tree "${'$'}p" KILL; }
            rm -f $qPayload/install.pid
        """.trimIndent()
        RootShell.exec(cmd, 8000L)
    }

    fun installModuleZip(
        context: Context,
        uri: Uri,
        onProgress: (String) -> Unit,
        onLogLine: ((String) -> Unit)? = null,
        onProcessReady: ((Process) -> Unit)? = null
    ): InstallResult {
        val tmpZip = File(context.cacheDir, "mod_input.zip")
        val tarFile = File(context.cacheDir, "mod_install.tar")
        val tmpEntry = File(context.cacheDir, "mod_entry.bin")
        return try {
            onProgress("正在读取模块压缩包...")
            val rawIn = context.contentResolver.openInputStream(uri)
                ?: return InstallResult(CmdResult(-1, "", "无法读取所选文件"))
            rawIn.use { ins -> FileOutputStream(tmpZip).use { os -> ins.copyTo(os, 64 * 1024) } }

            var modId = ""
            var modName = ""
            var entryCount = 0

            ZipFile.builder().setFile(tmpZip).get().use { zf ->
                var propEntry: ZipArchiveEntry? = null
                var custEntry: ZipArchiveEntry? = null
                val scan = zf.entries
                while (scan.hasMoreElements()) {
                    val e = scan.nextElement()
                    if (e.isDirectory) continue
                    val norm = normalizeEntryPath(e.name)
                    if (norm == "module.prop") propEntry = e
                    else if (norm == "customize.sh") custEntry = e
                }

                if (propEntry != null) {
                    val text = readEntryTextBounded(zf, propEntry)
                    for (line in text.lines()) {
                        val trimmed = line.trim()
                        if (trimmed.startsWith("id=")) modId = trimmed.removePrefix("id=").trim()
                        if (trimmed.startsWith("name=")) modName = trimmed.removePrefix("name=").trim()
                    }
                }
                val hasCustomize = (custEntry != null)

                if (modId.isEmpty()) return InstallResult(CmdResult(-1, "", "无效模块：未在根目录找到 module.prop 或 id"))
                if (modId == "rezygisk" || modId == "zygisksu") return InstallResult(CmdResult(-1, "", "不允许覆盖内置核心 $modId"))
                if (!isValidModId(modId)) return InstallResult(CmdResult(-1, "", "非法模块 ID: $modId"))

                val label = modName.ifEmpty { modId }
                onProgress(if (hasCustomize) "正在解包并执行安装脚本 ($label)..." else "正在安装 $label ...")

                TarArchiveOutputStream(BufferedOutputStream(FileOutputStream(tarFile))).use { tos ->
                    tos.setLongFileMode(TarArchiveOutputStream.LONGFILE_POSIX)
                    tos.setBigNumberMode(TarArchiveOutputStream.BIGNUMBER_POSIX)

                    val entries = zf.entries
                    while (entries.hasMoreElements()) {
                        val e = entries.nextElement()
                        if (e.isDirectory) continue
                        val name = normalizeEntryPath(e.name)
                        if (name.isEmpty() || hasTraversalSegment(name)) continue
                        if (!hasCustomize && (name.startsWith("META-INF/") || (name.startsWith("webroot/") && name.endsWith(".sha256")))) {
                            continue
                        }

                        if (e.isUnixSymlink) {
                            val linkTarget = runCatching { zf.getUnixSymlink(e) }.getOrNull().orEmpty()
                            if (linkTarget.isNotEmpty()) {
                                val symEntry = TarArchiveEntry(name, TarConstants.LF_SYMLINK)
                                symEntry.linkName = linkTarget
                                symEntry.mode = MODE_0777
                                tos.putArchiveEntry(symEntry)
                                tos.closeArchiveEntry()
                                entryCount++
                            }
                            continue
                        }

                        openZipEntryStream(zf, e).use { ins ->
                            FileOutputStream(tmpEntry).use { fos -> ins.copyTo(fos, 64 * 1024) }
                        }
                        val isExec = name.endsWith(".sh") || name.startsWith("bin/") ||
                            (!name.endsWith(".so") && isElfFile(tmpEntry))
                        val tarEntry = TarArchiveEntry(name)
                        tarEntry.size = tmpEntry.length()
                        tarEntry.mode = if (isExec) MODE_0755 else MODE_0644
                        tos.putArchiveEntry(tarEntry)
                        FileInputStream(tmpEntry).use { it.copyTo(tos, 64 * 1024) }
                        tos.closeArchiveEntry()
                        tmpEntry.delete()
                        entryCount++
                    }
                    tos.finish()
                }
            }

            if (entryCount == 0) return InstallResult(CmdResult(-1, "", "压缩包中没有可安装文件"))
            val p = pushCtlOnly(context)
            if (p.code != 0) return InstallResult(p, modId, modName.ifEmpty { modId })
            val push = FileInputStream(tarFile).use {
                RootShell.pushStream(it, "${getPayloadDir(context)}/mod_install.tar", "0644")
            }
            if (push.code != 0) return InstallResult(push, modId, modName.ifEmpty { modId })
            val cmd = ctlCmd(context, "install_module ${RootShell.shQuote(modId)}")
            val res = if (onLogLine != null) {
                RootShell.execStreaming(cmd, 600_000L, onLogLine, onProcessReady)
            } else {
                RootShell.exec(cmd, 120000L)
            }
            InstallResult(res, modId, modName.ifEmpty { modId })
        } catch (e: Exception) {
            InstallResult(CmdResult(-1, "", e.message ?: "安装异常"))
        } finally {
            tmpZip.delete()
            tarFile.delete()
            tmpEntry.delete()
        }
    }

    fun stageModuleWebroot(context: Context, id: String): File? {
        if (!isValidModId(id, forbidCore = false)) return null
        val tmpTar = File(context.cacheDir, "webroot_$id.tar")
        return try {
            val webrootPath = RootShell.shQuote("/data/adb/modules/$id/webroot")
            val dl = RootShell.execToFile("tar -cf - -C $webrootPath .", tmpTar, 30000L)
            if (dl.code != 0 || !tmpTar.isFile || tmpTar.length() == 0L) return null

            val destDir = File(context.cacheDir, "mod_webroot/$id")
            destDir.deleteRecursively()
            destDir.mkdirs()
            val destCanonical = destDir.canonicalPath + File.separator
            var fileCount = 0

            TarArchiveInputStream(BufferedInputStream(FileInputStream(tmpTar))).use { tis ->
                while (true) {
                    val entry = tis.nextEntry ?: break
                    if (!entry.isFile || !tis.canReadEntryData(entry)) continue
                    val fullName = normalizeEntryPath(entry.name)
                    if (fullName.isEmpty() || hasTraversalSegment(fullName)) continue
                    val out = File(destDir, fullName).canonicalFile
                    if (!out.path.startsWith(destCanonical)) continue
                    out.parentFile?.mkdirs()
                    FileOutputStream(out).use { fos -> tis.copyTo(fos, 64 * 1024) }
                    fileCount++
                }
            }
            if (fileCount > 0 && File(destDir, "index.html").isFile) destDir else null
        } catch (_: Exception) {
            null
        } finally {
            tmpTar.delete()
        }
    }

    private fun parseUidSet(raw: String?): Set<Int> =
        (raw ?: "").split(',')
            .mapNotNull { it.trim().toIntOrNull() }
            .filter { it > 0 }
            .toSet()

    private fun pushSuAssets(context: Context): CmdResult {
        val p = pushCtlOnly(context)
        if (p.code != 0) return p
        val ko = pushMatchedKos(context) {}
        if (ko.code != 0) return ko
        for (bin in listOf("bin/rs_su", "bin/rs_sud")) {
            val res = try {
                context.assets.open(bin).use {
                    RootShell.pushStream(it, "${getPayloadDir(context)}/$bin", "0755")
                }
            } catch (e: Exception) {
                return CmdResult(-1, "", "APK 缺少内置资源: $bin (${e.message})")
            }
            if (res.code != 0) return res
        }
        return CmdResult(0, "OK", "")
    }

    fun fetchSuStatus(context: Context): SuMgrStatus {
        val p = pushCtlOnly(context)
        if (p.code != 0) return SuMgrStatus()
        val res = RootShell.exec(ctlCmd(context, "su_status"))
        if (res.code != 0) return SuMgrStatus()
        val map = mutableMapOf<String, String>()
        for (line in res.stdout.lines()) {
            val idx = line.indexOf('=')
            if (idx > 0) map[line.substring(0, idx)] = line.substring(idx + 1).trim()
        }
        return SuMgrStatus(
            daemonPid = map["SU_DAEMON_PID"] ?: "",
            kernelReady = map["SU_KERNEL_READY"] == "1",
            allowUids = parseUidSet(map["SU_ALLOW_UIDS"]),
            kernelUids = parseUidSet(map["SU_KERNEL_UIDS"])
        )
    }

    fun setSuAllowedUids(context: Context, uids: Set<Int>): CmdResult {
        val clean = uids.filter { it > 0 }.sorted()
        val csv = clean.joinToString(",")
        val seMode = getSeMode(context)
        val runSet = {
            RootShell.exec(
                ctlCmd(context, "su_set_uids ${RootShell.shQuote(csv)} $seMode"),
                25000L
            )
        }
        if (clean.isEmpty()) {
            val p = pushCtlOnly(context)
            if (p.code != 0) return p
            return runSet()
        }
        val (spec, err) = resolveKernelSpec(context)
        if (spec == null) return err ?: CmdResult(-1, "", "内核识别失败")
        val p = pushCtlOnly(context)
        if (p.code != 0) return p
        val ko = pushKoFilesForKmi(context, spec.unameR, spec.candidates.first()) {}
        if (ko.code != 0) return ko
        for (bin in listOf("bin/rs_su", "bin/rs_sud")) {
            val res = try {
                context.assets.open(bin).use {
                    RootShell.pushStream(it, "${getPayloadDir(context)}/$bin", "0755")
                }
            } catch (e: Exception) {
                return CmdResult(-1, "", "APK 缺少内置资源: $bin (${e.message})")
            }
            if (res.code != 0) return res
        }
        return execWithKmiFallback(
            context = context,
            spec = spec,
            firstTry = runSet(),
            onRetryPush = { alt -> pushKoFilesForKmi(context, spec.unameR, alt) {} },
            runner = runSet
        )
    }

    fun listInstalledAppsForSu(
        context: Context,
        allowedUids: Set<Int>,
        includeSystem: Boolean
    ): List<SuAppItem> {
        val pm = context.packageManager
        val selfPkg = context.packageName
        return runCatching {
            pm.getInstalledApplications(0)
                .asSequence()
                .filter { it.packageName != selfPkg && it.uid > 0 }
                .map { ai ->
                    val isSys = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                    SuAppItem(
                        packageName = ai.packageName,
                        label = runCatching { ai.loadLabel(pm).toString() }.getOrDefault(ai.packageName),
                        uid = ai.uid,
                        isSystem = isSys,
                        allowed = ai.uid in allowedUids
                    )
                }
                .filter { includeSystem || !it.isSystem || it.allowed }
                .sortedWith(compareByDescending<SuAppItem> { it.allowed }.thenBy { it.label.lowercase() })
                .toList()
        }.getOrDefault(emptyList())
    }

    fun stopCore(context: Context): CmdResult {
        val p = pushCtlOnly(context)
        if (p.code != 0) return p
        return RootShell.exec(ctlCmd(context, "stop"), 30000L)
    }

    fun applyExtraFlags(
        context: Context,
        hideZw: Boolean,
        hideUids: Boolean,
        spoofStat: Boolean,
        hideMounts: Boolean
    ): CmdResult {
        setHideZw(context, hideZw)
        setHideUids(context, hideUids)
        setSpoofStat(context, spoofStat)
        setHideMounts(context, hideMounts)
        val p = pushCtlOnly(context)
        if (p.code != 0) return p
        return RootShell.exec(
            ctlCmd(context, "sync_extra_flags ${if (hideZw) 1 else 0} ${if (hideUids) 1 else 0} ${if (spoofStat) 1 else 0} ${if (hideMounts) 1 else 0}"),
            15000L
        )
    }

    fun setTraceLogRemote(context: Context, enabled: Boolean): CmdResult {
        setTraceLogEnabled(context, enabled)
        val p = pushCtlOnly(context)
        if (p.code != 0) return p
        return RootShell.exec(ctlCmd(context, "set_trace_enabled ${if (enabled) 1 else 0}"), 10000L)
    }

    fun clearLogs(context: Context): CmdResult {
        clearAppTrace(context)
        val p = pushCtlOnly(context)
        if (p.code != 0) return p
        return RootShell.exec(ctlCmd(context, "clear_logs"), 10000L)
    }

    fun fetchLogs(context: Context): String {
        val appTail = readAppTraceTail(context, 25)
        if (RootShell.activeSuPath == null) {
            return "=== App 本地黑匣子 (未连接 SU) ===\n$appTail"
        }
        val p = pushCtlOnly(context)
        if (p.code != 0) return "=== App 本地黑匣子 ===\n$appTail\n\n推送控制脚本失败: ${p.stderr}"
        val res = RootShell.exec(ctlCmd(context, "logs"))
        val body = (res.stdout + if (res.stderr.isNotBlank()) "\n[stderr]\n${res.stderr}" else "").trim()
        return "$body\n\n=== App 本地黑匣子 (末 25 行) ===\n$appTail"
    }

    fun exportDiagReport(context: Context): DiagExportResult {
        return runCatching {
            val appVer = runCatching {
                context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: ""
            }.getOrDefault("")
            val ts = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
            val model = (Build.MODEL ?: "device").replace(Regex("[^A-Za-z0-9._-]"), "_")
            val fileName = "ModulesToolbox_diag_${model}_${ts}.md"
            val appHeader = buildString {
                appendLine("# App 侧状态")
                appendLine("- 应用版本: $appVer (Android ${Build.VERSION.RELEASE} / SDK ${Build.VERSION.SDK_INT})")
                appendLine("- 开关: core=${getCoreMode(context)} vfs=${getVfsMode(context)} se=${getSeMode(context)} xp_hide=${getXpHide(context)} hide_zw=${getHideZw(context)} hide_uids=${getHideUids(context)} spoof_stat=${getSpoofStat(context)} hide_mounts=${getHideMounts(context)} auto_scripts=${getAutoModScripts(context)} trace=${getTraceLogEnabled(context)} skip_nya=${getSkipNya(context)} skip_se=${getSkipSepolicy(context)} skip_vfs=${getSkipVfs(context)}")
                appendLine("- SU 路径: ${RootShell.activeSuPath ?: "(none)"}")
                appendLine()
                appendLine("## App 本地黑匣子 (rs_trace.log)")
                appendLine("```text")
                appendLine(readAppTraceTail(context, 80))
                appendLine("```")
                appendLine()
            }
            val rootPart = if (RootShell.activeSuPath != null) {
                val p = pushCtlOnly(context)
                if (p.code == 0) {
                    val r = RootShell.exec(ctlCmd(context, "diag_report"), 30000L)
                    (r.stdout + if (r.stderr.isNotBlank()) "\n[stderr]\n${r.stderr}" else "").trim()
                } else {
                    "推送控制脚本失败: ${p.stderr}"
                }
            } else {
                "(未连接 SU，仅导出 App 侧本地黑匣子)"
            }
            val fullText = if (rootPart.startsWith("# Modules Toolbox")) {
                "$rootPart\n\n$appHeader"
            } else {
                "$appHeader\n$rootPart"
            }
            val bytes = fullText.toByteArray(Charsets.UTF_8)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val cv = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, fileName)
                    put(MediaStore.Downloads.MIME_TYPE, "text/markdown")
                    put(MediaStore.Downloads.RELATIVE_PATH, "Download")
                }
                val uri = context.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv)
                    ?: return@runCatching DiagExportResult(false, error = "创建 Download 文件失败")
                context.contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
                    ?: return@runCatching DiagExportResult(false, error = "写入 Download 文件失败")
                DiagExportResult(true, "/sdcard/Download/$fileName", uri)
            } else {
                val dst = "/sdcard/Download/$fileName"
                val pr = RootShell.pushStream(ByteArrayInputStream(bytes), dst, "0644")
                if (pr.code == 0) {
                    DiagExportResult(true, dst, null)
                } else {
                    DiagExportResult(false, error = pr.stderr.ifBlank { "写入失败" })
                }
            }
        }.getOrElse { DiagExportResult(false, error = it.message ?: "导出异常") }
    }
}
