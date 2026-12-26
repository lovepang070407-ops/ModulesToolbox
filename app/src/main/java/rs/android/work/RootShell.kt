package rs.android.work

import android.content.Context
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.util.concurrent.TimeUnit

data class CmdResult(
    val code: Int,
    val stdout: String,
    val stderr: String,
    val timedOut: Boolean = false
)

enum class SuProbeState { OK, TIMEOUT, DENIED }

data class SuProbeResult(
    val state: SuProbeState,
    val suPath: String? = null,
    val detail: String = ""
)

object RootShell {
    private const val PREF_NAME = "rs_prefs"
    private const val KEY_MANUAL_SU = "manual_su_path"
    private const val ENV_PREFIX =
        "unset LD_PRELOAD LD_LIBRARY_PATH; export PATH=/system/bin:/system/xbin:/vendor/bin:\$PATH; "
    private val MODE_REGEX = Regex("^[0-7]{3,4}$")

    val AUTO_CANDIDATES = listOf(
        "su",
        "/system/bin/su",
        "/system/xbin/su",
        "/vendor/bin/su",
        "/product/bin/su",
        "/sbin/su"
    )

    @Volatile
    var activeSuPath: String? = null

    fun shQuote(s: String): String = "'" + s.replace("'", "'\"'\"'") + "'"

    private fun readStreamBounded(stream: InputStream, maxBytes: Int = 16 * 1024): String {
        val bos = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        runCatching {
            stream.use { ins ->
                while (true) {
                    val n = ins.read(buf)
                    if (n <= 0) break
                    val remain = maxBytes - bos.size()
                    if (remain > 0) {
                        bos.write(buf, 0, minOf(n, remain))
                    }
                }
            }
        }
        return bos.toString(Charsets.UTF_8.name())
    }

    fun getSavedManualSu(context: Context): String {
        return context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            .getString(KEY_MANUAL_SU, "") ?: ""
    }

    fun saveManualSu(context: Context, path: String) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            .edit().putString(KEY_MANUAL_SU, path.trim()).apply()
    }

    fun clearSavedManualSu(context: Context) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            .edit().remove(KEY_MANUAL_SU).apply()
    }

    fun probeSuPath(suPath: String, timeoutMs: Long = 8000L): SuProbeResult {
        val clean = suPath.trim()
        if (clean.isEmpty()) return SuProbeResult(SuProbeState.DENIED, null, "路径为空")
        val res = execRaw(clean, "id", timeoutMs)
        return when {
            res.timedOut -> SuProbeResult(SuProbeState.TIMEOUT, clean, "执行超时 (${timeoutMs / 1000}s)")
            res.code == 0 && res.stdout.contains("uid=0") -> {
                activeSuPath = clean
                SuProbeResult(SuProbeState.OK, clean, res.stdout.trim())
            }
            else -> SuProbeResult(
                SuProbeState.DENIED,
                clean,
                (res.stderr.ifBlank { res.stdout }).ifBlank { "exit=${res.code}" }.trim()
            )
        }
    }

    fun autoProbe(context: Context, timeoutMs: Long = 8000L): SuProbeResult {
        val saved = getSavedManualSu(context)
        if (saved.isNotEmpty()) {
            val r = probeSuPath(saved, timeoutMs)
            if (r.state == SuProbeState.OK || r.state == SuProbeState.TIMEOUT) return r
        }

        var hadTimeout = false
        var lastErr = "未找到可用的 su"
        for (cand in AUTO_CANDIDATES) {
            val r = probeSuPath(cand, timeoutMs)
            if (r.state == SuProbeState.OK) return r
            if (r.state == SuProbeState.TIMEOUT) {
                hadTimeout = true
                lastErr = "$cand: ${r.detail}"
                break
            } else {
                lastErr = "$cand: ${r.detail}"
            }
        }
        return SuProbeResult(
            if (hadTimeout) SuProbeState.TIMEOUT else SuProbeState.DENIED,
            null,
            lastErr
        )
    }

    fun exec(cmd: String, timeoutMs: Long = 20000L): CmdResult {
        val su = activeSuPath ?: return CmdResult(-1, "", "未获取 su 权限")
        return execRaw(su, "$ENV_PREFIX$cmd", timeoutMs)
    }

    fun execBytes(cmd: String, timeoutMs: Long = 25000L): Pair<Int, ByteArray> {
        val su = activeSuPath ?: return -1 to ByteArray(0)
        return try {
            val p = ProcessBuilder(su, "-c", "$ENV_PREFIX$cmd").start()
            val bos = ByteArrayOutputStream()
            val tOut = Thread { runCatching { p.inputStream.use { it.copyTo(bos) } } }
            val tErr = Thread { readStreamBounded(p.errorStream, 4096) }
            tOut.start()
            tErr.start()
            val finished = p.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            if (!finished) {
                p.destroyForcibly()
                tOut.join(500)
                tErr.join(500)
                return -2 to ByteArray(0)
            }
            tOut.join(2000)
            tErr.join(2000)
            p.exitValue() to bos.toByteArray()
        } catch (_: Exception) {
            -1 to ByteArray(0)
        }
    }

    fun execToFile(cmd: String, outFile: File, timeoutMs: Long = 30000L): CmdResult {
        val su = activeSuPath ?: return CmdResult(-1, "", "未获取 su 权限")
        return try {
            outFile.parentFile?.mkdirs()
            val p = ProcessBuilder(su, "-c", "$ENV_PREFIX$cmd").start()
            var ioErr: Throwable? = null
            var errText = ""
            val tOut = Thread {
                runCatching {
                    p.inputStream.use { ins ->
                        FileOutputStream(outFile).use { fos -> ins.copyTo(fos, 64 * 1024) }
                    }
                }.onFailure { ioErr = it }
            }
            val tErr = Thread { errText = readStreamBounded(p.errorStream) }
            tOut.start()
            tErr.start()

            val finished = p.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            if (!finished) {
                p.destroyForcibly()
                tOut.join(500)
                tErr.join(500)
                return CmdResult(-2, "", "timeout", timedOut = true)
            }
            tOut.join(5000)
            tErr.join(2000)
            val err = errText.ifBlank { ioErr?.message ?: "" }
            CmdResult(p.exitValue(), "", err)
        } catch (e: Exception) {
            CmdResult(-1, "", e.message ?: "execToFile exception")
        }
    }

    fun execRaw(suPath: String, cmd: String, timeoutMs: Long): CmdResult {
        return try {
            val p = ProcessBuilder(suPath, "-c", cmd).start()
            val outBuf = StringBuilder()
            val errBuf = StringBuilder()
            val tOut = Thread {
                runCatching { p.inputStream.bufferedReader().use { outBuf.append(it.readText()) } }
            }
            val tErr = Thread {
                runCatching { p.errorStream.bufferedReader().use { errBuf.append(it.readText()) } }
            }
            tOut.start()
            tErr.start()

            val finished = p.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            if (!finished) {
                p.destroyForcibly()
                tOut.join(500)
                tErr.join(500)
                return CmdResult(-2, outBuf.toString(), "timeout", timedOut = true)
            }
            tOut.join(2000)
            tErr.join(2000)
            CmdResult(p.exitValue(), outBuf.toString(), errBuf.toString())
        } catch (e: Exception) {
            CmdResult(-1, "", e.message ?: "exec exception")
        }
    }

    fun pushStream(
        input: InputStream,
        remotePath: String,
        mode: String = "0644",
        atomic: Boolean = true
    ): CmdResult {
        val su = activeSuPath ?: return CmdResult(-1, "", "未获取 su 权限")
        val safeMode = if (MODE_REGEX.matches(mode)) mode else "0644"
        val parent = remotePath.substringBeforeLast('/', "")
        val qDst = shQuote(remotePath)
        val mkPart = if (parent.isNotEmpty()) "mkdir -p ${shQuote(parent)} && " else ""
        val cmd = if (atomic) {
            val qTmp = shQuote("$remotePath.rs_new")
            "$ENV_PREFIX(${mkPart}rm -f $qTmp && cat > $qTmp && chmod $safeMode $qTmp && mv -f $qTmp $qDst) || { rc=\$?; rm -f $qTmp; exit \$rc; }"
        } else {
            "$ENV_PREFIX${mkPart}cat > $qDst && chmod $safeMode $qDst"
        }

        return try {
            val p = ProcessBuilder(su, "-c", cmd).start()
            var outText = ""
            var errText = ""
            var writeErr: Throwable? = null
            val tOut = Thread { outText = readStreamBounded(p.inputStream) }
            val tErr = Thread { errText = readStreamBounded(p.errorStream) }
            tOut.start()
            tErr.start()

            try {
                p.outputStream.use { os ->
                    input.copyTo(os, 64 * 1024)
                    os.flush()
                }
            } catch (e: Throwable) {
                writeErr = e
            }

            val finished = p.waitFor(60000L, TimeUnit.MILLISECONDS)
            if (!finished) {
                p.destroyForcibly()
                tOut.join(500)
                tErr.join(500)
                return CmdResult(-2, outText, errText.ifBlank { "timeout" }, timedOut = true)
            }
            tOut.join(2000)
            tErr.join(2000)
            val rc = p.exitValue()
            val finalErr = if (errText.isNotBlank()) errText else if (rc != 0) writeErr?.message ?: "" else ""
            CmdResult(rc, outText, finalErr)
        } catch (e: Exception) {
            CmdResult(-1, "", e.message ?: "push exception")
        }
    }

    fun execStreaming(
        cmd: String,
        timeoutMs: Long = 600_000L,
        onLine: (String) -> Unit,
        onProcessReady: ((Process) -> Unit)? = null
    ): CmdResult {
        val su = activeSuPath ?: return CmdResult(-1, "", "未获取 su 权限")
        return try {
            val p = ProcessBuilder(su, "-c", "$ENV_PREFIX$cmd")
                .redirectErrorStream(true)
                .start()
            onProcessReady?.invoke(p)
            val outBuf = StringBuilder()
            val tOut = Thread {
                runCatching {
                    p.inputStream.bufferedReader().use { br ->
                        while (true) {
                            val line = br.readLine() ?: break
                            if (outBuf.length < 256 * 1024) {
                                if (outBuf.isNotEmpty()) outBuf.append('\n')
                                outBuf.append(line)
                            }
                            onLine(line)
                        }
                    }
                }
            }
            tOut.start()
            val finished = p.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            if (!finished) {
                p.destroyForcibly()
                tOut.join(1000)
                return CmdResult(-2, outBuf.toString(), "timeout", timedOut = true)
            }
            tOut.join(5000)
            CmdResult(p.exitValue(), outBuf.toString(), "")
        } catch (e: Exception) {
            CmdResult(-1, "", e.message ?: "execStreaming exception")
        }
    }
}