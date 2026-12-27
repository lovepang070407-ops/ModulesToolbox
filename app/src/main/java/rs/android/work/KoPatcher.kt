package rs.android.work

import android.content.Context
import android.os.Build

object KoPatcher {
    fun selectKmiCandidates(
        unameR: String,
        procVersion: String = "",
        vendorApiLevel: Int = 0,
        sdkInt: Int = Build.VERSION.SDK_INT
    ): List<String> {
        val u = unameR.trim().lowercase()
        val pv = procVersion.trim().lowercase()
        val hintSdk = if (vendorApiLevel in 26..40) vendorApiLevel else sdkInt
        return when {
            u.startsWith("5.10.") -> when {
                "android12" in u || "android12" in pv -> listOf("android12-5.10")
                "android13" in u || "android13" in pv -> listOf("android13-5.10")
                hintSdk >= 33 -> listOf("android13-5.10", "android12-5.10")
                else -> listOf("android12-5.10", "android13-5.10")
            }
            u.startsWith("5.15.") -> when {
                "android13" in u || "android13" in pv -> listOf("android13-5.15")
                "android14" in u || "android14" in pv -> listOf("android14-5.15")
                hintSdk >= 34 -> listOf("android14-5.15", "android13-5.15")
                else -> listOf("android13-5.15", "android14-5.15")
            }
            u.startsWith("6.1.") -> listOf("android14-6.1")
            u.startsWith("6.6.") -> listOf("android15-6.6")
            u.startsWith("6.12.") -> listOf("android16-6.12")
            u.startsWith("6.18.") -> listOf("android17-6.18")
            else -> emptyList()
        }
    }

    fun selectKmi(unameR: String, sdkInt: Int = Build.VERSION.SDK_INT): String? =
        selectKmiCandidates(unameR, sdkInt = sdkInt).firstOrNull()

    fun loadAndPatchKo(context: Context, kmi: String, fileName: String, targetUnameR: String): ByteArray {
        val raw = context.assets.open("ko/$kmi/$fileName").use { it.readBytes() }
        val target = targetUnameR.trim()
        if (target.isEmpty()) return raw

        val needle = "vermagic=".toByteArray(Charsets.US_ASCII)
        var pos = -1
        var end = -1
        var orig = ""

        var i = 0
        while (i <= raw.size - needle.size) {
            if (i == 0 || raw[i - 1] == 0.toByte()) {
                var match = true
                for (j in needle.indices) {
                    if (raw[i + j] != needle[j]) {
                        match = false
                        break
                    }
                }
                if (match) {
                    var e = i
                    while (e < raw.size && raw[e] != 0.toByte()) e++
                    val candidate = String(raw, i, e - i, Charsets.US_ASCII)
                    if ("mod_unload" in candidate || "aarch64" in candidate || "preempt" in candidate) {
                        pos = i
                        end = e
                        orig = candidate
                        break
                    }
                }
            }
            i++
        }
        if (pos < 0) {
            throw IllegalStateException("$fileName 中未找到有效的 vermagic 槽位")
        }

        val spaceIdx = orig.indexOf(' ')
        val suffix = if (spaceIdx > 0) orig.substring(spaceIdx) else ""
        val replacement = "vermagic=$target$suffix".toByteArray(Charsets.US_ASCII)

        val slotLen = end - pos
        if (replacement.size > slotLen) {
            throw IllegalStateException(
                "$fileName vermagic 槽位不足 (${replacement.size} > $slotLen)，请使用 64 字节填充重编 .ko"
            )
        }

        System.arraycopy(replacement, 0, raw, pos, replacement.size)
        for (k in (pos + replacement.size) until end) {
            raw[k] = 0.toByte()
        }
        return raw
    }
}