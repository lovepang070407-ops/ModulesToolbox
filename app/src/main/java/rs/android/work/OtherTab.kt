package rs.android.work

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.util.Locale

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun OtherTab(
    seMode: String,
    xpHide: Boolean,
    hideZw: Boolean,
    hideUids: Boolean,
    spoofStat: Boolean,
    hideMounts: Boolean,
    vfsLoaded: Boolean,
    seModeActive: String,
    vfsStats: String,
    ovlCount: Int,
    settingsDirty: Boolean,
    onSoftReboot: () -> Unit,
    onChangeSeMode: (String) -> Unit,
    onToggleXpHide: (Boolean) -> Unit,
    onToggleHideZw: (Boolean) -> Unit,
    onToggleHideUids: (Boolean) -> Unit,
    onToggleSpoofStat: (Boolean) -> Unit,
    onToggleHideMounts: (Boolean) -> Unit
) {
    val isZh = remember { Locale.getDefault().language == "zh" }

    if (settingsDirty) {
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(containerColor = Color(0xFF3E3018))
        ) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(stringResource(R.string.banner_settings_dirty), color = Color(0xFFFFD54F), style = MaterialTheme.typography.bodySmall)
                TextButton(onClick = onSoftReboot) {
                    Text(stringResource(R.string.btn_soft_reboot_now), color = Color(0xFFFFD54F), fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }

    Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(
                if (isZh) "隐身与内核接管（软重启生效）" else "Kernel & Framework Stealth (Soft Reboot)",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold
            )

            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(stringResource(R.string.settings_se_mode_title), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                val seUnsupported = vfsLoaded && !settingsDirty && seMode != "none" && seModeActive == "off"
                if (seUnsupported) {
                    Text(
                        stringResource(R.string.settings_se_unsupported),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }
                val blSelected = !seUnsupported && (if (vfsLoaded && !settingsDirty) seModeActive == "bl_fast" else seMode == "bl_fast")
                val kpSelected = !seUnsupported && (if (vfsLoaded && !settingsDirty) seModeActive == "kprobe" else seMode == "kprobe")
                val noneSelected = if (vfsLoaded && !settingsDirty && seMode == "none") seModeActive == "off" else seMode == "none"

                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = blSelected,
                        onClick = { onChangeSeMode("bl_fast") },
                        label = { Text("bl_fast") }
                    )
                    FilterChip(
                        selected = kpSelected,
                        onClick = { onChangeSeMode("kprobe") },
                        label = { Text("kprobe") }
                    )
                    FilterChip(
                        selected = noneSelected,
                        onClick = { onChangeSeMode("none") },
                        label = { Text("none") }
                    )
                }
                Text(
                    if (isZh) "bl_fast：6.1+ 零陷阱内联接管；kprobe：5.10/5.15 兼容模式；none：关闭 SELinux 隐藏"
                    else "bl_fast: 6.1+ zero-trap inline; kprobe: 5.10/5.15 fallback; none: disable SELinux hiding",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f)
                )
            }

            HorizontalDivider()

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                    Text(stringResource(R.string.settings_xp_hide_title), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                    Text(stringResource(R.string.settings_xp_hide_desc), style = MaterialTheme.typography.bodySmall)
                }
                Switch(checked = xpHide, onCheckedChange = onToggleXpHide)
            }
        }
    }

    Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(
                if (isZh) "内核实时防护与伪造（即时生效）" else "Live Kernel Guards & Spoofing",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                    Text(
                        if (isZh) "零宽字符路径拦截 (hide_zw)" else "Zero-width Path Guard (hide_zw)",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium
                    )
                    Text(
                        if (isZh) "拦截应用通过零宽/不可见字符绕过 Android/data 与 obb 限制"
                        else "Block zero-width Unicode tricks bypassing Android/data & obb restrictions",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                Switch(checked = hideZw, onCheckedChange = onToggleHideZw)
            }

            HorizontalDivider()

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                    Text(
                        if (isZh) "UID 探测隐藏 (hide_uids)" else "UID Priority Hiding (hide_uids)",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium
                    )
                    Text(
                        if (isZh) "屏蔽对工具箱与已授权 SU 应用 UID 的 getpriority / ioprio_get 探测"
                        else "Return ESRCH on cross-UID priority probes for toolbox & SU-allowed apps",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                Switch(checked = hideUids, onCheckedChange = onToggleHideUids)
            }

            HorizontalDivider()

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                    Text(
                        if (isZh) "VFS 属性伪造 (spoof_stat)" else "VFS Stat Spoofing (spoof_stat)",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium
                    )
                    Text(
                        if (isZh) "伪造 VFS/OFS 的 dev/ino/uid/gid/时间戳，并还原 /proc/*/fd 路径与 statfs 分区特征"
                        else "Spoof stat/fstat/statx dev/ino/uid/gid/timestamps for VFS & OFS files (OFS new files inherit parent)",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                Switch(checked = spoofStat, onCheckedChange = onToggleSpoofStat)
            }

            HorizontalDivider()

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                    Text(
                        if (isZh) "模块挂载隐身 (hide_mounts)" else "Module Mount Hiding (hide_mounts)",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium
                    )
                    Text(
                        if (isZh) "对普通应用隐藏模块触发的 OverlayFS 与 /data/adb/modules 挂载行（不影响系统原生挂载）"
                        else "Hide module OverlayFS & /data/adb/modules lines from apps (keeps ROM overlays intact)",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                Switch(checked = hideMounts, onCheckedChange = onToggleHideMounts)
            }
        }
    }

    if (vfsStats.isNotEmpty() || ovlCount > 0) {
        val smap = vfsStats.split(' ')
            .mapNotNull { kv ->
                val idx = kv.indexOf('=')
                if (idx > 0) kv.substring(0, idx) to kv.substring(idx + 1) else null
            }.toMap()

        Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    if (isZh) "rs_vfs 运行时统计" else "rs_vfs Runtime Stats",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold
                )
                if (smap.isNotEmpty()) {
                    Text(
                        "se_mode=${smap["mode"] ?: "-"} · xattr=${smap["xattr"] ?: "0"} · swa_rules=${smap["swa_rules"] ?: "0"} · ovl=$ovlCount\n" +
                            "vfs_rules=${smap["rules"] ?: "0"} (open=${smap["open_rules"] ?: "0"}) · kstat_rules=${smap["kstat_rules"] ?: "0"} · rm_dirs=${smap["rm_dirs"] ?: "0"}\n" +
                            "hits: open=${smap["open"] ?: "0"} lookup=${smap["lookup"] ?: "0"} exec=${smap["exec"] ?: "0"} su=${smap["su"] ?: "0"}\n" +
                            "stealth: se=${smap["se"] ?: "0"} swa=${smap["swa"] ?: "0"} zw=${smap["zw_hits"] ?: "0"} huid=${smap["huid"] ?: "0"} stat=${smap["kstat"] ?: "0"} mnt=${smap["mnt"] ?: "0"}",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        lineHeight = 16.sp,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.85f)
                    )
                } else {
                    Text(
                        "ovl=$ovlCount",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp
                    )
                }
            }
        }
    }
}
