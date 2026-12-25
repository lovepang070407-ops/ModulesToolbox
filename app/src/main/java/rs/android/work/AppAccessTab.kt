package rs.android.work

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@Composable
fun AppAccessTab(
    suOk: Boolean,
    isBusy: Boolean,
    status: SuMgrStatus,
    apps: List<SuAppItem>,
    searchQuery: String,
    showSystem: Boolean,
    onSearchChange: (String) -> Unit,
    onToggleShowSystem: (Boolean) -> Unit,
    onToggleApp: (SuAppItem, Boolean) -> Unit,
    onRefresh: () -> Unit
) {
    if (!suOk) {
        Text(stringResource(R.string.su_mgr_need_su), style = MaterialTheme.typography.bodyMedium)
        return
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(
            containerColor = if (status.allowUids.isNotEmpty() && status.daemonPid.isNotEmpty()) {
                Color(0xFF1B3A2B)
            } else {
                MaterialTheme.colorScheme.surfaceVariant
            }
        )
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    stringResource(R.string.su_mgr_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f)
                )
                IconButton(enabled = !isBusy, onClick = onRefresh) {
                    Icon(Icons.Rounded.Refresh, contentDescription = stringResource(R.string.refresh))
                }
            }
            Text(
                stringResource(R.string.su_mgr_desc),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.8f)
            )
            val daemonText = if (status.daemonPid.isNotEmpty()) {
                stringResource(R.string.su_mgr_daemon, status.daemonPid)
            } else {
                stringResource(R.string.su_mgr_standby)
            }
            val kernelText = when {
                status.allowUids.isEmpty() -> stringResource(R.string.su_mgr_kernel_idle)
                status.kernelReady -> stringResource(R.string.su_mgr_kernel_ok, status.kernelUids.size)
                else -> stringResource(R.string.su_mgr_kernel_missing)
            }
            Text(
                "$daemonText · ${stringResource(R.string.su_mgr_count, status.allowUids.size)}",
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace
            )
            Text(
                kernelText,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = if (status.kernelReady || status.allowUids.isEmpty()) Color(0xFFA5D6A7) else Color(0xFFFFCC80)
            )
        }
    }

    OutlinedTextField(
        value = searchQuery,
        onValueChange = onSearchChange,
        singleLine = true,
        leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
        trailingIcon = {
            if (searchQuery.isNotEmpty()) {
                IconButton(onClick = { onSearchChange("") }) {
                    Icon(Icons.Rounded.Clear, contentDescription = null)
                }
            }
        },
        placeholder = { Text(stringResource(R.string.su_mgr_search)) },
        modifier = Modifier.fillMaxWidth()
    )

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        FilterChip(
            selected = showSystem,
            onClick = { onToggleShowSystem(!showSystem) },
            label = { Text(stringResource(R.string.su_mgr_show_sys)) }
        )
        Text(
            stringResource(R.string.su_mgr_count, status.allowUids.size),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f)
        )
    }

    val q = searchQuery.trim().lowercase()
    val filtered = if (q.isEmpty()) apps else apps.filter {
        it.label.lowercase().contains(q) || it.packageName.lowercase().contains(q) || it.uid.toString().contains(q)
    }

    if (filtered.isEmpty()) {
        Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
            Text(
                stringResource(R.string.su_mgr_empty),
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(16.dp)
            )
        }
    } else {
        Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
            Column(modifier = Modifier.fillMaxWidth()) {
                filtered.forEachIndexed { idx, app ->
                    if (idx > 0) HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.08f))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Text(
                                    app.label,
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.Medium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                if (app.isSystem) {
                                    Surface(
                                        color = Color(0xFF3A3D45),
                                        shape = RoundedCornerShape(4.dp)
                                    ) {
                                        Text(
                                            stringResource(R.string.su_mgr_sys_tag),
                                            color = Color(0xFFB0B5BF),
                                            fontSize = 10.sp,
                                            modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp)
                                        )
                                    }
                                }
                            }
                            Text(
                                "${app.packageName} · ${stringResource(R.string.su_mgr_uid_label, app.uid)}",
                                style = MaterialTheme.typography.bodySmall,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f)
                            )
                        }
                        Switch(
                            checked = app.allowed,
                            enabled = !isBusy,
                            onCheckedChange = { onToggleApp(app, it) }
                        )
                    }
                }
            }
        }
    }
}
