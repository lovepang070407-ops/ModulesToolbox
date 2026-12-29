package rs.android.work

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

private val KsuDarkScheme = darkColorScheme(
    primary = Color(0xFF90CAF9),
    onPrimary = Color(0xFF003258),
    primaryContainer = Color(0xFF1E3A5F),
    onPrimaryContainer = Color(0xFFD1E4FF),
    secondary = Color(0xFFA5D6A7),
    background = Color(0xFF101216),
    surface = Color(0xFF181B20),
    surfaceVariant = Color(0xFF22262E),
    onBackground = Color(0xFFE6E8EC),
    onSurface = Color(0xFFE6E8EC)
)

private data class WebUiTarget(
    val title: String,
    val moduleId: String,
    val localDir: File
)

private data class InstallUiState(
    val lines: MutableList<String>,
    val running: Boolean,
    val success: Boolean?,
    val cancelled: Boolean,
    val modName: String = "",
    val onCancel: () -> Unit
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            MaterialTheme(colorScheme = KsuDarkScheme) {
                Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    ModulesToolboxApp()
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ModulesToolboxApp() {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()

    var currentTab by remember { mutableIntStateOf(0) }
    var busyText by remember { mutableStateOf<String?>(null) }
    var isRefreshing by remember { mutableStateOf(false) }
    val isBusy = busyText != null

    var suOk by remember { mutableStateOf(false) }
    var suPath by remember { mutableStateOf("") }
    var suMessage by remember { mutableStateOf(context.getString(R.string.su_probing)) }
    var showManualSuDialog by remember { mutableStateOf(false) }
    var manualSuInput by remember { mutableStateOf(RootShell.getSavedManualSu(context).ifEmpty { "/system/bin/su" }) }
    var manualSuReason by remember { mutableStateOf("") }

    var rzStatus by remember { mutableStateOf<RzStatus?>(null) }
    var statusError by remember { mutableStateOf("") }
    var modules by remember { mutableStateOf<List<ModuleItem>>(emptyList()) }
    var pendingReboot by remember { mutableStateOf(false) }
    var settingsDirty by remember { mutableStateOf(false) }
    var logsText by remember { mutableStateOf("") }
    var autoModScripts by remember { mutableStateOf(RzManager.getAutoModScripts(context)) }
    var coreMode by remember { mutableStateOf(RzManager.getCoreMode(context)) }
    var vfsMode by remember { mutableStateOf(RzManager.getVfsMode(context)) }
    var seMode by remember { mutableStateOf(RzManager.getSeMode(context)) }
    var xpHide by remember { mutableStateOf(RzManager.getXpHide(context)) }
    var hideZw by remember { mutableStateOf(RzManager.getHideZw(context)) }
    var hideUids by remember { mutableStateOf(RzManager.getHideUids(context)) }
    var spoofStat by remember { mutableStateOf(RzManager.getSpoofStat(context)) }
    var hideMounts by remember { mutableStateOf(RzManager.getHideMounts(context)) }
    var traceLogEnabled by remember { mutableStateOf(RzManager.getTraceLogEnabled(context)) }
    var skipNya by remember { mutableStateOf(RzManager.getSkipNya(context)) }
    var skipSepolicy by remember { mutableStateOf(RzManager.getSkipSepolicy(context)) }
    var skipVfs by remember { mutableStateOf(RzManager.getSkipVfs(context)) }
    var exportDialog by remember { mutableStateOf<Pair<String, Uri?>?>(null) }

    var showSoftRebootConfirm by remember { mutableStateOf(false) }
    var showStopConfirm by remember { mutableStateOf(false) }
    var showPowerMenu by remember { mutableStateOf(false) }
    var showTerminal by remember { mutableStateOf(false) }
    var rebootConfirm by remember { mutableStateOf<Pair<String, String>?>(null) }
    var webUiTarget by remember { mutableStateOf<WebUiTarget?>(null) }
    var installUi by remember { mutableStateOf<InstallUiState?>(null) }
    var outputDialog by remember { mutableStateOf<Pair<String, String>?>(null) }
    var uninstallTarget by remember { mutableStateOf<ModuleItem?>(null) }
    var suMgrStatus by remember { mutableStateOf(SuMgrStatus()) }
    var suLoading by remember { mutableStateOf(false) }
    var suApps by remember { mutableStateOf<List<SuAppItem>>(emptyList()) }
    var suSearch by remember { mutableStateOf("") }
    var suShowSystem by remember { mutableStateOf(false) }

    fun refreshAll(alsoModules: Boolean = (currentTab == 1), showToast: Boolean = false) {
        if (isRefreshing) return
        scope.launch {
            isRefreshing = true
            try {
                val (st, err) = withContext(Dispatchers.IO) { RzManager.fetchStatus(context) }
                rzStatus = st
                statusError = err
                if (alsoModules) {
                    modules = withContext(Dispatchers.IO) { RzManager.listModules(context) }
                }
                if (showToast) {
                    Toast.makeText(
                        context,
                        if (err.isBlank()) context.getString(R.string.refreshed)
                        else context.getString(R.string.refresh_failed, err),
                        Toast.LENGTH_SHORT
                    ).show()
                }
            } finally {
                isRefreshing = false
            }
        }
    }

    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    val zipPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null || isBusy || installUi != null) return@rememberLauncherForActivityResult
        val logLines = mutableStateListOf<String>()
        var currentProc: Process? = null
        installUi = InstallUiState(
            lines = logLines,
            running = true,
            success = null,
            cancelled = false,
            onCancel = {
                installUi = installUi?.copy(cancelled = true)
                scope.launch(Dispatchers.IO) {
                    runCatching { RzManager.cancelModuleInstall(context) }
                    runCatching { currentProc?.destroyForcibly() }
                }
            }
        )
        scope.launch {
            val ir = withContext(Dispatchers.IO) {
                RzManager.installModuleZip(
                    context = context,
                    uri = uri,
                    onProgress = { msg ->
                        mainHandler.post {
                            logLines.add("> $msg")
                            if (logLines.size > 1500) logLines.removeAt(0)
                        }
                    },
                    onLogLine = { line ->
                        mainHandler.post {
                            logLines.add(line)
                            if (logLines.size > 1500) logLines.removeAt(0)
                        }
                    },
                    onProcessReady = { proc -> currentProc = proc }
                )
            }
            val ok = (ir.result.code == 0)
            if (ok) pendingReboot = true
            mainHandler.post {
                if (!ok && ir.result.stderr.isNotBlank()) {
                    logLines.add(ir.result.stderr.trim())
                }
                if (logLines.isEmpty() && !ok) {
                    logLines.add("ERR: exit=${ir.result.code}")
                }
                installUi = installUi?.copy(
                    running = false,
                    success = ok,
                    modName = ir.modName.ifBlank { ir.modId }
                )
            }
            refreshAll(alsoModules = true)
        }
    }

    fun executeSoftReboot() {
        if (isBusy) return
        scope.launch {
            busyText = context.getString(R.string.soft_reboot_preparing)
            try {
                val r = withContext(Dispatchers.IO) { RzManager.softReboot(context) }
                if (r.code == 0) {
                    pendingReboot = false
                    settingsDirty = false
                    Toast.makeText(context, context.getString(R.string.soft_reboot_started), Toast.LENGTH_SHORT).show()
                    scope.launch {
                        kotlinx.coroutines.delay(4500L)
                        refreshAll(alsoModules = true)
                    }
                } else {
                    val body = (r.stdout + if (r.stderr.isNotBlank()) "\n${r.stderr}" else "").trim()
                    outputDialog = context.getString(R.string.soft_reboot_failed) to body.ifBlank { "exit=${r.code}" }
                }
            } finally {
                busyText = null
            }
        }
    }

    fun executeHardwareReboot(label: String, target: String) {
        if (isBusy) return
        scope.launch {
            busyText = context.getString(R.string.reboot_busy, label)
            val r = try {
                withContext(Dispatchers.IO) { RzManager.rebootDevice(target) }
            } finally {
                busyText = null
            }
            if (r.code != 0) {
                val body = (r.stdout + if (r.stderr.isNotBlank()) "\n${r.stderr}" else "").trim()
                outputDialog = context.getString(R.string.reboot_failed, label) to body.ifBlank { "exit=${r.code}" }
            }
        }
    }

    fun openModuleWebUi(m: ModuleItem) {
        if (isBusy) return
        scope.launch {
            busyText = context.getString(R.string.webui_loading, m.name)
            val dir = try {
                withContext(Dispatchers.IO) { RzManager.stageModuleWebroot(context, m.id) }
            } finally {
                busyText = null
            }
            if (dir != null) webUiTarget = WebUiTarget(m.name, m.id, dir)
            else Toast.makeText(context, context.getString(R.string.webui_not_found), Toast.LENGTH_SHORT).show()
        }
    }

    fun runAutoSuProbe() {
        if (isBusy) return
        scope.launch {
            busyText = context.getString(R.string.su_auto_probing)
            val res = try {
                withContext(Dispatchers.IO) { RootShell.autoProbe(context, 8000L) }
            } finally {
                busyText = null
            }
            if (res.state == SuProbeState.OK) {
                suOk = true
                suPath = res.suPath ?: ""
                suMessage = res.detail
                withContext(Dispatchers.IO) {
                    RzManager.appendAppTrace(context, "SU OK path=${res.suPath} model=${android.os.Build.MODEL} sdk=${android.os.Build.VERSION.SDK_INT} detail=${res.detail}")
                }
                refreshAll(alsoModules = true)
            } else {
                suOk = false
                suMessage = if (res.state == SuProbeState.TIMEOUT) {
                    context.getString(R.string.su_auto_timeout)
                } else {
                    context.getString(R.string.su_denied)
                }
                manualSuReason = if (res.state == SuProbeState.TIMEOUT) {
                    context.getString(R.string.su_timeout_reason, res.detail)
                } else {
                    context.getString(R.string.su_denied_reason, res.detail)
                }
                showManualSuDialog = true
            }
        }
    }

    LaunchedEffect(Unit) { runAutoSuProbe() }

    if (showTerminal) {
        TerminalScreen(onClose = { showTerminal = false })
        return
    }

    webUiTarget?.let { target ->
        WebUiScreen(title = target.title, moduleId = target.moduleId, localDir = target.localDir, onClose = { webUiTarget = null })
        return
    }

    installUi?.let { st ->
        ModuleInstallScreen(
            state = st,
            canSoftReboot = rzStatus?.zfTypeOk == true && rzStatus?.monitorRunning == true,
            onCopy = {
                val text = st.lines.joinToString("\n")
                if (text.isNotBlank()) {
                    clipboard.setText(AnnotatedString(text))
                    Toast.makeText(context, context.getString(R.string.copied), Toast.LENGTH_SHORT).show()
                }
            },
            onSoftReboot = {
                installUi = null
                showSoftRebootConfirm = true
            },
            onClose = { installUi = null }
        )
        return
    }

    exportDialog?.let { (savedPath, shareUri) ->
        val isZhExp = Locale.getDefault().language == "zh"
        AlertDialog(
            onDismissRequest = { exportDialog = null },
            title = { Text(if (isZhExp) "诊断报告已导出" else "Report Exported") },
            text = {
                Text(
                    if (isZhExp) "已保存到：\n$savedPath\n\n可直接发到 QQ 群或反馈给开发者（已排除序列号/密钥等隐私）。"
                    else "Saved to:\n$savedPath\n\nReady to share (private keys & serials excluded)."
                )
            },
            dismissButton = {
                TextButton(onClick = { exportDialog = null }) { Text(stringResource(R.string.close)) }
            },
            confirmButton = {
                if (shareUri != null) {
                    Button(onClick = {
                        exportDialog = null
                        val shareIntent = Intent(Intent.ACTION_SEND).apply {
                            type = "text/markdown"
                            putExtra(Intent.EXTRA_STREAM, shareUri)
                            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        }
                        runCatching {
                            context.startActivity(
                                Intent.createChooser(shareIntent, if (isZhExp) "分享诊断报告" else "Share Report")
                            )
                        }
                    }) { Text(if (isZhExp) "分享" else "Share") }
                } else {
                    Button(onClick = { exportDialog = null }) { Text(stringResource(R.string.ok)) }
                }
            }
        )
    }

    outputDialog?.let { (title, content) ->
        AlertDialog(
            onDismissRequest = { outputDialog = null },
            title = { Text(title) },
            text = {
                SelectionContainer {
                    Text(
                        content,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        lineHeight = 15.sp,
                        modifier = Modifier
                            .heightIn(max = 360.dp)
                            .verticalScroll(rememberScrollState())
                            .horizontalScroll(rememberScrollState())
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = {
                    clipboard.setText(AnnotatedString(content))
                    Toast.makeText(context, context.getString(R.string.copied), Toast.LENGTH_SHORT).show()
                }) { Text(stringResource(R.string.copy)) }
            },
            confirmButton = { Button(onClick = { outputDialog = null }) { Text(stringResource(R.string.ok)) } }
        )
    }

    rebootConfirm?.let { (label, target) ->
        AlertDialog(
            onDismissRequest = { rebootConfirm = null },
            title = { Text(stringResource(R.string.reboot_confirm_title, label)) },
            text = { Text(stringResource(R.string.reboot_confirm_msg, label)) },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                    onClick = {
                        rebootConfirm = null
                        executeHardwareReboot(label, target)
                    }
                ) { Text(stringResource(R.string.confirm_exec)) }
            },
            dismissButton = { TextButton(onClick = { rebootConfirm = null }) { Text(stringResource(R.string.cancel)) } }
        )
    }

    uninstallTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { uninstallTarget = null },
            title = { Text(stringResource(R.string.uninstall_title)) },
            text = { Text(stringResource(R.string.uninstall_msg, target.name, target.id)) },
            confirmButton = {
                Button(
                    enabled = !isBusy,
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                    onClick = {
                        uninstallTarget = null
                        scope.launch {
                            busyText = context.getString(R.string.uninstall_busy, target.id)
                            try {
                                val r = withContext(Dispatchers.IO) { RzManager.uninstallModule(context, target.id) }
                                if (r.code == 0) {
                                    pendingReboot = true
                                    Toast.makeText(context, context.getString(R.string.uninstall_done, target.name), Toast.LENGTH_SHORT).show()
                                } else {
                                    outputDialog = context.getString(R.string.uninstall_failed) to (r.stdout + "\n" + r.stderr).trim()
                                }
                            } finally {
                                busyText = null
                            }
                            refreshAll(alsoModules = true)
                        }
                    }
                ) { Text(stringResource(R.string.uninstall_confirm)) }
            },
            dismissButton = { TextButton(onClick = { uninstallTarget = null }) { Text(stringResource(R.string.cancel)) } }
        )
    }

    if (showManualSuDialog) {
        AlertDialog(
            onDismissRequest = { showManualSuDialog = false },
            title = { Text(stringResource(R.string.su_dialog_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (manualSuReason.isNotEmpty()) Text(manualSuReason, style = MaterialTheme.typography.bodySmall)
                    OutlinedTextField(
                        value = manualSuInput,
                        onValueChange = { manualSuInput = it },
                        singleLine = true,
                        label = { Text(stringResource(R.string.su_path_label)) },
                        placeholder = { Text("/system/bin/su") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TextButton(onClick = { manualSuInput = "/system/bin/su" }) { Text("/system/bin/su") }
                        TextButton(onClick = { manualSuInput = "/system/xbin/su" }) { Text("/system/xbin/su") }
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = !isBusy,
                    onClick = {
                        val target = manualSuInput.trim()
                        showManualSuDialog = false
                        scope.launch {
                            busyText = context.getString(R.string.su_validating, target)
                            val r = try {
                                withContext(Dispatchers.IO) { RootShell.probeSuPath(target, 8000L) }
                            } finally {
                                busyText = null
                            }
                            if (r.state == SuProbeState.OK) {
                                RootShell.saveManualSu(context, target)
                                suOk = true; suPath = target; suMessage = r.detail
                                Toast.makeText(context, context.getString(R.string.su_saved_toast, target), Toast.LENGTH_SHORT).show()
                                refreshAll(alsoModules = true)
                            } else {
                                suOk = false
                                manualSuReason = context.getString(R.string.su_verify_failed, r.detail)
                                showManualSuDialog = true
                            }
                        }
                    }
                ) { Text(stringResource(R.string.su_verify_save)) }
            },
            dismissButton = {
                Row {
                    TextButton(onClick = {
                        showManualSuDialog = false
                        RootShell.clearSavedManualSu(context)
                        runAutoSuProbe()
                    }) { Text(stringResource(R.string.su_auto_retry)) }
                    TextButton(onClick = { showManualSuDialog = false }) { Text(stringResource(R.string.cancel)) }
                }
            }
        )
    }

    if (showSoftRebootConfirm) {
        AlertDialog(
            onDismissRequest = { showSoftRebootConfirm = false },
            title = { Text(stringResource(R.string.soft_reboot_title)) },
            text = {
                val scriptTip = if (autoModScripts) stringResource(R.string.soft_reboot_script_tip) else ""
                Text(stringResource(R.string.soft_reboot_msg, scriptTip))
            },
            confirmButton = {
                Button(onClick = {
                    showSoftRebootConfirm = false
                    executeSoftReboot()
                }) { Text(stringResource(R.string.soft_reboot_confirm)) }
            },
            dismissButton = { TextButton(onClick = { showSoftRebootConfirm = false }) { Text(stringResource(R.string.cancel)) } }
        )
    }

    if (showStopConfirm) {
        val isZhDlg = Locale.getDefault().language == "zh"
        AlertDialog(
            onDismissRequest = { showStopConfirm = false },
            title = { Text(if (isZhDlg) "停止核心与驱动" else "Stop Core & Driver") },
            text = {
                Text(
                    if (isZhDlg) "将停止 NyaZygisk 与白名单 SU 守护进程，并卸载 OverlayFS 与 rs_vfs 内核模块。"
                    else "This will stop NyaZygisk and SU daemon, unmount OverlayFS, and unload rs_vfs.ko."
                )
            },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                    onClick = {
                        showStopConfirm = false
                        if (isBusy) return@Button
                        scope.launch {
                            busyText = if (isZhDlg) "正在停止核心与驱动..." else "Stopping core & driver..."
                            try {
                                val r = withContext(Dispatchers.IO) { RzManager.stopCore(context) }
                                if (r.code == 0) {
                                    Toast.makeText(
                                        context,
                                        if (isZhDlg) "核心与驱动已停止" else "Core & driver stopped",
                                        Toast.LENGTH_SHORT
                                    ).show()
                                } else {
                                    val body = (r.stdout + if (r.stderr.isNotBlank()) "\n${r.stderr}" else "").trim()
                                    outputDialog = (if (isZhDlg) "停止失败" else "Stop Failed") to body.ifBlank { "exit=${r.code}" }
                                }
                            } finally {
                                busyText = null
                            }
                            refreshAll(alsoModules = true)
                        }
                    }
                ) { Text(if (isZhDlg) "确认停止" else "Stop") }
            },
            dismissButton = { TextButton(onClick = { showStopConfirm = false }) { Text(stringResource(R.string.cancel)) } }
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.app_title), fontWeight = FontWeight.SemiBold) },
                actions = {
                    if (suOk) {
                        val lblReboot = stringResource(R.string.reboot_system)
                        val lblFb = stringResource(R.string.reboot_fastboot)
                        val lblFbd = stringResource(R.string.reboot_fastbootd)
                        val lblRec = stringResource(R.string.reboot_recovery)
                        val lblEdl = stringResource(R.string.reboot_edl)
                        Box {
                            IconButton(enabled = !isBusy, onClick = { showPowerMenu = true }) {
                                Icon(Icons.Rounded.PowerSettingsNew, contentDescription = stringResource(R.string.cd_quick_reboot))
                            }
                            DropdownMenu(expanded = showPowerMenu, onDismissRequest = { showPowerMenu = false }) {
                                DropdownMenuItem(
                                    text = { Text(lblReboot) },
                                    leadingIcon = { Icon(Icons.Rounded.RestartAlt, null) },
                                    onClick = { showPowerMenu = false; rebootConfirm = lblReboot to "" }
                                )
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.reboot_soft)) },
                                    enabled = rzStatus?.monitorRunning == true || skipNya,
                                    leadingIcon = { Icon(Icons.Rounded.Refresh, null) },
                                    onClick = { showPowerMenu = false; showSoftRebootConfirm = true }
                                )
                                HorizontalDivider()
                                DropdownMenuItem(
                                    text = { Text(lblFb) },
                                    leadingIcon = { Icon(Icons.Rounded.SettingsInputComponent, null) },
                                    onClick = { showPowerMenu = false; rebootConfirm = lblFb to "bootloader" }
                                )
                                DropdownMenuItem(
                                    text = { Text(lblFbd) },
                                    leadingIcon = { Icon(Icons.Rounded.Build, null) },
                                    onClick = { showPowerMenu = false; rebootConfirm = lblFbd to "fastboot" }
                                )
                                DropdownMenuItem(
                                    text = { Text(lblRec) },
                                    leadingIcon = { Icon(Icons.Rounded.MedicalServices, null) },
                                    onClick = { showPowerMenu = false; rebootConfirm = lblRec to "recovery" }
                                )
                                DropdownMenuItem(
                                    text = { Text(lblEdl) },
                                    leadingIcon = { Icon(Icons.Rounded.Memory, null) },
                                    onClick = { showPowerMenu = false; rebootConfirm = lblEdl to "edl" }
                                )
                            }
                        }
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = currentTab == 0,
                    onClick = { currentTab = 0; if (suOk) refreshAll() },
                    icon = { Icon(Icons.Rounded.Home, contentDescription = null) },
                    label = { Text(stringResource(R.string.tab_home)) }
                )
                NavigationBarItem(
                    selected = currentTab == 1,
                    onClick = { currentTab = 1; if (suOk) refreshAll(alsoModules = true) },
                    icon = { Icon(Icons.Rounded.Extension, contentDescription = null) },
                    label = { Text(stringResource(R.string.tab_modules)) }
                )
                val isZhNav = Locale.getDefault().language == "zh"
                NavigationBarItem(
                    selected = currentTab == 2,
                    onClick = {
                        currentTab = 2
                        if (suOk && !suLoading) {
                            scope.launch {
                                suLoading = true
                                try {
                                    val st = withContext(Dispatchers.IO) { RzManager.fetchSuStatus(context) }
                                    suMgrStatus = st
                                    suApps = withContext(Dispatchers.IO) {
                                        RzManager.listInstalledAppsForSu(context, st.allowUids, suShowSystem)
                                    }
                                } finally {
                                    suLoading = false
                                }
                            }
                        }
                    },
                    icon = { Icon(Icons.Rounded.AdminPanelSettings, contentDescription = null) },
                    label = { Text(if (isZhNav) "授权" else "Access", maxLines = 1, softWrap = false) }
                )
                NavigationBarItem(
                    selected = currentTab == 3,
                    onClick = {
                        currentTab = 3
                        if (suOk) refreshAll()
                    },
                    icon = { Icon(Icons.Rounded.Tune, contentDescription = null) },
                    label = { Text(if (isZhNav) "其他" else "Other", maxLines = 1, softWrap = false) }
                )
                NavigationBarItem(
                    selected = currentTab == 4,
                    onClick = {
                        currentTab = 4
                        if (suOk) refreshAll()
                        scope.launch { logsText = withContext(Dispatchers.IO) { RzManager.fetchLogs(context) } }
                    },
                    icon = { Icon(Icons.Rounded.Settings, contentDescription = null) },
                    label = { Text(stringResource(R.string.tab_settings), maxLines = 1, softWrap = false) }
                )
            }
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            if (busyText != null) {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)
                ) {
                    Row(
                        modifier = Modifier.padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                        Text(busyText ?: "", style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }

            when (currentTab) {
                0 -> HomeTab(
                    suOk = suOk,
                    suPath = suPath,
                    suMessage = suMessage,
                    isBusy = isBusy,
                    isRefreshing = isRefreshing,
                    settingsDirty = settingsDirty,
                    skipNya = skipNya,
                    skipSepolicy = skipSepolicy,
                    skipVfs = skipVfs,
                    status = rzStatus,
                    statusError = statusError,
                    onOpenManualSu = {
                        manualSuReason = context.getString(R.string.su_manual_reason)
                        showManualSuDialog = true
                    },
                    onAutoRetrySu = { runAutoSuProbe() },
                    onRefreshStatus = { refreshAll(alsoModules = true, showToast = true) },
                    onStartCore = {
                        if (isBusy) return@HomeTab
                        scope.launch {
                            val active = AtomicBoolean(true)
                            busyText = context.getString(R.string.start_preparing)
                            try {
                                val r = withContext(Dispatchers.IO) {
                                    RzManager.startCore(context) { msg ->
                                        scope.launch(Dispatchers.Main) {
                                            if (active.get()) busyText = msg
                                        }
                                    }
                                }
                                if (r.code == 0) {
                                    settingsDirty = false
                                    Toast.makeText(
                                        context,
                                        r.stdout.lines().lastOrNull().orEmpty().ifBlank { context.getString(R.string.start_done) },
                                        Toast.LENGTH_LONG
                                    ).show()
                                } else {
                                    val body = (r.stdout + if (r.stderr.isNotBlank()) "\n${r.stderr}" else "").trim()
                                    outputDialog = context.getString(R.string.start_failed) to body.ifBlank { "exit=${r.code}" }
                                }
                            } finally {
                                active.set(false)
                                busyText = null
                            }
                            refreshAll(alsoModules = true)
                        }
                    },
                    onSoftReboot = { if (!isBusy) showSoftRebootConfirm = true },
                    onStopCore = { if (!isBusy) showStopConfirm = true },
                    onInspectFailedLogs = {
                        if (isBusy) return@HomeTab
                        scope.launch {
                            val txt = withContext(Dispatchers.IO) { RzManager.fetchLogs(context) }
                            outputDialog = context.getString(R.string.settings_logs_title) to txt.ifBlank { context.getString(R.string.logs_empty) }
                        }
                    }
                )

                1 -> ModulesTab(
                    suOk = suOk,
                    isBusy = isBusy,
                    vfsMode = vfsMode,
                    modules = modules,
                    loadedIds = rzStatus?.loadedModules?.toSet() ?: emptySet(),
                    pendingReboot = pendingReboot || settingsDirty,
                    canSoftReboot = rzStatus?.zfTypeOk == true && rzStatus?.monitorRunning == true,
                    onSoftReboot = { if (!isBusy) showSoftRebootConfirm = true },
                    onInstallZip = { if (!isBusy) zipPicker.launch(arrayOf("application/zip", "application/octet-stream", "*/*")) },
                    onOpenTerminal = { if (!isBusy) showTerminal = true },
                    onToggle = { m, enable ->
                        if (isBusy) return@ModulesTab
                        scope.launch {
                            busyText = context.getString(
                                if (enable) R.string.toggle_enabling else R.string.toggle_disabling,
                                m.id
                            )
                            try {
                                val r = withContext(Dispatchers.IO) { RzManager.toggleModule(context, m.id, enable) }
                                if (r.code == 0) pendingReboot = true
                                Toast.makeText(context, r.stdout.ifBlank { r.stderr }, Toast.LENGTH_SHORT).show()
                            } finally {
                                busyText = null
                            }
                            refreshAll(alsoModules = true)
                        }
                    },
                    onAction = { m ->
                        if (isBusy) return@ModulesTab
                        scope.launch {
                            busyText = context.getString(R.string.action_running, m.id)
                            val r = try {
                                withContext(Dispatchers.IO) { RzManager.runAction(context, m.id) }
                            } finally {
                                busyText = null
                            }
                            outputDialog = context.getString(R.string.action_title, m.name) to (r.stdout + "\n" + r.stderr).trim().ifBlank { "exit=${r.code}" }
                        }
                    },
                    onOpenWebUi = { m -> openModuleWebUi(m) },
                    onInstallManager = { m ->
                        if (isBusy) return@ModulesTab
                        scope.launch {
                            busyText = context.getString(R.string.mgr_installing, m.name)
                            val r = try {
                                withContext(Dispatchers.IO) { RzManager.installManagerApk(context, m.id) }
                            } finally {
                                busyText = null
                            }
                            if (r.code == 0) Toast.makeText(context, context.getString(R.string.mgr_installed), Toast.LENGTH_SHORT).show()
                            else outputDialog = context.getString(R.string.mgr_failed) to (r.stdout + "\n" + r.stderr).trim()
                        }
                    },
                    onRunSingleScripts = { m ->
                        if (isBusy) return@ModulesTab
                        scope.launch {
                            busyText = context.getString(R.string.script_running_one, m.id)
                            val r = try {
                                withContext(Dispatchers.IO) { RzManager.runModScripts(context, m.id) }
                            } finally {
                                busyText = null
                            }
                            outputDialog = context.getString(R.string.script_output_title, m.name) to (r.stdout + "\n" + r.stderr).trim()
                        }
                    },
                    onViewSepolicy = { m ->
                        scope.launch {
                            val txt = withContext(Dispatchers.IO) { RzManager.readModuleSepolicy(context, m.id) }
                            outputDialog = "${m.name} sepolicy.rule" to txt
                        }
                    },
                    onViewSvcLog = { m ->
                        scope.launch {
                            val txt = withContext(Dispatchers.IO) { RzManager.readModuleSvcLog(context, m.id) }
                            outputDialog = context.getString(R.string.script_output_title, m.name) to txt
                        }
                    },
                    onUninstall = { m -> if (!isBusy) uninstallTarget = m }
                )

                2 -> AppAccessTab(
                    suOk = suOk,
                    isBusy = isBusy || suLoading,
                    status = suMgrStatus,
                    apps = suApps,
                    searchQuery = suSearch,
                    showSystem = suShowSystem,
                    onSearchChange = { suSearch = it },
                    onToggleShowSystem = { show ->
                        suShowSystem = show
                        scope.launch {
                            suApps = withContext(Dispatchers.IO) {
                                RzManager.listInstalledAppsForSu(context, suMgrStatus.allowUids, show)
                            }
                        }
                    },
                    onRefresh = {
                        if (suLoading) return@AppAccessTab
                        scope.launch {
                            suLoading = true
                            try {
                                val st = withContext(Dispatchers.IO) { RzManager.fetchSuStatus(context) }
                                suMgrStatus = st
                                suApps = withContext(Dispatchers.IO) {
                                    RzManager.listInstalledAppsForSu(context, st.allowUids, suShowSystem)
                                }
                                Toast.makeText(context, context.getString(R.string.refreshed), Toast.LENGTH_SHORT).show()
                            } finally {
                                suLoading = false
                            }
                        }
                    },
                    onToggleApp = { app, allow ->
                        if (isBusy) return@AppAccessTab
                        scope.launch {
                            busyText = context.getString(R.string.su_mgr_updating)
                            try {
                                val nextUids = if (allow) suMgrStatus.allowUids + app.uid else suMgrStatus.allowUids - app.uid
                                val r = withContext(Dispatchers.IO) { RzManager.setSuAllowedUids(context, nextUids) }
                                if (r.code == 0) {
                                    val st = withContext(Dispatchers.IO) { RzManager.fetchSuStatus(context) }
                                    suMgrStatus = st
                                    suApps = withContext(Dispatchers.IO) {
                                        RzManager.listInstalledAppsForSu(context, st.allowUids, suShowSystem)
                                    }
                                } else {
                                    val body = (r.stdout + if (r.stderr.isNotBlank()) "\n${r.stderr}" else "").trim()
                                    outputDialog = context.getString(R.string.su_mgr_toggle_failed) to body.ifBlank { "exit=${r.code}" }
                                }
                            } finally {
                                busyText = null
                            }
                        }
                    }
                )

                3 -> OtherTab(
                    seMode = seMode,
                    xpHide = xpHide,
                    hideZw = hideZw,
                    hideUids = hideUids,
                    spoofStat = spoofStat,
                    hideMounts = hideMounts,
                    vfsLoaded = rzStatus?.vfsLoaded == true,
                    seModeActive = rzStatus?.seModeActive ?: "off",
                    vfsStats = rzStatus?.vfsStats ?: "",
                    ovlCount = rzStatus?.ovlCount ?: 0,
                    settingsDirty = settingsDirty && rzStatus?.monitorRunning == true,
                    onSoftReboot = { if (!isBusy) showSoftRebootConfirm = true },
                    onChangeSeMode = { sm ->
                        if (seMode != sm) {
                            seMode = sm
                            RzManager.setSeMode(context, sm)
                            settingsDirty = true
                        }
                        Toast.makeText(context, context.getString(R.string.toast_se_mode_switched, sm), Toast.LENGTH_SHORT).show()
                    },
                    onToggleXpHide = { enabled ->
                        xpHide = enabled
                        RzManager.setXpHide(context, enabled)
                        settingsDirty = true
                        Toast.makeText(
                            context,
                            context.getString(if (enabled) R.string.toast_xp_hide_on else R.string.toast_xp_hide_off),
                            Toast.LENGTH_SHORT
                        ).show()
                    },
                    onToggleHideZw = { enabled ->
                        hideZw = enabled
                        val isZhCur = Locale.getDefault().language == "zh"
                        if (!suOk) {
                            RzManager.setHideZw(context, enabled)
                            Toast.makeText(
                                context,
                                if (isZhCur) "已保存（连接 SU 启动后生效）" else "Saved (active on start)",
                                Toast.LENGTH_SHORT
                            ).show()
                        } else {
                            scope.launch {
                                val r = withContext(Dispatchers.IO) { RzManager.applyExtraFlags(context, enabled, hideUids, spoofStat, hideMounts) }
                                val msg = if (r.code == 0 && "live=1" in r.stdout) {
                                    if (isZhCur) "零宽字符拦截已实时${if (enabled) "开启" else "关闭"}"
                                    else "Zero-width guard ${if (enabled) "enabled" else "disabled"} live"
                                } else {
                                    if (isZhCur) "已保存，启动核心后生效" else "Saved (active when core starts)"
                                }
                                Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()
                                refreshAll()
                            }
                        }
                    },
                    onToggleHideUids = { enabled ->
                        hideUids = enabled
                        val isZhCur = Locale.getDefault().language == "zh"
                        if (!suOk) {
                            RzManager.setHideUids(context, enabled)
                            Toast.makeText(
                                context,
                                if (isZhCur) "已保存（连接 SU 启动后生效）" else "Saved (active on start)",
                                Toast.LENGTH_SHORT
                            ).show()
                        } else {
                            scope.launch {
                                val r = withContext(Dispatchers.IO) { RzManager.applyExtraFlags(context, hideZw, enabled, spoofStat, hideMounts) }
                                val msg = if (r.code == 0 && "live=1" in r.stdout) {
                                    if (isZhCur) "UID 探测隐藏已实时${if (enabled) "开启" else "关闭"}"
                                    else "UID hiding ${if (enabled) "enabled" else "disabled"} live"
                                } else {
                                    if (isZhCur) "已保存，启动核心后生效" else "Saved (active when core starts)"
                                }
                                Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()
                                refreshAll()
                            }
                        }
                    },
                    onToggleSpoofStat = { enabled ->
                        spoofStat = enabled
                        val isZhCur = Locale.getDefault().language == "zh"
                        if (!suOk) {
                            RzManager.setSpoofStat(context, enabled)
                            Toast.makeText(
                                context,
                                if (isZhCur) "已保存（连接 SU 启动后生效）" else "Saved (active on start)",
                                Toast.LENGTH_SHORT
                            ).show()
                        } else {
                            scope.launch {
                                val r = withContext(Dispatchers.IO) { RzManager.applyExtraFlags(context, hideZw, hideUids, enabled, hideMounts) }
                                val msg = if (r.code == 0 && "live=1" in r.stdout) {
                                    if (isZhCur) "VFS 属性伪造已实时${if (enabled) "开启" else "关闭"}"
                                    else "VFS stat spoofing ${if (enabled) "enabled" else "disabled"} live"
                                } else {
                                    if (isZhCur) "已保存，启动核心后生效" else "Saved (active when core starts)"
                                }
                                Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()
                                refreshAll()
                            }
                        }
                    }
                    ,
                    onToggleHideMounts = { enabled ->
                        hideMounts = enabled
                        val isZhCur = Locale.getDefault().language == "zh"
                        if (!suOk) {
                            RzManager.setHideMounts(context, enabled)
                            Toast.makeText(
                                context,
                                if (isZhCur) "已保存（连接 SU 启动后生效）" else "Saved (active on start)",
                                Toast.LENGTH_SHORT
                            ).show()
                        } else {
                            scope.launch {
                                val r = withContext(Dispatchers.IO) { RzManager.applyExtraFlags(context, hideZw, hideUids, spoofStat, enabled) }
                                val msg = if (r.code == 0 && "live=1" in r.stdout) {
                                    if (isZhCur) "模块挂载隐身已实时${if (enabled) "开启" else "关闭"}"
                                    else "Module mount hiding ${if (enabled) "enabled" else "disabled"} live"
                                } else {
                                    if (isZhCur) "已保存，启动核心后生效" else "Saved (active when core starts)"
                                }
                                Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()
                                refreshAll()
                            }
                        }
                    }
                )

                4 -> SettingsTab(
                    suOk = suOk,
                    suPath = suPath,
                    coreMode = coreMode,
                    vfsMode = vfsMode,
                    settingsDirty = settingsDirty && (rzStatus?.monitorRunning == true || skipNya),
                    pid1BridgeActive = (rzStatus?.pid1Bridge ?: 0) > 0,
                    autoModScripts = autoModScripts,
                    traceLogEnabled = traceLogEnabled,
                    skipNya = skipNya,
                    skipSepolicy = skipSepolicy,
                    skipVfs = skipVfs,
                    logsText = logsText,
                    onSoftReboot = { if (!isBusy) showSoftRebootConfirm = true },
                    onChangeCoreMode = { m ->
                        if (coreMode != m) {
                            coreMode = m
                            RzManager.setCoreMode(context, m)
                            settingsDirty = true
                        }
                        val tip = if (m == "ptrace" && (rzStatus?.pid1Bridge ?: 0) > 0) {
                            context.getString(R.string.toast_ptrace_reboot)
                        } else {
                            val modeLabel = context.getString(if (m == "agent") R.string.chip_agent else R.string.chip_ptrace)
                            context.getString(R.string.toast_mode_switched, modeLabel)
                        }
                        Toast.makeText(context, tip, Toast.LENGTH_LONG).show()
                    },
                    onChangeVfsMode = { vm ->
                        if (vfsMode != vm) {
                            vfsMode = vm
                            RzManager.setVfsMode(context, vm)
                            settingsDirty = true
                        }
                        val isZhCur = Locale.getDefault().language == "zh"
                        val msg = when (vm) {
                            "overlay" -> context.getString(R.string.toast_vfs_ofs)
                            "both" -> if (isZhCur) "已切换挂载模式为 V/OFS（软重启生效）" else "Switched mount mode to V/OFS (soft reboot to apply)"
                            else -> context.getString(R.string.toast_vfs_vfs)
                        }
                        Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()
                    },
                    onToggleAutoModScripts = { autoModScripts = it; RzManager.setAutoModScripts(context, it) },
                    onToggleSkipNya = {
                        skipNya = it
                        RzManager.setSkipNya(context, it)
                        settingsDirty = true
                    },
                    onToggleSkipSepolicy = {
                        skipSepolicy = it
                        RzManager.setSkipSepolicy(context, it)
                        settingsDirty = true
                    },
                    onToggleSkipVfs = {
                        skipVfs = it
                        RzManager.setSkipVfs(context, it)
                        settingsDirty = true
                    },
                    onChangeSu = {
                        manualSuReason = context.getString(R.string.su_change_reason)
                        showManualSuDialog = true
                    },
                    onToggleTraceLog = { enabled ->
                        traceLogEnabled = enabled
                        if (!suOk) {
                            RzManager.setTraceLogEnabled(context, enabled)
                        } else {
                            scope.launch {
                                withContext(Dispatchers.IO) { RzManager.setTraceLogRemote(context, enabled) }
                            }
                        }
                    },
                    onExportReport = {
                        if (isBusy) return@SettingsTab
                        val isZhCur = Locale.getDefault().language == "zh"
                        scope.launch {
                            busyText = if (isZhCur) "正在生成诊断报告..." else "Exporting report..."
                            val er = try {
                                withContext(Dispatchers.IO) { RzManager.exportDiagReport(context) }
                            } finally {
                                busyText = null
                            }
                            if (er.ok) {
                                exportDialog = er.displayPath to er.shareUri
                            } else {
                                outputDialog = (if (isZhCur) "导出失败" else "Export Failed") to er.error
                            }
                        }
                    },
                    onClearLogs = {
                        scope.launch {
                            val r = withContext(Dispatchers.IO) { RzManager.clearLogs(context) }
                            if (r.code == 0) {
                                logsText = ""
                                refreshAll()
                            }
                        }
                    },
                    onRefreshLogs = {
                        scope.launch { logsText = withContext(Dispatchers.IO) { RzManager.fetchLogs(context) } }
                    },
                    onCopyLogs = {
                        if (logsText.isNotBlank()) {
                            clipboard.setText(AnnotatedString(logsText))
                            Toast.makeText(context, context.getString(R.string.copied), Toast.LENGTH_SHORT).show()
                        }
                    }
                )
            }
        }
    }
}

@Composable
private fun HomeTab(
    suOk: Boolean,
    suPath: String,
    suMessage: String,
    isBusy: Boolean,
    isRefreshing: Boolean,
    settingsDirty: Boolean,
    skipNya: Boolean,
    skipSepolicy: Boolean,
    skipVfs: Boolean,
    status: RzStatus?,
    statusError: String,
    onOpenManualSu: () -> Unit,
    onAutoRetrySu: () -> Unit,
    onRefreshStatus: () -> Unit,
    onStartCore: () -> Unit,
    onSoftReboot: () -> Unit,
    onStopCore: () -> Unit,
    onInspectFailedLogs: () -> Unit
) {
    val isZh = remember { Locale.getDefault().language == "zh" }
    val expMode = skipNya || skipSepolicy || skipVfs
    val expParts = buildList {
        if (skipNya) add(if (isZh) "不挂载 NyaZygisk" else "no NyaZygisk")
        if (skipSepolicy) add(if (isZh) "不加载 rz_sepolicy.ko" else "no rz_sepolicy.ko")
        if (skipVfs) add(if (isZh) "不加载 rs_vfs.ko" else "no rs_vfs.ko")
    }
    val isRunning = status?.monitorRunning == true || skipNya
    val cardColor = when {
        !suOk -> Color(0xFF3E2723)
        expMode -> Color(0xFF3E3018)
        status?.injected == true -> Color(0xFF1B3A2B)
        isRunning -> MaterialTheme.colorScheme.primaryContainer
        else -> MaterialTheme.colorScheme.surfaceVariant
    }
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = cardColor)
    ) {
        Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Icon(
                    imageVector = when {
                        !suOk -> Icons.Rounded.Warning
                        expMode -> Icons.Rounded.Warning
                        status?.injected == true -> Icons.Rounded.CheckCircle
                        else -> Icons.Rounded.Security
                    },
                    contentDescription = null,
                    modifier = Modifier.size(34.dp)
                )
                Column {
                    val ver = status?.coreVer.orEmpty()
                    Text(
                        text = when {
                            !suOk -> stringResource(R.string.su_not_connected)
                            expMode -> if (isZh) "当前处于实验环境" else "Experimental environment active"
                            status?.injected == true -> if (ver.isNotEmpty()) {
                                stringResource(R.string.status_running_ver, ver)
                            } else {
                                stringResource(R.string.status_running_plain)
                            }
                            isRunning -> if (ver.isNotEmpty()) {
                                stringResource(R.string.status_ready_ver, ver)
                            } else {
                                stringResource(R.string.status_ready_plain)
                            }
                            suOk -> stringResource(R.string.su_connected)
                            else -> stringResource(R.string.su_not_connected)
                        },
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = if (suOk) { if (expMode) "su: $suPath · ${expParts.joinToString(" / ")}" else "su: $suPath" } else suMessage,
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
            if (!suOk) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(enabled = !isBusy, onClick = onAutoRetrySu) { Text(stringResource(R.string.su_auto_retry)) }
                    OutlinedButton(enabled = !isBusy, onClick = onOpenManualSu) { Text(stringResource(R.string.su_manual_btn)) }
                }
            }
        }
    }

    if (suOk) {
        if (settingsDirty && isRunning) {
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
                    TextButton(enabled = !isBusy, onClick = onSoftReboot) {
                        Text(stringResource(R.string.btn_soft_reboot_now), color = Color(0xFFFFD54F), fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }

        if (status?.softRebootFailed == true) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                colors = CardDefaults.cardColors(containerColor = Color(0xFF4A2222))
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        if (isZh) "检测到上次软重启注入异常 (INJ=0)" else "Last soft-reboot injection failed (INJ=0)",
                        color = Color(0xFFEF9A9A),
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.weight(1f).padding(end = 8.dp)
                    )
                    TextButton(enabled = !isBusy, onClick = onInspectFailedLogs) {
                        Text(
                            if (isZh) "查看失败日志" else "View Logs",
                            color = Color(0xFFEF9A9A),
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            }
        }

        Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(stringResource(R.string.core_control), style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                if (isRunning) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = onSoftReboot, enabled = !isBusy, modifier = Modifier.weight(1f)) {
                            Icon(Icons.Rounded.RestartAlt, null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(stringResource(R.string.btn_soft_reboot), maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = onStopCore,
                            enabled = !isBusy,
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = Color(0xFFEF9A9A))
                        ) {
                            Icon(Icons.Rounded.Stop, null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(if (isZh) "停止" else "Stop", maxLines = 1)
                        }
                    }
                } else {
                    Button(onClick = onStartCore, enabled = !isBusy, modifier = Modifier.fillMaxWidth()) {
                        Icon(Icons.Rounded.PlayArrow, null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(stringResource(R.string.btn_start_core), maxLines = 1)
                    }
                }
            }
        }

        Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(stringResource(R.string.env_and_status), style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                    TextButton(
                        onClick = onRefreshStatus,
                        enabled = !isBusy && !isRefreshing,
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)
                    ) {
                        if (isRefreshing) {
                            CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp)
                        } else {
                            Icon(Icons.Rounded.Refresh, null, modifier = Modifier.size(16.dp))
                        }
                        Spacer(Modifier.width(4.dp))
                        Text(stringResource(R.string.refresh), fontSize = 12.sp)
                    }
                }
                if (statusError.isNotEmpty()) {
                    Text(statusError, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                }
                status?.let { s ->
                    val modeText = when (s.runMode) {
                        "Agent" -> stringResource(R.string.chip_agent)
                        "Ptrace" -> stringResource(R.string.chip_ptrace)
                        "Stopped" -> stringResource(R.string.val_not_running)
                        else -> s.runMode
                    }
                    val mountText = when (s.mountActive) {
                        "vfs" -> stringResource(R.string.chip_vfs)
                        "overlay" -> stringResource(R.string.chip_ofs)
                        "both" -> "V/OFS"
                        else -> stringResource(R.string.val_none)
                    }
                    val stealthText = when (s.seModeActive) {
                        "bl_fast" -> "bl_fast"
                        "kprobe" -> "kprobe"
                        else -> stringResource(R.string.val_none)
                    }

                    InfoRow(stringResource(R.string.row_kernel), s.kernel)
                    InfoRow(stringResource(R.string.row_su_ctx), s.ctx)
                    InfoRow(
                        stringResource(R.string.row_core_domain),
                        if (s.coreDomain.isNotEmpty()) s.coreDomain
                        else if (s.zfTypeOk) stringResource(R.string.val_rs_core_ready)
                        else stringResource(R.string.val_not_applied)
                    )
                    InfoRow(stringResource(R.string.row_selinux), "${s.selinux} (enf=${s.enforcing} seq=${s.seq} pload=${s.policyload})")
                    InfoRow(stringResource(R.string.row_run_mode), modeText)
                    InfoRow(stringResource(R.string.row_mount_mode), mountText)
                    InfoRow(stringResource(R.string.row_mount_stealth), stealthText)
                    InfoRow(
                        stringResource(R.string.row_monitor),
                        if (s.monitorRunning) stringResource(R.string.val_running_pid, s.monitorPid)
                        else stringResource(R.string.val_not_running)
                    )
                    InfoRow(
                        stringResource(R.string.row_zygiskd),
                        if (s.daemon64Pid.isNotEmpty()) stringResource(R.string.val_running_pid, s.daemon64Pid)
                        else stringResource(R.string.val_not_running)
                    )
                    InfoRow(
                        stringResource(R.string.row_zygote64),
                        if (s.z64Injected) stringResource(R.string.val_injected_pid, s.zygote64Pid)
                        else stringResource(R.string.val_not_injected)
                    )
                    if (s.vfsStats.isNotEmpty() || s.ovlCount > 0) {
                        val smap = s.vfsStats.split(' ')
                            .mapNotNull { kv ->
                                val idx = kv.indexOf('=')
                                if (idx > 0) kv.substring(0, idx) to kv.substring(idx + 1) else null
                            }.toMap()
                        val summary = if (smap.isNotEmpty()) {
                            "rules=${smap["rules"] ?: "0"} exec=${smap["exec"] ?: "0"} se=${smap["se"] ?: "0"} zw=${smap["zw_hits"] ?: "0"} ovl=${s.ovlCount}"
                        } else {
                            "ovl=${s.ovlCount}"
                        }
                        InfoRow(if (isZh) "VFS 统计" else "VFS Stats", summary)
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ModulesTab(
    suOk: Boolean,
    isBusy: Boolean,
    vfsMode: String,
    modules: List<ModuleItem>,
    loadedIds: Set<String>,
    pendingReboot: Boolean,
    canSoftReboot: Boolean,
    onSoftReboot: () -> Unit,
    onInstallZip: () -> Unit,
    onOpenTerminal: () -> Unit,
    onToggle: (ModuleItem, Boolean) -> Unit,
    onAction: (ModuleItem) -> Unit,
    onOpenWebUi: (ModuleItem) -> Unit,
    onInstallManager: (ModuleItem) -> Unit,
    onRunSingleScripts: (ModuleItem) -> Unit,
    onViewSepolicy: (ModuleItem) -> Unit,
    onViewSvcLog: (ModuleItem) -> Unit,
    onUninstall: (ModuleItem) -> Unit
) {
    if (!suOk) {
        Text(stringResource(R.string.modules_need_su), style = MaterialTheme.typography.bodyMedium)
        return
    }

    val otherModules = modules.filter { it.id != "rezygisk" && it.id != "zygisksu" }
    val hasPendingModule = pendingReboot || otherModules.any { it.enabled && it.hasZygisk && !loadedIds.contains(it.id) }

    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(enabled = !isBusy, onClick = onInstallZip, modifier = Modifier.weight(1f)) {
            Icon(Icons.Rounded.Add, null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(4.dp))
            Text(stringResource(R.string.btn_install_zip), maxLines = 1)
        }
        FilledTonalButton(enabled = !isBusy, onClick = onOpenTerminal) {
            Icon(Icons.Rounded.Terminal, null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(4.dp))
            Text(stringResource(R.string.btn_terminal), maxLines = 1)
        }
    }

    if (hasPendingModule && canSoftReboot) {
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
                Text(stringResource(R.string.banner_modules_dirty), color = Color(0xFFFFD54F), style = MaterialTheme.typography.bodySmall)
                TextButton(enabled = !isBusy, onClick = onSoftReboot) {
                    Text(stringResource(R.string.btn_soft_reboot_now), color = Color(0xFFFFD54F), fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }

    if (otherModules.isEmpty()) {
        Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(stringResource(R.string.modules_empty_title), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                Text(stringResource(R.string.modules_empty_desc), style = MaterialTheme.typography.bodySmall)
            }
        }
    } else {
        otherModules.forEach { m ->
            key(m.id) {
                val isLoaded = loadedIds.contains(m.id)
                var menuOpen by remember { mutableStateOf(false) }

                Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(m.name, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                                Text(
                                    "${m.version.ifBlank { stringResource(R.string.unknown_version) }}${if (m.author.isNotBlank()) " · ${m.author}" else ""}",
                                    style = MaterialTheme.typography.bodySmall,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f)
                                )
                            }
                            Switch(checked = m.enabled, enabled = !isBusy, onCheckedChange = { onToggle(m, it) })
                        }

                        if (m.description.isNotBlank()) {
                            Text(m.description, style = MaterialTheme.typography.bodySmall, maxLines = 3, overflow = TextOverflow.Ellipsis)
                        }

                        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            when {
                                !m.enabled -> BadgePill(stringResource(R.string.badge_disabled), Color(0xFF3A3D45), Color(0xFFB0B5BF))
                                isLoaded -> BadgePill(stringResource(R.string.badge_loaded), Color(0xFF1B3A2B), Color(0xFFA5D6A7))
                                m.hasZygisk -> BadgePill(stringResource(R.string.badge_pending_reboot), Color(0xFF3E3018), Color(0xFFFFD54F))
                            }
                            if (m.hasZygisk) BadgePill("Zygisk/ZN", Color(0xFF1E3A5F), Color(0xFF90CAF9))
                            if (m.hasWebUi) BadgePill("WebUI", Color(0xFF2E294E), Color(0xFFCE93D8))
                            if (m.hasAction) BadgePill("Action", Color(0xFF1F383A), Color(0xFF80CBC4))
                            if (m.hasScripts) BadgePill(stringResource(R.string.badge_has_scripts), Color(0xFF2D333B), Color(0xFFC9D1D9))
                            if (m.hasManagerApk) BadgePill(stringResource(R.string.badge_has_manager), Color(0xFF1C3642), Color(0xFF81D4FA))
                            if (m.hasSystem) {
                                when (vfsMode) {
                                    "overlay" -> BadgePill(stringResource(R.string.badge_sys_ofs), Color(0xFF1E3A5F), Color(0xFF90CAF9))
                                    "both" -> BadgePill("V/OFS", Color(0xFF1B3A2B), Color(0xFFA5D6A7))
                                    else -> BadgePill(stringResource(R.string.badge_sys_vfs), Color(0xFF1B3A2B), Color(0xFFA5D6A7))
                                }
                            }
                            if (m.hasSepolicy) BadgePill("sepolicy.rule", Color(0xFF4A3520), Color(0xFFFFCC80)) {
                                onViewSepolicy(m)
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            if (m.hasWebUi) OutlinedButton(enabled = !isBusy, onClick = { onOpenWebUi(m) }) { Text("WebUI", maxLines = 1) }
                            if (m.hasAction) OutlinedButton(enabled = !isBusy, onClick = { onAction(m) }) { Text(stringResource(R.string.btn_action), maxLines = 1) }
                            if (m.hasManagerApk) OutlinedButton(enabled = !isBusy, onClick = { onInstallManager(m) }) { Text(stringResource(R.string.btn_install_manager), maxLines = 1) }
                            Spacer(Modifier.weight(1f))
                            Box {
                                IconButton(onClick = { menuOpen = true }) {
                                    Icon(Icons.Rounded.MoreVert, contentDescription = stringResource(R.string.more))
                                }
                                DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                                    if (m.hasScripts) {
                                        DropdownMenuItem(
                                            text = { Text(stringResource(R.string.menu_run_mod_scripts)) },
                                            enabled = !isBusy,
                                            leadingIcon = { Icon(Icons.Rounded.Terminal, null) },
                                            onClick = { menuOpen = false; onRunSingleScripts(m) }
                                        )
                                        DropdownMenuItem(
                                            text = { Text(stringResource(R.string.menu_view_svc_log)) },
                                            leadingIcon = { Icon(Icons.Rounded.Description, null) },
                                            onClick = { menuOpen = false; onViewSvcLog(m) }
                                        )
                                    }
                                    if (m.hasSepolicy) {
                                        DropdownMenuItem(
                                            text = { Text(stringResource(R.string.menu_view_sepolicy)) },
                                            leadingIcon = { Icon(Icons.Rounded.Security, null) },
                                            onClick = { menuOpen = false; onViewSepolicy(m) }
                                        )
                                    }
                                    DropdownMenuItem(
                                        text = { Text(stringResource(R.string.menu_uninstall), color = Color(0xFFEF9A9A)) },
                                        enabled = !isBusy,
                                        leadingIcon = { Icon(Icons.Rounded.Delete, null, tint = Color(0xFFEF9A9A)) },
                                        onClick = { menuOpen = false; onUninstall(m) }
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun BadgePill(text: String, bg: Color, fg: Color, onClick: (() -> Unit)? = null) {
    Surface(
        color = bg,
        shape = RoundedCornerShape(6.dp),
        modifier = if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier
    ) {
        Text(text = text, color = fg, fontSize = 11.sp, modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp))
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
@Suppress("UNUSED_PARAMETER")
private fun SettingsTab(
    suOk: Boolean,
    suPath: String,
    coreMode: String,
    vfsMode: String,
    settingsDirty: Boolean,
    pid1BridgeActive: Boolean,
    autoModScripts: Boolean,
    traceLogEnabled: Boolean,
    skipNya: Boolean,
    skipSepolicy: Boolean,
    skipVfs: Boolean,
    logsText: String,
    onSoftReboot: () -> Unit,
    onChangeCoreMode: (String) -> Unit,
    onChangeVfsMode: (String) -> Unit,
    onToggleAutoModScripts: (Boolean) -> Unit,
    onToggleSkipNya: (Boolean) -> Unit,
    onToggleSkipSepolicy: (Boolean) -> Unit,
    onToggleSkipVfs: (Boolean) -> Unit,
    onToggleTraceLog: (Boolean) -> Unit,
    onExportReport: () -> Unit,
    onChangeSu: () -> Unit,
    onClearLogs: () -> Unit,
    onRefreshLogs: () -> Unit,
    onCopyLogs: () -> Unit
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
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(stringResource(R.string.settings_core_mode_title), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                if (coreMode == "ptrace" && pid1BridgeActive) {
                    Text(stringResource(R.string.toast_ptrace_reboot), style = MaterialTheme.typography.bodySmall, color = Color(0xFFFFD54F))
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = coreMode == "agent",
                        onClick = { onChangeCoreMode("agent") },
                        label = { Text(stringResource(R.string.chip_agent)) }
                    )
                    FilterChip(
                        selected = coreMode == "ptrace",
                        onClick = { onChangeCoreMode("ptrace") },
                        label = { Text(stringResource(R.string.chip_ptrace)) }
                    )
                }
            }
            HorizontalDivider()
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(stringResource(R.string.settings_vfs_title), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(selected = vfsMode == "vfs", onClick = { onChangeVfsMode("vfs") }, label = { Text(stringResource(R.string.chip_vfs)) })
                    FilterChip(selected = vfsMode == "overlay", onClick = { onChangeVfsMode("overlay") }, label = { Text(stringResource(R.string.chip_ofs)) })
                    FilterChip(selected = vfsMode == "both", onClick = { onChangeVfsMode("both") }, label = { Text("V/OFS") })
                }
            }
            HorizontalDivider()
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(stringResource(R.string.settings_auto_scripts_title), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                    Text(stringResource(R.string.settings_auto_scripts_desc), style = MaterialTheme.typography.bodySmall)
                }
                Switch(checked = autoModScripts, onCheckedChange = onToggleAutoModScripts)
            }
            HorizontalDivider()
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                    Text(
                        if (isZh) "不挂载 NyaZygisk（实验性）" else "Skip NyaZygisk (Experimental)",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium
                    )
                    Text(
                        if (isZh) "启动和软重启时不拉起 NyaZygisk，仅加载内核/模块，用于对照排查软重启黑屏"
                        else "Do not start NyaZygisk on start/soft-reboot (for A/B testing)",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                Switch(checked = skipNya, onCheckedChange = onToggleSkipNya)
            }
            HorizontalDivider()
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                    Text(
                        if (isZh) "不加载 rz_sepolicy.ko（实验性）" else "Skip rz_sepolicy.ko (Experimental)",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium
                    )
                    Text(
                        if (isZh) "跳过 SELinux 策略注入（不进入 rs_core 域，软重启与 NyaZygisk 将受限）"
                        else "Skip SELinux policy patching (cannot enter rs_core domain)",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                Switch(checked = skipSepolicy, onCheckedChange = onToggleSkipSepolicy)
            }
            HorizontalDivider()
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                    Text(
                        if (isZh) "不加载 rs_vfs.ko（实验性）" else "Skip rs_vfs.ko (Experimental)",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium
                    )
                    Text(
                        if (isZh) "跳过 VFS 重定向、内核隐藏与白名单 SU 驱动（若已加载会自动卸载）"
                        else "Skip VFS redirect, stealth and SU whitelist driver",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                Switch(checked = skipVfs, onCheckedChange = onToggleSkipVfs)
            }
            HorizontalDivider()
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(stringResource(R.string.su_path_title), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                    Text(suPath.ifEmpty { stringResource(R.string.su_auto_apply) }, style = MaterialTheme.typography.bodySmall)
                }
                TextButton(onClick = onChangeSu) { Text(stringResource(R.string.su_change)) }
            }
        }
    }

    Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.settings_logs_title), style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(2.dp)) {
                    TextButton(onClick = onExportReport, contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)) {
                        Text(if (isZh) "导出报告" else "Export", fontSize = 12.sp)
                    }
                    TextButton(onClick = onClearLogs, contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)) {
                        Text(if (isZh) "清空" else "Clear", fontSize = 12.sp)
                    }
                    TextButton(onClick = onCopyLogs, enabled = logsText.isNotBlank(), contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)) {
                        Text(stringResource(R.string.copy), fontSize = 12.sp)
                    }
                    TextButton(onClick = onRefreshLogs, contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)) {
                        Text(stringResource(R.string.btn_refresh_logs), fontSize = 12.sp)
                    }
                }
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                    Text(
                        if (isZh) "实时黑匣子日志" else "Live Flight Recorder",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.Medium
                    )
                    Text(
                        if (isZh) "关键步骤事前 fsync 落盘，硬重启/恐慌后仍可定位最后断点（仅存私有目录，不写 /sdcard）"
                        else "fsync before critical steps to pinpoint panics/reboots (private storage only)",
                        style = MaterialTheme.typography.bodySmall,
                        fontSize = 11.sp,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f)
                    )
                }
                Switch(checked = traceLogEnabled, onCheckedChange = onToggleTraceLog)
            }
            HorizontalDivider()
            SelectionContainer {
                Text(
                    text = logsText.ifBlank { stringResource(R.string.logs_empty) },
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    lineHeight = 15.sp,
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState())
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ModuleInstallScreen(
    state: InstallUiState,
    canSoftReboot: Boolean,
    onCopy: () -> Unit,
    onSoftReboot: () -> Unit,
    onClose: () -> Unit
) {
    val isZh = remember { Locale.getDefault().language == "zh" }
    val scrollState = rememberScrollState()

    BackHandler(enabled = true) {
        if (!state.running) onClose()
    }

    LaunchedEffect(state.lines.size) {
        scrollState.animateScrollTo(scrollState.maxValue)
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            if (isZh) "安装模块" else "Installing Module",
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1
                        )
                        if (state.modName.isNotBlank()) {
                            Text(
                                state.modName,
                                style = MaterialTheme.typography.bodySmall,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f)
                            )
                        }
                    }
                },
                actions = {
                    when {
                        state.running -> CircularProgressIndicator(
                            modifier = Modifier.padding(end = 16.dp).size(20.dp),
                            strokeWidth = 2.dp
                        )
                        state.success == true -> Icon(
                            Icons.Rounded.CheckCircle,
                            contentDescription = null,
                            tint = Color(0xFFA5D6A7),
                            modifier = Modifier.padding(end = 16.dp)
                        )
                        else -> Icon(
                            Icons.Rounded.Error,
                            contentDescription = null,
                            tint = Color(0xFFEF9A9A),
                            modifier = Modifier.padding(end = 16.dp)
                        )
                    }
                }
            )
        },
        bottomBar = {
            Surface(tonalElevation = 2.dp) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .navigationBarsPadding()
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    if (state.running) {
                        OutlinedButton(
                            enabled = !state.cancelled,
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = Color(0xFFEF9A9A)),
                            onClick = state.onCancel,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                if (state.cancelled) {
                                    if (isZh) "正在停止..." else "Stopping..."
                                } else {
                                    if (isZh) "停止安装" else "Stop"
                                }
                            )
                        }
                    } else {
                        OutlinedButton(
                            enabled = state.lines.isNotEmpty(),
                            onClick = onCopy
                        ) {
                            Text(stringResource(R.string.copy))
                        }
                        if (state.success == true && canSoftReboot) {
                            FilledTonalButton(onClick = onSoftReboot) {
                                Text(stringResource(R.string.reboot_soft))
                            }
                        }
                        Spacer(Modifier.weight(1f))
                        Button(onClick = onClose) {
                            Text(if (isZh) "完成" else "Done")
                        }
                    }
                }
            }
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            if (state.running) {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)
                ) {
                    Text(
                        if (isZh) "安装进行中 — 若日志提示按音量键选择，请直接按手机实体音量 + / - 键"
                        else "Installing — if prompted, press physical Volume + / - keys",
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)
                    )
                }
            }
            Surface(
                modifier = Modifier.fillMaxWidth().weight(1f),
                shape = RoundedCornerShape(14.dp),
                color = Color(0xFF0B0D10)
            ) {
                SelectionContainer {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .verticalScroll(scrollState)
                            .padding(12.dp)
                    ) {
                        Text(
                            text = state.lines.joinToString("\n"),
                            color = Color(0xFFE0E6ED),
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.5.sp,
                            lineHeight = 16.sp
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun InfoRow(label: String, value: String) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f))
        Text(value, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
    }
}
