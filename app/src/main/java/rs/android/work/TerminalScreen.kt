package rs.android.work

import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.Send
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
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.OutputStream

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TerminalScreen(onClose: () -> Unit) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()
    val scrollState = rememberScrollState()

    var outputText by remember { mutableStateOf("") }
    var inputCmd by remember { mutableStateOf("") }
    var procRef by remember { mutableStateOf<Process?>(null) }
    var stdinRef by remember { mutableStateOf<OutputStream?>(null) }
    var sessionNonce by remember { mutableIntStateOf(0) }
    var alive by remember { mutableStateOf(false) }

    fun appendOut(chunk: String) {
        val combined = outputText + chunk
        outputText = if (combined.length > 48 * 1024) combined.takeLast(48 * 1024) else combined
    }

    fun startShell() {
        runCatching { procRef?.destroyForcibly() }
        procRef = null
        stdinRef = null
        alive = false

        val su = RootShell.activeSuPath
        if (su == null) {
            appendOut("[err] su unavailable\n")
            return
        }
        Thread {
            try {
                val p = ProcessBuilder(su)
                    .redirectErrorStream(true)
                    .start()
                val os = p.outputStream
                val initScript =
                    "unset LD_PRELOAD LD_LIBRARY_PATH\n" +
                    "export PATH=/data/adb/.rs_bin:${RootShell.shQuote("${RzManager.getPayloadDir(context)}/shims")}:/system/bin:/system/xbin:/vendor/bin:\$PATH\n" +
                    "if [ -x /system/bin/runcon ] && printf '%s' 'u:r:rs_core:s0' >/sys/fs/selinux/context 2>/dev/null; then " +
                    "exec /system/bin/runcon u:r:rs_core:s0 /system/bin/sh; else exec /system/bin/sh; fi\n"
                os.write(initScript.toByteArray(Charsets.UTF_8))
                os.flush()

                scope.launch(Dispatchers.Main) {
                    procRef = p
                    stdinRef = os
                    alive = true
                    appendOut("=== RootShell Session (rs_core) ===\n")
                }

                val buf = ByteArray(4096)
                val ins = p.inputStream
                while (true) {
                    val n = ins.read(buf)
                    if (n <= 0) break
                    val txt = String(buf, 0, n, Charsets.UTF_8)
                    scope.launch(Dispatchers.Main) { appendOut(txt) }
                }
                val rc = runCatching { p.waitFor() }.getOrDefault(-1)
                scope.launch(Dispatchers.Main) {
                    alive = false
                    appendOut("\n[session exited: $rc]\n")
                }
            } catch (e: Exception) {
                scope.launch(Dispatchers.Main) {
                    alive = false
                    appendOut("\n[err] ${e.message}\n")
                }
            }
        }.start()
    }

    fun sendCmd(cmd: String) {
        val clean = cmd.trim()
        if (clean.isEmpty()) return
        val os = stdinRef
        if (os == null || !alive) {
            Toast.makeText(context, context.getString(R.string.term_not_running), Toast.LENGTH_SHORT).show()
            return
        }
        appendOut("# $clean\n")
        inputCmd = ""
        scope.launch(Dispatchers.IO) {
            runCatching {
                os.write("$clean\n".toByteArray(Charsets.UTF_8))
                os.flush()
            }.onFailure { err ->
                withContext(Dispatchers.Main) {
                    alive = false
                    appendOut("[write err] ${err.message}\n")
                }
            }
        }
    }

    LaunchedEffect(sessionNonce) { startShell() }
    LaunchedEffect(outputText) { scrollState.animateScrollTo(scrollState.maxValue) }

    DisposableEffect(Unit) {
        onDispose {
            runCatching { procRef?.destroyForcibly() }
            procRef = null
            stdinRef = null
        }
    }

    BackHandler { onClose() }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.btn_terminal)) },
                navigationIcon = {
                    IconButton(onClick = onClose) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = stringResource(R.string.back))
                    }
                },
                actions = {
                    IconButton(onClick = { outputText = "" }) {
                        Icon(Icons.Rounded.DeleteSweep, contentDescription = stringResource(R.string.term_clear))
                    }
                    IconButton(onClick = {
                        if (outputText.isNotEmpty()) {
                            clipboard.setText(AnnotatedString(outputText))
                            Toast.makeText(context, context.getString(R.string.copied), Toast.LENGTH_SHORT).show()
                        }
                    }) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = stringResource(R.string.copy))
                    }
                    IconButton(onClick = { sessionNonce++ }) {
                        Icon(Icons.Rounded.Refresh, contentDescription = stringResource(R.string.term_restart))
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .imePadding()
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                listOf("id", "getenforce", "dmesg | grep rs_vfs | tail -n 10", "ps -eZ | grep -E 'rs_|zygisk'").forEach { quick ->
                    AssistChip(
                        onClick = { sendCmd(quick) },
                        label = { Text(quick, fontSize = 11.sp, fontFamily = FontFamily.Monospace) }
                    )
                }
            }

            Surface(
                modifier = Modifier.weight(1f).fillMaxWidth(),
                color = Color(0xFF0C0E12),
                shape = MaterialTheme.shapes.medium
            ) {
                SelectionContainer {
                    Text(
                        text = outputText.ifEmpty { stringResource(R.string.term_hint_ready) },
                        color = Color(0xFFD6DCE5),
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        lineHeight = 16.sp,
                        modifier = Modifier
                            .fillMaxSize()
                            .verticalScroll(scrollState)
                            .horizontalScroll(rememberScrollState())
                            .padding(12.dp)
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedTextField(
                    value = inputCmd,
                    onValueChange = { inputCmd = it },
                    singleLine = true,
                    textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 13.sp),
                    placeholder = { Text(stringResource(R.string.term_input_hint)) },
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
                    keyboardActions = KeyboardActions(onSend = { sendCmd(inputCmd) }),
                    modifier = Modifier.weight(1f)
                )
                FilledIconButton(
                    onClick = { sendCmd(inputCmd) },
                    enabled = alive && inputCmd.isNotBlank()
                ) {
                    Icon(Icons.AutoMirrored.Rounded.Send, contentDescription = stringResource(R.string.term_send))
                }
            }
        }
    }
}
