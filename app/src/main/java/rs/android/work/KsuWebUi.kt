package rs.android.work

import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import androidx.core.content.pm.PackageInfoCompat
import android.graphics.Bitmap
import android.graphics.Canvas
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.view.ViewGroup
import android.webkit.ConsoleMessage
import android.webkit.JavascriptInterface
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

private const val DEFAULT_INSETS_CSS = """
:root {
  --window-inset-top: 0px;
  --window-inset-bottom: 0px;
  --window-inset-left: 0px;
  --window-inset-right: 0px;
  --top-inset: 0px;
  --bottom-inset: 0px;
  --left-inset: 0px;
  --right-inset: 0px;
}
"""

private val JS_IDENT_REGEX = Regex("^[A-Za-z_\$][A-Za-z0-9_\$]*(\\.[A-Za-z_\$][A-Za-z0-9_\$]*)*$")
private val ENV_KEY_REGEX = Regex("^[A-Za-z_][A-Za-z0-9_]*$")
private const val SPAWN_ENV_PREFIX =
    "unset LD_PRELOAD LD_LIBRARY_PATH; export PATH=/system/bin:/system/xbin:/vendor/bin:\$PATH; "

private fun wrapWithOptions(cmd: String, optionsJson: String?): String {
    if (optionsJson.isNullOrBlank()) return cmd
    return runCatching {
        val obj = JSONObject(optionsJson)
        val prefix = StringBuilder()
        val env = obj.optJSONObject("env")
        if (env != null) {
            val keys = env.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                if (ENV_KEY_REGEX.matches(k)) {
                    prefix.append("export ")
                        .append(k)
                        .append('=')
                        .append(RootShell.shQuote(env.optString(k, "")))
                        .append("; ")
                }
            }
        }
        val cwd = obj.optString("cwd", "")
        if (cwd.isNotEmpty()) {
            prefix.append("cd ").append(RootShell.shQuote(cwd)).append(" && ")
        }
        prefix.append(cmd).toString()
    }.getOrDefault(cmd)
}

private class KsuWebUiBridge(
    private val context: Context,
    private val webView: WebView,
    private val moduleId: String,
    private val recordDiag: (String) -> Unit
) {
    private val mainHandler = Handler(Looper.getMainLooper())
    private val activeProcs = ConcurrentHashMap<String, Process>()

    @Volatile
    private var destroyed = false

    fun dispose() {
        destroyed = true
        activeProcs.values.forEach { runCatching { it.destroyForcibly() } }
        activeProcs.clear()
        mainHandler.removeCallbacksAndMessages(null)
    }

    private fun evalJs(js: String) {
        if (destroyed) return
        mainHandler.post {
            if (!destroyed) webView.evaluateJavascript(js, null)
        }
    }

    private fun streamPipe(stream: InputStream, cbName: String, channel: String) {
        val buf = ByteArray(8192)
        runCatching {
            stream.use { ins ->
                while (!destroyed) {
                    val n = ins.read(buf)
                    if (n <= 0) break
                    val chunk = String(buf, 0, n, Charsets.UTF_8)
                    val qCb = JSONObject.quote(cbName)
                    val qChunk = JSONObject.quote(chunk)
                    evalJs("if (window[$qCb] && window[$qCb].$channel) { window[$qCb].$channel.emit('data', $qChunk); }")
                }
            }
        }
    }

    @JavascriptInterface
    fun exec(cmd: String): String {
        val res = RootShell.exec(cmd, 15000L)
        recordDiag("exec1(${cmd.take(60)}) -> rc=${res.code} len=${res.stdout.length}")
        return res.stdout
    }

    @JavascriptInterface
    fun exec(cmd: String, options: String?): String {
        val res = RootShell.exec(wrapWithOptions(cmd, options), 15000L)
        recordDiag("exec2(${cmd.take(60)}) -> rc=${res.code} len=${res.stdout.length}")
        return res.stdout
    }

    @JavascriptInterface
    fun exec(cmd: String, options: String?, callbackFunc: String) {
        if (!JS_IDENT_REGEX.matches(callbackFunc)) {
            recordDiag("exec3 blocked invalid callback: ${callbackFunc.take(40)}")
            return
        }
        Thread {
            val res = RootShell.exec(wrapWithOptions(cmd, options), 20000L)
            recordDiag("exec3(${cmd.take(60)}) -> rc=${res.code} len=${res.stdout.length}")
            val js = "if (typeof $callbackFunc === 'function') { " +
                "$callbackFunc(${res.code}, ${JSONObject.quote(res.stdout)}, ${JSONObject.quote(res.stderr)}); }"
            evalJs(js)
        }.start()
    }

    @JavascriptInterface
    fun spawn(cmd: String, argsJson: String?, optionsJson: String?, callbackFunc: String) {
        if (!JS_IDENT_REGEX.matches(callbackFunc)) {
            recordDiag("spawn blocked invalid callback: ${callbackFunc.take(40)}")
            return
        }
        val su = RootShell.activeSuPath
        val qCb = JSONObject.quote(callbackFunc)
        if (su == null) {
            recordDiag("spawn failed: no su")
            evalJs("if (window[$qCb]) { window[$qCb].emit('exit', -1); }")
            return
        }
        Thread {
            val fullArgs = StringBuilder(RootShell.shQuote(cmd))
            if (!argsJson.isNullOrBlank()) {
                runCatching {
                    val arr = JSONArray(argsJson)
                    for (i in 0 until arr.length()) {
                        fullArgs.append(' ').append(RootShell.shQuote(arr.optString(i, "")))
                    }
                }
            }
            val wrappedCmd = SPAWN_ENV_PREFIX + wrapWithOptions(fullArgs.toString(), optionsJson)
            recordDiag("spawn(${cmd.take(40)}) started")
            var rc = -1
            try {
                val p = ProcessBuilder(su, "-c", wrappedCmd).start()
                activeProcs[callbackFunc] = p
                val tOut = Thread { streamPipe(p.inputStream, callbackFunc, "stdout") }
                val tErr = Thread { streamPipe(p.errorStream, callbackFunc, "stderr") }
                tOut.start()
                tErr.start()

                val finished = p.waitFor(60000L, TimeUnit.MILLISECONDS)
                if (!finished) {
                    p.destroyForcibly()
                    tOut.join(500)
                    tErr.join(500)
                    rc = -2
                } else {
                    tOut.join(2000)
                    tErr.join(2000)
                    rc = p.exitValue()
                }
            } catch (e: Exception) {
                recordDiag("spawn(${cmd.take(40)}) err=${e.message}")
                val qErr = JSONObject.quote((e.message ?: "spawn exception") + "\n")
                evalJs("if (window[$qCb] && window[$qCb].stderr) { window[$qCb].stderr.emit('data', $qErr); }")
            } finally {
                activeProcs.remove(callbackFunc)
            }
            recordDiag("spawn(${cmd.take(40)}) -> rc=$rc")
            evalJs("if (window[$qCb]) { window[$qCb].emit('exit', $rc); }")
        }.start()
    }

    @JavascriptInterface
    fun toast(msg: String) {
        if (destroyed) return
        recordDiag("toast: $msg")
        mainHandler.post { Toast.makeText(context, msg, Toast.LENGTH_SHORT).show() }
    }

    @Suppress("UNUSED_PARAMETER")
    @JavascriptInterface
    fun fullScreen(enable: Boolean) {}

    @Suppress("UNUSED_PARAMETER")
    @JavascriptInterface
    fun enableEdgeToEdge(enable: Boolean) {}

    @Suppress("UNUSED_PARAMETER")
    @JavascriptInterface
    fun enableInsets(enable: Boolean) {}

    @JavascriptInterface
    fun moduleInfo(): String = JSONObject()
        .put("moduleDir", "/data/adb/modules/$moduleId")
        .put("id", moduleId)
        .toString()

    @JavascriptInterface
    fun listPackages(type: String): String {
        val flag = when (type.lowercase()) {
            "user" -> "-3"
            "system" -> "-s"
            else -> ""
        }
        val res = RootShell.exec("pm list packages $flag", 15000L)
        val arr = JSONArray()
        if (res.code == 0) {
            res.stdout.lines()
                .mapNotNull { it.trim().removePrefix("package:").takeIf { s -> s.isNotEmpty() && !s.contains(' ') } }
                .distinct()
                .sorted()
                .forEach { arr.put(it) }
        }
        recordDiag("listPackages($type) -> ${arr.length()}")
        return arr.toString()
    }

    @JavascriptInterface
    fun getPackagesInfo(packageNamesJson: String): String {
        val pm = context.packageManager
        val out = JSONArray()
        runCatching {
            val arr = JSONArray(packageNamesJson)
            for (i in 0 until arr.length()) {
                val pkg = arr.optString(i, "")
                if (pkg.isEmpty()) continue
                runCatching {
                    val pi = pm.getPackageInfo(pkg, 0)
                    val ai = pi.applicationInfo
                    val vCode = PackageInfoCompat.getLongVersionCode(pi)
                    val isSys = ai != null && (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                    out.put(
                        JSONObject()
                            .put("packageName", pkg)
                            .put("versionName", pi.versionName ?: "")
                            .put("versionCode", vCode)
                            .put("appLabel", ai?.loadLabel(pm)?.toString() ?: pkg)
                            .put("isSystem", isSys)
                            .put("uid", ai?.uid ?: -1)
                    )
                }
            }
        }
        recordDiag("getPackagesInfo -> ${out.length()}")
        return out.toString()
    }
}

private fun loadAppIconPng(context: Context, pkg: String): ByteArray? {
    return runCatching {
        val drawable = context.packageManager.getApplicationIcon(pkg)
        val w = drawable.intrinsicWidth.coerceAtLeast(1).coerceAtMost(128)
        val h = drawable.intrinsicHeight.coerceAtLeast(1).coerceAtMost(128)
        val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bmp)
        drawable.setBounds(0, 0, w, h)
        drawable.draw(canvas)
        ByteArrayOutputStream().use {
            bmp.compress(Bitmap.CompressFormat.PNG, 90, it)
            bmp.recycle()
            it.toByteArray()
        }
    }.getOrNull()
}

private fun guessMimeAndEncoding(path: String): Pair<String, String?> {
    return when (path.substringAfterLast('.', "").lowercase()) {
        "html", "htm" -> "text/html" to "UTF-8"
        "js", "mjs" -> "application/javascript" to "UTF-8"
        "css" -> "text/css" to "UTF-8"
        "json", "map" -> "application/json" to "UTF-8"
        "svg" -> "image/svg+xml" to "UTF-8"
        "txt", "csv" -> "text/plain" to "UTF-8"
        "xml" -> "application/xml" to "UTF-8"
        "png" -> "image/png" to null
        "jpg", "jpeg" -> "image/jpeg" to null
        "webp" -> "image/webp" to null
        "gif" -> "image/gif" to null
        "woff2" -> "font/woff2" to null
        "woff" -> "font/woff" to null
        "ttf" -> "font/ttf" to null
        "otf" -> "font/otf" to null
        "ico" -> "image/x-icon" to null
        "wasm" -> "application/wasm" to null
        else -> "application/octet-stream" to null
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@SuppressLint("SetJavaScriptEnabled")
@Composable
fun WebUiScreen(
    title: String,
    moduleId: String,
    localDir: File,
    onClose: () -> Unit
) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val webViewRef = remember { arrayOfNulls<WebView>(1) }
    val bridgeRef = remember { arrayOfNulls<KsuWebUiBridge>(1) }
    val rootCanonical = remember(localDir) { localDir.canonicalPath + File.separator }
    val diagLogs = remember { mutableListOf<String>() }
    var diagDialogText by remember { mutableStateOf<String?>(null) }
    var pendingFileCb by remember { mutableStateOf<ValueCallback<Array<Uri>>?>(null) }

    val fileChooserLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val uris = WebChromeClient.FileChooserParams.parseResult(result.resultCode, result.data)
        pendingFileCb?.onReceiveValue(uris)
        pendingFileCb = null
    }

    fun addDiag(line: String) {
        Log.e("RzWebUI", line)
        synchronized(diagLogs) {
            while (diagLogs.size >= 60) diagLogs.removeAt(0)
            diagLogs.add(line)
        }
    }

    fun snapshotDiag(): String = synchronized(diagLogs) { diagLogs.joinToString("\n") }

    DisposableEffect(Unit) {
        onDispose {
            pendingFileCb?.onReceiveValue(null)
            pendingFileCb = null
            bridgeRef[0]?.dispose()
            bridgeRef[0] = null
            webViewRef[0]?.destroy()
            webViewRef[0] = null
        }
    }

    BackHandler {
        val wv = webViewRef[0]
        if (wv != null && wv.canGoBack()) wv.goBack() else onClose()
    }

    diagDialogText?.let { txt ->
        AlertDialog(
            onDismissRequest = { diagDialogText = null },
            title = { Text(stringResource(R.string.webui_diag_title)) },
            text = {
                SelectionContainer {
                    Text(
                        txt,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        lineHeight = 15.sp,
                        modifier = Modifier
                            .heightIn(max = 380.dp)
                            .verticalScroll(rememberScrollState())
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = {
                    clipboard.setText(AnnotatedString(txt))
                    Toast.makeText(context, context.getString(R.string.webui_diag_copied), Toast.LENGTH_SHORT).show()
                }) { Text(stringResource(R.string.copy)) }
            },
            confirmButton = {
                TextButton(onClick = { diagDialogText = null }) { Text(stringResource(R.string.close)) }
            }
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(title, maxLines = 1) },
                navigationIcon = {
                    IconButton(onClick = onClose) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = stringResource(R.string.back))
                    }
                },
                actions = {
                    IconButton(onClick = {
                        val wv = webViewRef[0]
                        if (wv == null) {
                            diagDialogText = snapshotDiag()
                        } else {
                            wv.evaluateJavascript(
                                "(function(){var r=document.querySelector('#app')||document.querySelector('#page_content')||document.body;" +
                                    "var b=r?r.getBoundingClientRect():null;" +
                                    "var cs=getComputedStyle(document.body);" +
                                    "return JSON.stringify({url:location.href,ready:document.readyState," +
                                    "bodyH:document.body.getBoundingClientRect().height," +
                                    "rootH:b?b.height:-1,rootW:b?b.width:-1,children:r?r.children.length:-1," +
                                    "bg:cs.backgroundColor,color:cs.color,insetTop:cs.getPropertyValue('--window-inset-top')," +
                                    "html:(r?r.innerHTML:'').slice(0,800)});})()"
                            ) { domJson ->
                                val prettyDom = runCatching {
                                    JSONObject(JSONObject("{\"x\":$domJson}").getString("x")).toString(2)
                                }.getOrDefault(domJson)
                                diagDialogText = "=== DOM ===\n$prettyDom\n\n=== EVENTS ===\n${snapshotDiag()}"
                            }
                        }
                    }) {
                        Icon(Icons.Rounded.Info, contentDescription = stringResource(R.string.diag))
                    }
                }
            )
        }
    ) { padding ->
        AndroidView(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
            factory = { ctx ->
                WebView(ctx).apply {
                    layoutParams = ViewGroup.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT
                    )
                    webViewRef[0] = this
                    setBackgroundColor(0xFF101216.toInt())
                    settings.javaScriptEnabled = true
                    settings.domStorageEnabled = true
                    settings.databaseEnabled = true
                    settings.allowFileAccess = false
                    settings.allowContentAccess = false
                    @Suppress("DEPRECATION")
                    settings.allowFileAccessFromFileURLs = false
                    @Suppress("DEPRECATION")
                    settings.allowUniversalAccessFromFileURLs = false
                    settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW

                    val bridge = KsuWebUiBridge(context, this, moduleId, ::addDiag)
                    bridgeRef[0] = bridge
                    addJavascriptInterface(bridge, "ksu")

                    webChromeClient = object : WebChromeClient() {
                        override fun onConsoleMessage(msg: ConsoleMessage): Boolean {
                            addDiag("[${msg.messageLevel()}] ${msg.message()} (${msg.sourceId()}:${msg.lineNumber()})")
                            return true
                        }

                        override fun onShowFileChooser(
                            view: WebView?,
                            filePathCallback: ValueCallback<Array<Uri>>?,
                            fileChooserParams: FileChooserParams?
                        ): Boolean {
                            pendingFileCb?.onReceiveValue(null)
                            pendingFileCb = filePathCallback ?: return false
                            val intent = runCatching { fileChooserParams?.createIntent() }.getOrNull()
                                ?: Intent(Intent.ACTION_GET_CONTENT).apply {
                                    addCategory(Intent.CATEGORY_OPENABLE)
                                    type = "*/*"
                                }
                            return try {
                                fileChooserLauncher.launch(intent)
                                true
                            } catch (_: ActivityNotFoundException) {
                                pendingFileCb?.onReceiveValue(null)
                                pendingFileCb = null
                                false
                            }
                        }
                    }

                    webViewClient = object : WebViewClient() {
                        override fun onReceivedError(
                            view: WebView?,
                            request: WebResourceRequest?,
                            error: WebResourceError?
                        ) {
                            addDiag("ERR url=${request?.url} code=${error?.errorCode} desc=${error?.description}")
                        }

                        override fun onReceivedHttpError(
                            view: WebView?,
                            request: WebResourceRequest?,
                            errorResponse: WebResourceResponse?
                        ) {
                            addDiag("HTTP_${errorResponse?.statusCode} url=${request?.url}")
                        }

                        override fun onPageFinished(view: WebView?, url: String?) {
                            addDiag("onPageFinished: $url")
                        }

                        override fun shouldInterceptRequest(
                            view: WebView?,
                            request: WebResourceRequest?
                        ): WebResourceResponse? {
                            val url = request?.url ?: return null

                            if (url.scheme == "ksu" && url.host == "icon") {
                                val pkg = url.path?.trimStart('/') ?: ""
                                val png = if (pkg.isNotEmpty()) loadAppIconPng(context, pkg) else null
                                return if (png != null) {
                                    WebResourceResponse("image/png", null, ByteArrayInputStream(png))
                                } else {
                                    addDiag("404 ksu://icon/$pkg")
                                    WebResourceResponse(
                                        "text/plain",
                                        "UTF-8",
                                        404,
                                        "Not Found",
                                        emptyMap(),
                                        ByteArrayInputStream(ByteArray(0))
                                    )
                                }
                            }

                            if (url.path == "/internal/colors.css" &&
                                (url.host == "rs.local" || url.host == "mui.kernelsu.org")
                            ) {
                                return WebResourceResponse(
                                    "text/css",
                                    "UTF-8",
                                    ByteArrayInputStream("/* rs internal colors */\n".toByteArray())
                                )
                            }

                            if (url.path == "/internal/insets.css" &&
                                (url.host == "rs.local" || url.host == "mui.kernelsu.org")
                            ) {
                                return WebResourceResponse(
                                    "text/css",
                                    "UTF-8",
                                    ByteArrayInputStream(DEFAULT_INSETS_CSS.toByteArray())
                                )
                            }

                            if (url.host != "rs.local") return null
                            var rel = url.path?.trimStart('/') ?: ""
                            if (rel.isEmpty()) rel = "index.html"
                            val target = File(localDir, rel).canonicalFile
                            if (!target.path.startsWith(rootCanonical) || !target.isFile) {
                                addDiag("404 local: $rel")
                                return WebResourceResponse(
                                    "text/plain",
                                    "UTF-8",
                                    404,
                                    "Not Found",
                                    emptyMap(),
                                    ByteArrayInputStream("Not Found: $rel".toByteArray())
                                )
                            }
                            return try {
                                val (mime, enc) = guessMimeAndEncoding(rel)
                                WebResourceResponse(mime, enc, FileInputStream(target))
                            } catch (_: Exception) {
                                null
                            }
                        }
                    }
                    addDiag("loadUrl https://rs.local/index.html ($moduleId)")
                    loadUrl("https://rs.local/index.html")
                }
            }
        )
    }
}