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
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.util.Locale

private data class TermStyle(
    val fg: Color = Color(0xFFD6DCE5),
    val bg: Color? = null,
    val bold: Boolean = false
)

private data class TermCell(
    val ch: Char = ' ',
    val style: TermStyle = TermStyle()
)

private class VtTerminalBuffer(initialCols: Int = 80, initialRows: Int = 24) {
    private val lock = Any()
    private var cols = initialCols.coerceIn(20, 400)
    private var rows = initialRows.coerceIn(6, 200)

    private var screen = Array(rows) { Array(cols) { TermCell() } }
    private var scrollback = ArrayDeque<Array<TermCell>>()
    private var altBackup: Array<Array<TermCell>>? = null
    private var altCursorX = 0
    private var altCursorY = 0
    private var inAlt = false

    private var cx = 0
    private var cy = 0
    private var savedX = 0
    private var savedY = 0
    private var scrollTop = 0
    private var scrollBottom = rows - 1
    private var style = TermStyle()

    private var parseState = 0 // 0=normal, 1=ESC, 2=CSI, 3=OSC, 4=OSC_ESC, 5=CHARSET
    private val csiBuf = StringBuilder()

    private val utf8Decoder = Charsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPLACE)
        .onUnmappableCharacter(CodingErrorAction.REPLACE)
    private var pendingBytes = ByteArray(0)

    private val fgPalette = arrayOf(
        Color(0xFF282C34), Color(0xFFE06C75), Color(0xFF98C379), Color(0xFFE5C07B),
        Color(0xFF61AFEF), Color(0xFFC678DD), Color(0xFF56B6C2), Color(0xFFD6DCE5)
    )
    private val fgBright = arrayOf(
        Color(0xFF5C6370), Color(0xFFFF7A85), Color(0xFFB5E890), Color(0xFFFFD88A),
        Color(0xFF79C0FF), Color(0xFFDF9BF7), Color(0xFF73DACA), Color(0xFFFFFFFF)
    )

    fun resize(newCols: Int, newRows: Int) {
        synchronized(lock) {
            val nc = newCols.coerceIn(20, 400)
            val nr = newRows.coerceIn(6, 200)
            if (nc == cols && nr == rows) return
            val next = Array(nr) { r ->
                Array(nc) { c ->
                    if (r < rows && c < cols) screen[r][c] else TermCell()
                }
            }
            screen = next
            cols = nc
            rows = nr
            cx = cx.coerceIn(0, cols - 1)
            cy = cy.coerceIn(0, rows - 1)
            scrollTop = 0
            scrollBottom = rows - 1
        }
    }

    fun clearAll() {
        synchronized(lock) {
            scrollback.clear()
            for (r in 0 until rows) {
                for (c in 0 until cols) screen[r][c] = TermCell()
            }
            cx = 0
            cy = 0
        }
    }

    fun feedBytes(bytes: ByteArray, len: Int) {
        if (len <= 0) return
        val combined = if (pendingBytes.isEmpty()) {
            ByteBuffer.wrap(bytes, 0, len)
        } else {
            val all = ByteArray(pendingBytes.size + len)
            System.arraycopy(pendingBytes, 0, all, 0, pendingBytes.size)
            System.arraycopy(bytes, 0, all, pendingBytes.size, len)
            ByteBuffer.wrap(all)
        }
        val out = CharBuffer.allocate(combined.remaining() + 4)
        utf8Decoder.decode(combined, out, false)
        pendingBytes = if (combined.hasRemaining()) {
            val rem = ByteArray(combined.remaining())
            combined.get(rem)
            rem
        } else {
            ByteArray(0)
        }
        out.flip()
        synchronized(lock) {
            while (out.hasRemaining()) {
                processChar(out.get())
            }
        }
    }

    private fun pushLineToScrollback(line: Array<TermCell>) {
        if (inAlt) return
        scrollback.addLast(line.copyOf())
        while (scrollback.size > 600) scrollback.removeFirst()
    }

    private fun scrollUp(top: Int = scrollTop, bottom: Int = scrollBottom) {
        if (top >= bottom || top < 0 || bottom >= rows) return
        if (top == 0 && bottom == rows - 1) {
            pushLineToScrollback(screen[0])
        }
        for (r in top until bottom) {
            screen[r] = screen[r + 1]
        }
        screen[bottom] = Array(cols) { TermCell(' ', TermStyle(bg = style.bg)) }
    }

    private fun scrollDown(top: Int = scrollTop, bottom: Int = scrollBottom) {
        if (top >= bottom || top < 0 || bottom >= rows) return
        for (r in bottom downTo top + 1) {
            screen[r] = screen[r - 1]
        }
        screen[top] = Array(cols) { TermCell(' ', TermStyle(bg = style.bg)) }
    }

    private fun newLine() {
        if (cy == scrollBottom) {
            scrollUp()
        } else if (cy < rows - 1) {
            cy++
        }
    }

    private fun putChar(ch: Char) {
        if (cx >= cols) {
            cx = 0
            newLine()
        }
        screen[cy][cx] = TermCell(ch, style)
        cx++
    }

    private fun processChar(ch: Char) {
        when (parseState) {
            1 -> { // ESC
                when (ch) {
                    '[' -> { parseState = 2; csiBuf.clear() }
                    ']' -> parseState = 3
                    '(', ')', '*', '+' -> parseState = 5
                    '7' -> { savedX = cx; savedY = cy; parseState = 0 }
                    '8' -> { cx = savedX.coerceIn(0, cols - 1); cy = savedY.coerceIn(0, rows - 1); parseState = 0 }
                    'M' -> {
                        if (cy == scrollTop) scrollDown() else if (cy > 0) cy--
                        parseState = 0
                    }
                    'D' -> { newLine(); parseState = 0 }
                    'E' -> { cx = 0; newLine(); parseState = 0 }
                    'c' -> { clearAll(); style = TermStyle(); parseState = 0 }
                    else -> parseState = 0
                }
            }
            2 -> { // CSI
                if (ch.code in 0x40..0x7E) {
                    handleCsi(csiBuf.toString(), ch)
                    parseState = 0
                } else {
                    if (csiBuf.length < 64) csiBuf.append(ch)
                }
            }
            3 -> { // OSC
                if (ch == '\u0007') parseState = 0
                else if (ch == '\u001B') parseState = 4
            }
            4 -> { // OSC ESC
                parseState = if (ch == '\\') 0 else 3
            }
            5 -> parseState = 0
            else -> {
                when (ch) {
                    '\u001B' -> parseState = 1
                    '\r' -> cx = 0
                    '\n', '\u000B', '\u000C' -> { cx = 0; newLine() }
                    '\b' -> if (cx > 0) cx--
                    '\t' -> {
                        val nextStop = ((cx / 8) + 1) * 8
                        cx = minOf(nextStop, cols - 1)
                    }
                    '\u0007', '\u0000' -> {}
                    else -> if (ch.code >= 32) putChar(ch)
                }
            }
        }
    }

    private fun handleCsi(rawParams: String, cmd: Char) {
        val isPriv = rawParams.startsWith("?")
        val clean = if (isPriv) rawParams.drop(1) else rawParams
        val parts = if (clean.isEmpty()) emptyList() else clean.split(';').map { it.toIntOrNull() }
        fun p(idx: Int, def: Int): Int = parts.getOrNull(idx) ?: def

        if (isPriv) {
            if (cmd == 'h' || cmd == 'l') {
                val enable = (cmd == 'h')
                for (code in parts) {
                    if (code == 1049 || code == 47 || code == 1047) {
                        if (enable && !inAlt) {
                            altBackup = Array(rows) { r -> screen[r].copyOf() }
                            altCursorX = cx
                            altCursorY = cy
                            inAlt = true
                            for (r in 0 until rows) for (c in 0 until cols) screen[r][c] = TermCell()
                            cx = 0; cy = 0
                        } else if (!enable && inAlt) {
                            val bk = altBackup
                            if (bk != null) {
                                for (r in 0 until minOf(rows, bk.size)) {
                                    for (c in 0 until minOf(cols, bk[r].size)) {
                                        screen[r][c] = bk[r][c]
                                    }
                                }
                            }
                            altBackup = null
                            inAlt = false
                            cx = altCursorX.coerceIn(0, cols - 1)
                            cy = altCursorY.coerceIn(0, rows - 1)
                        }
                    }
                }
            }
            return
        }

        when (cmd) {
            'A' -> cy = (cy - p(0, 1).coerceAtLeast(1)).coerceAtLeast(scrollTop)
            'B' -> cy = (cy + p(0, 1).coerceAtLeast(1)).coerceAtMost(scrollBottom)
            'C' -> cx = (cx + p(0, 1).coerceAtLeast(1)).coerceAtMost(cols - 1)
            'D' -> cx = (cx - p(0, 1).coerceAtLeast(1)).coerceAtLeast(0)
            'E' -> { cx = 0; cy = (cy + p(0, 1).coerceAtLeast(1)).coerceAtMost(scrollBottom) }
            'F' -> { cx = 0; cy = (cy - p(0, 1).coerceAtLeast(1)).coerceAtLeast(scrollTop) }
            'G', '`' -> cx = (p(0, 1) - 1).coerceIn(0, cols - 1)
            'd' -> cy = (p(0, 1) - 1).coerceIn(0, rows - 1)
            'H', 'f' -> {
                cy = (p(0, 1) - 1).coerceIn(0, rows - 1)
                cx = (p(1, 1) - 1).coerceIn(0, cols - 1)
            }
            'J' -> {
                when (p(0, 0)) {
                    0 -> {
                        for (c in cx until cols) screen[cy][c] = TermCell()
                        for (r in cy + 1 until rows) for (c in 0 until cols) screen[r][c] = TermCell()
                    }
                    1 -> {
                        for (r in 0 until cy) for (c in 0 until cols) screen[r][c] = TermCell()
                        for (c in 0..cx.coerceAtMost(cols - 1)) screen[cy][c] = TermCell()
                    }
                    2, 3 -> {
                        if (p(0, 0) == 3) scrollback.clear()
                        for (r in 0 until rows) for (c in 0 until cols) screen[r][c] = TermCell()
                    }
                }
            }
            'K' -> {
                when (p(0, 0)) {
                    0 -> for (c in cx until cols) screen[cy][c] = TermCell(' ', TermStyle(bg = style.bg))
                    1 -> for (c in 0..cx.coerceAtMost(cols - 1)) screen[cy][c] = TermCell(' ', TermStyle(bg = style.bg))
                    2 -> for (c in 0 until cols) screen[cy][c] = TermCell(' ', TermStyle(bg = style.bg))
                }
            }
            'L' -> {
                val cnt = p(0, 1).coerceIn(1, rows)
                repeat(cnt) { scrollDown(cy, scrollBottom) }
            }
            'M' -> {
                val cnt = p(0, 1).coerceIn(1, rows)
                repeat(cnt) { scrollUp(cy, scrollBottom) }
            }
            'S' -> repeat(p(0, 1).coerceIn(1, rows)) { scrollUp() }
            'T' -> repeat(p(0, 1).coerceIn(1, rows)) { scrollDown() }
            'P' -> {
                val cnt = p(0, 1).coerceIn(1, cols)
                for (c in cx until cols) {
                    screen[cy][c] = if (c + cnt < cols) screen[cy][c + cnt] else TermCell()
                }
            }
            '@' -> {
                val cnt = p(0, 1).coerceIn(1, cols)
                for (c in cols - 1 downTo cx) {
                    screen[cy][c] = if (c - cnt >= cx) screen[cy][c - cnt] else TermCell()
                }
            }
            'r' -> {
                val t = (p(0, 1) - 1).coerceIn(0, rows - 1)
                val b = (p(1, rows) - 1).coerceIn(0, rows - 1)
                if (t < b) {
                    scrollTop = t
                    scrollBottom = b
                } else {
                    scrollTop = 0
                    scrollBottom = rows - 1
                }
                cx = 0
                cy = 0
            }
            's' -> { savedX = cx; savedY = cy }
            'u' -> { cx = savedX.coerceIn(0, cols - 1); cy = savedY.coerceIn(0, rows - 1) }
            'm' -> applySgr(parts)
        }
    }

    private fun applySgr(parts: List<Int?>) {
        if (parts.isEmpty()) {
            style = TermStyle()
            return
        }
        var i = 0
        while (i < parts.size) {
            when (val code = parts[i] ?: 0) {
                0 -> style = TermStyle()
                1 -> style = style.copy(bold = true)
                22 -> style = style.copy(bold = false)
                39 -> style = style.copy(fg = Color(0xFFD6DCE5))
                49 -> style = style.copy(bg = null)
                in 30..37 -> style = style.copy(fg = fgPalette[code - 30])
                in 90..97 -> style = style.copy(fg = fgBright[code - 90])
                in 40..47 -> style = style.copy(bg = fgPalette[code - 40])
                in 100..107 -> style = style.copy(bg = fgBright[code - 100])
                38, 48 -> {
                    val mode = parts.getOrNull(i + 1) ?: 0
                    if (mode == 5) i += 2
                    else if (mode == 2) i += 4
                }
            }
            i++
        }
    }

    fun snapshot(): Pair<AnnotatedString, Boolean> {
        synchronized(lock) {
            val lines = ArrayList<Array<TermCell>>(scrollback.size + rows)
            if (!inAlt) {
                scrollback.forEach { lines.add(it) }
                var lastNonEmpty = cy.coerceIn(0, rows - 1)
                for (r in rows - 1 downTo lastNonEmpty + 1) {
                    if (screen[r].any { it.ch != ' ' }) {
                        lastNonEmpty = r
                        break
                    }
                }
                for (r in 0..lastNonEmpty) lines.add(screen[r])
            } else {
                for (r in 0 until rows) lines.add(screen[r])
            }

            val cursorRowIdx = if (inAlt) cy else (scrollback.size + cy)
            val cursorColIdx = cx.coerceIn(0, cols - 1)

            val txt = buildAnnotatedString {
                for (li in lines.indices) {
                    if (li > 0) append('\n')
                    val row = lines[li]
                    var endCol = -1
                    for (c in row.indices.reversed()) {
                        if (row[c].ch != ' ' || row[c].style.bg != null) {
                            endCol = c
                            break
                        }
                    }
                    if (li == cursorRowIdx) endCol = maxOf(endCol, cursorColIdx)
                    endCol = endCol.coerceAtMost(row.size - 1)
                    if (endCol < 0) continue

                    var runStart = 0
                    while (runStart <= endCol) {
                        val isCursor = (li == cursorRowIdx && runStart == cursorColIdx)
                        val curStyle = row[runStart].style
                        var runEnd = runStart
                        if (!isCursor) {
                            while (runEnd + 1 <= endCol &&
                                !(li == cursorRowIdx && runEnd + 1 == cursorColIdx) &&
                                row[runEnd + 1].style == curStyle
                            ) {
                                runEnd++
                            }
                        }
                        val spanStart = length
                        for (c in runStart..runEnd) append(row[c].ch)
                        val spanEnd = length
                        if (isCursor) {
                            addStyle(
                                SpanStyle(
                                    color = Color(0xFF0C0E12),
                                    background = Color(0xFF90CAF9),
                                    fontWeight = FontWeight.Bold
                                ),
                                spanStart,
                                spanEnd
                            )
                        } else if (curStyle.fg != Color(0xFFD6DCE5) || curStyle.bg != null || curStyle.bold) {
                            addStyle(
                                SpanStyle(
                                    color = curStyle.fg,
                                    background = curStyle.bg ?: Color.Unspecified,
                                    fontWeight = if (curStyle.bold) FontWeight.Bold else FontWeight.Normal
                                ),
                                spanStart,
                                spanEnd
                            )
                        }
                        runStart = runEnd + 1
                    }
                }
            }
            return txt to inAlt
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TerminalScreen(onClose: () -> Unit) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()
    val scrollState = rememberScrollState()
    val isZh = remember { Locale.getDefault().language == "zh" }
    val textMeasurer = rememberTextMeasurer()
    val density = LocalDensity.current

    var fontSizeSp by remember { mutableStateOf(9.5f) }
    val termStyle = remember(fontSizeSp) {
        TextStyle(
            fontFamily = FontFamily.Monospace,
            fontSize = fontSizeSp.sp,
            lineHeight = (fontSizeSp * 1.35f).sp
        )
    }
    val cellSizePx = remember(density, fontSizeSp) {
        val m = textMeasurer.measure("MMMMMMMMMM", style = termStyle)
        (m.size.width / 10f).coerceAtLeast(1f) to (m.size.height.toFloat()).coerceAtLeast(1f)
    }

    var cols by remember { mutableIntStateOf(64) }
    var rows by remember { mutableIntStateOf(24) }
    var mountMaster by remember { mutableStateOf(false) }
    var domainTag by remember { mutableStateOf("...") }

    val termBuf = remember { VtTerminalBuffer(64, 24) }
    var renderedText by remember { mutableStateOf(AnnotatedString("")) }
    var inAltScreen by remember { mutableStateOf(false) }
    var inputCmd by remember { mutableStateOf("") }
    val cmdHistory = remember { mutableStateListOf<String>() }
    var historyIdx by remember { mutableIntStateOf(-1) }

    var procRef by remember { mutableStateOf<Process?>(null) }
    var stdinRef by remember { mutableStateOf<OutputStream?>(null) }
    var sessionNonce by remember { mutableIntStateOf(0) }
    var alive by remember { mutableStateOf(false) }

    fun refreshSnapshot() {
        val (snap, alt) = termBuf.snapshot()
        renderedText = snap
        inAltScreen = alt
    }

    fun writeRawBytes(bytes: ByteArray) {
        val os = stdinRef
        if (os == null || !alive) {
            Toast.makeText(context, context.getString(R.string.term_not_running), Toast.LENGTH_SHORT).show()
            return
        }
        scope.launch(Dispatchers.IO) {
            runCatching {
                os.write(bytes)
                os.flush()
            }.onFailure { err ->
                withContext(Dispatchers.Main) {
                    alive = false
                    val msg = "\n[write err] ${err.message}\n".toByteArray(Charsets.UTF_8)
                    termBuf.feedBytes(msg, msg.size)
                    refreshSnapshot()
                }
            }
        }
    }

    fun notifyPtyResize(newCols: Int, newRows: Int) {
        termBuf.resize(newCols, newRows)
        refreshSnapshot()
        if (alive) {
            val seq = "\u001B]777;resize;$newRows;$newCols\u0007".toByteArray(Charsets.US_ASCII)
            scope.launch(Dispatchers.IO) {
                runCatching {
                    stdinRef?.let {
                        it.write(seq)
                        it.flush()
                    }
                }
            }
        }
    }

    fun startShell() {
        runCatching { procRef?.destroyForcibly() }
        procRef = null
        stdinRef = null
        alive = false
        termBuf.clearAll()
        termBuf.resize(cols, rows)
        refreshSnapshot()

        val su = RootShell.activeSuPath
        if (su == null) {
            val err = "[err] su unavailable\n".toByteArray(Charsets.UTF_8)
            termBuf.feedBytes(err, err.size)
            refreshSnapshot()
            return
        }

        val payloadDir = RzManager.getPayloadDir(context)
        val suStateDir = RzManager.getSuStateDir(context)
        val curCols = cols
        val curRows = rows
        val useMm = mountMaster

        Thread {
            try {
                RzManager.ensureTerminalHelper(context)
                val probeDom = RootShell.exec(
                    "if [ -x /system/bin/runcon ] && [ \"\$(/system/bin/runcon u:r:rs_core:s0 /system/bin/sh -c 'cat /proc/self/attr/current 2>/dev/null' 2>/dev/null | tr -d '\\000\\015\\n')\" = \"u:r:rs_core:s0\" ]; then echo rs_core; " +
                        "elif [ \"\$( (print -rn -- 'u:r:rs_core:s0' > /proc/self/attr/current 2>/dev/null || exit 1; exec /system/bin/sh -c 'cat /proc/self/attr/current 2>/dev/null') 2>/dev/null | tr -d '\\000\\015\\n' )\" = \"u:r:rs_core:s0\" ]; then echo rs_core; " +
                        "else cat /proc/self/attr/current 2>/dev/null | tr -d '\\000\\015\\n'; fi",
                    5000L
                ).stdout.trim().ifBlank { "root" }

                val p = ProcessBuilder(su)
                    .redirectErrorStream(true)
                    .start()
                val os = p.outputStream
                val mmFlag = if (useMm) "--mount-master " else ""
                val initScript = buildString {
                    append("unset LD_PRELOAD LD_LIBRARY_PATH\n")
                    append("SU_STATE=").append(RootShell.shQuote(suStateDir)).append('\n')
                    append("PAYLOAD=").append(RootShell.shQuote(payloadDir)).append('\n')
                    append("RS_BIN=\"\$SU_STATE/bin\"\n")
                    append("[ -d \"\$RS_BIN\" ] || RS_BIN=\"/data/adb/.rs_bin\"\n")
                    append("export PATH=\"\$RS_BIN:\$PAYLOAD/shims:/system/bin:/system/xbin:/vendor/bin:/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:\$PATH\"\n")
                    append("SUD=\"\$PAYLOAD/bin/rs_sud\"\n")
                    append("if [ -x \"\$SUD\" ]; then\n")
                    append("  PTY_ARGS=\"--pty ").append(mmFlag).append("--cols ").append(curCols).append(" --rows ").append(curRows).append(" --bin-dir \$RS_BIN:\$PAYLOAD/shims\"\n")
                    append("  if [ -x /system/bin/runcon ] && [ \"\$(/system/bin/runcon u:r:rs_core:s0 /system/bin/sh -c 'cat /proc/self/attr/current 2>/dev/null' 2>/dev/null | tr -d '\\000\\015\\n')\" = \"u:r:rs_core:s0\" ]; then\n")
                    append("    exec /system/bin/runcon u:r:rs_core:s0 \"\$SUD\" \$PTY_ARGS\n")
                    append("  elif [ \"\$( (print -rn -- 'u:r:rs_core:s0' > /proc/self/attr/current 2>/dev/null || exit 1; exec /system/bin/sh -c 'cat /proc/self/attr/current 2>/dev/null') 2>/dev/null | tr -d '\\000\\015\\n' )\" = \"u:r:rs_core:s0\" ]; then\n")
                    append("    print -rn -- 'u:r:rs_core:s0' > /proc/self/attr/current 2>/dev/null && exec \"\$SUD\" \$PTY_ARGS\n")
                    append("  else\n")
                    append("    exec \"\$SUD\" \$PTY_ARGS\n")
                    append("  fi\n")
                    append("else\n")
                    append("  exec /system/bin/sh\n")
                    append("fi\n")
                }
                os.write(initScript.toByteArray(Charsets.UTF_8))
                os.flush()

                scope.launch(Dispatchers.Main) {
                    procRef = p
                    stdinRef = os
                    alive = true
                    domainTag = probeDom
                }

                val buf = ByteArray(4096)
                val ins = p.inputStream
                while (true) {
                    val n = ins.read(buf)
                    if (n <= 0) break
                    termBuf.feedBytes(buf, n)
                    scope.launch(Dispatchers.Main) { refreshSnapshot() }
                }
                val rc = runCatching { p.waitFor() }.getOrDefault(-1)
                scope.launch(Dispatchers.Main) {
                    alive = false
                    val tail = "\n[session exited: $rc]\n".toByteArray(Charsets.UTF_8)
                    termBuf.feedBytes(tail, tail.size)
                    refreshSnapshot()
                }
            } catch (e: Exception) {
                scope.launch(Dispatchers.Main) {
                    alive = false
                    val tail = "\n[err] ${e.message}\n".toByteArray(Charsets.UTF_8)
                    termBuf.feedBytes(tail, tail.size)
                    refreshSnapshot()
                }
            }
        }.start()
    }

    fun sendLine(cmd: String) {
        val os = stdinRef
        if (os == null || !alive) {
            Toast.makeText(context, context.getString(R.string.term_not_running), Toast.LENGTH_SHORT).show()
            return
        }
        val clean = cmd.trimEnd('\r', '\n')
        if (clean.isNotEmpty() && cmdHistory.lastOrNull() != clean) {
            cmdHistory.add(clean)
            if (cmdHistory.size > 100) cmdHistory.removeAt(0)
        }
        historyIdx = -1
        inputCmd = ""
        writeRawBytes("$clean\n".toByteArray(Charsets.UTF_8))
    }

    LaunchedEffect(sessionNonce) { startShell() }
    LaunchedEffect(renderedText, inAltScreen) {
        if (!inAltScreen) scrollState.animateScrollTo(scrollState.maxValue)
    }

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
                title = {
                    Column {
                        Text(stringResource(R.string.btn_terminal), fontWeight = FontWeight.SemiBold)
                        Text(
                            "$domainTag · PTY ${cols}x${rows}${if (mountMaster) " · -M" else ""}",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            color = Color(0xFFA5D6A7)
                        )
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onClose) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = stringResource(R.string.back))
                    }
                },
                actions = {
                    FilterChip(
                        selected = mountMaster,
                        onClick = {
                            mountMaster = !mountMaster
                            sessionNonce++
                            Toast.makeText(
                                context,
                                if (isZh) "Mount Master (-M): ${if (mountMaster) "开启" else "关闭"}"
                                else "Mount Master (-M): ${if (mountMaster) "ON" else "OFF"}",
                                Toast.LENGTH_SHORT
                            ).show()
                        },
                        label = { Text("-M", fontSize = 11.sp, fontFamily = FontFamily.Monospace) }
                    )
                    IconButton(onClick = {
                        termBuf.clearAll()
                        refreshSnapshot()
                        if (alive) writeRawBytes("\u000C".toByteArray(Charsets.US_ASCII))
                    }) {
                        Icon(Icons.Rounded.DeleteSweep, contentDescription = stringResource(R.string.term_clear))
                    }
                    IconButton(onClick = {
                        val txt = renderedText.text
                        if (txt.isNotEmpty()) {
                            clipboard.setText(AnnotatedString(txt))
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
                .padding(horizontal = 6.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                AssistChip(
                    onClick = { fontSizeSp = (fontSizeSp - 1f).coerceAtLeast(7.5f) },
                    label = { Text("A-", fontSize = 11.sp, fontFamily = FontFamily.Monospace) }
                )
                AssistChip(
                    onClick = { fontSizeSp = (fontSizeSp + 1f).coerceAtMost(14f) },
                    label = { Text("A+", fontSize = 11.sp, fontFamily = FontFamily.Monospace) }
                )
                listOf(
                    "Ctrl+C" to byteArrayOf(0x03),
                    "Ctrl+D" to byteArrayOf(0x04),
                    "Ctrl+Z" to byteArrayOf(0x1A),
                    "Esc" to byteArrayOf(0x1B),
                    "Tab" to byteArrayOf(0x09),
                    "↑" to "\u001B[A".toByteArray(),
                    "↓" to "\u001B[B".toByteArray(),
                    "Enter" to "\n".toByteArray()
                ).forEach { (label, seq) ->
                    AssistChip(
                        onClick = {
                            if (label == "↑" && !inAltScreen && inputCmd.isEmpty() && cmdHistory.isNotEmpty()) {
                                val nextIdx = if (historyIdx < 0) cmdHistory.lastIndex else (historyIdx - 1).coerceAtLeast(0)
                                historyIdx = nextIdx
                                inputCmd = cmdHistory[nextIdx]
                            } else if (label == "↓" && !inAltScreen && historyIdx >= 0) {
                                if (historyIdx + 1 < cmdHistory.size) {
                                    historyIdx++
                                    inputCmd = cmdHistory[historyIdx]
                                } else {
                                    historyIdx = -1
                                    inputCmd = ""
                                }
                            } else {
                                writeRawBytes(seq)
                            }
                        },
                        label = { Text(label, fontSize = 11.sp, fontFamily = FontFamily.Monospace) }
                    )
                }
                listOf(
                    "id",
                    "getenforce",
                    "cat /sys/module/rs_vfs/parameters/stats",
                    "dmesg | grep rs_vfs | tail -n 10",
                    "ps -eZ | grep -E 'rs_|zygisk'"
                ).forEach { quick ->
                    AssistChip(
                        onClick = { sendLine(quick) },
                        label = { Text(quick, fontSize = 11.sp, fontFamily = FontFamily.Monospace) }
                    )
                }
            }

            Surface(
                modifier = Modifier.weight(1f).fillMaxWidth(),
                color = Color(0xFF0C0E12),
                shape = MaterialTheme.shapes.medium
            ) {
                BoxWithConstraints(modifier = Modifier.fillMaxSize().padding(6.dp)) {
                    val padPxW = with(density) { constraints.maxWidth.toFloat() }
                    val padPxH = with(density) { constraints.maxHeight.toFloat() }
                    val newCols = (padPxW / cellSizePx.first).toInt().coerceIn(24, 240)
                    val newRows = (padPxH / cellSizePx.second).toInt().coerceIn(8, 120)

                    LaunchedEffect(newCols, newRows) {
                        if (newCols != cols || newRows != rows) {
                            cols = newCols
                            rows = newRows
                            notifyPtyResize(newCols, newRows)
                        }
                    }

                    SelectionContainer {
                        val txtMod = if (inAltScreen) {
                            Modifier.fillMaxSize()
                        } else {
                            Modifier.fillMaxSize().verticalScroll(scrollState)
                        }
                        Text(
                            text = if (renderedText.isEmpty()) AnnotatedString(stringResource(R.string.term_hint_ready)) else renderedText,
                            style = termStyle,
                            color = Color(0xFFD6DCE5),
                            modifier = txtMod
                        )
                    }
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
                    keyboardActions = KeyboardActions(onSend = { sendLine(inputCmd) }),
                    modifier = Modifier.weight(1f)
                )
                FilledIconButton(
                    onClick = { sendLine(inputCmd) },
                    enabled = alive
                ) {
                    Icon(Icons.AutoMirrored.Rounded.Send, contentDescription = stringResource(R.string.term_send))
                }
            }
        }
    }
}
