package com.saya.client

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import kotlinx.coroutines.delay

private val Bg = Color(0xFF040406)
private val Panel = Color(0xFF0E080A)
private val Red = Color(0xFFE21A26)
private val RedBright = Color(0xFFFF464E)
private val RedDark = Color(0xFF781018)
private val TextMain = Color(0xFFEEE6E8)
private val Muted = Color(0xFF9E7076)

private data class AppInfo(val label: String, val packageName: String)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    primary = Red,
                    secondary = RedBright,
                    background = Bg,
                    surface = Panel,
                    onBackground = TextMain,
                    onSurface = TextMain,
                    error = RedBright,
                ),
            ) {
                SayaScreen(this)
            }
        }
    }
}

@Suppress("DEPRECATION")
private fun loadApps(context: Context): List<AppInfo> {
    val pm = context.packageManager
    return pm.getInstalledApplications(0)
        .asSequence()
        .filter { it.packageName != context.packageName }
        .map { AppInfo(pm.getApplicationLabel(it).toString(), it.packageName) }
        .distinctBy { it.packageName }
        .sortedBy { it.label.lowercase() }
        .toList()
}

private fun stateLabel(state: String): String = when (state) {
    "connected" -> "ПОДКЛЮЧЕНО"
    "bootstrapping" -> "ПОДКЛЮЧЕНИЕ К TOR"
    "starting" -> "ЗАПУСК"
    "error" -> "ОШИБКА"
    else -> "ОТКЛЮЧЕНО"
}

private fun stateColor(state: String): Color = when (state) {
    "connected" -> RedBright
    "error" -> Color(0xFFFF0020)
    "bootstrapping", "starting" -> Color(0xFFEB5A60)
    else -> Muted
}

@Composable
private fun PanelCard(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        color = Panel,
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, Red),
    ) {
        Column(modifier = Modifier.padding(16.dp), content = content)
    }
}

@Composable
private fun PanelTitle(text: String) {
    Text(
        text = text,
        color = RedBright,
        fontSize = 12.sp,
        fontWeight = FontWeight.Bold,
        letterSpacing = 1.2.sp,
    )
    Spacer(Modifier.height(10.dp))
}

@Composable
private fun ModeButton(text: String, selected: Boolean, modifier: Modifier, onClick: () -> Unit) {
    Surface(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .clickable(onClick = onClick),
        color = if (selected) Red else Color.Transparent,
        shape = RoundedCornerShape(10.dp),
        border = BorderStroke(1.dp, if (selected) Red else RedDark),
    ) {
        Text(
            text = text,
            modifier = Modifier.padding(vertical = 10.dp, horizontal = 8.dp),
            color = if (selected) Color.White else TextMain,
            fontSize = 13.sp,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal,
            textAlign = TextAlign.Center,
        )
    }
}

@Composable
private fun SayaScreen(activity: ComponentActivity) {
    val prefs = remember { activity.getSharedPreferences(SayaVpnService.PREFS, Context.MODE_PRIVATE) }
    var status by remember { mutableStateOf(idleStatus()) }
    var running by remember { mutableStateOf(SayaVpnService.running) }
    var lastError by remember { mutableStateOf(prefs.getString(SayaVpnService.KEY_LAST_ERROR, "") ?: "") }
    var perApp by remember { mutableStateOf(prefs.getBoolean("per_app", false)) }
    var selected by remember {
        mutableStateOf(prefs.getStringSet("packages", emptySet())?.toSet() ?: emptySet())
    }
    var useBridges by remember {
        mutableStateOf(prefs.getBoolean(SayaVpnService.KEY_USE_BRIDGES, false))
    }
    var bridgeLines by remember {
        mutableStateOf(
            prefs.getString(SayaVpnService.KEY_BRIDGE_LINES, SayaVpnService.DEFAULT_BRIDGE_LINES)
                ?: SayaVpnService.DEFAULT_BRIDGE_LINES,
        )
    }
    val apps = remember { loadApps(activity) }

    fun saveSelection(newSelection: Set<String>) {
        selected = newSelection
        prefs.edit().putStringSet("packages", newSelection).apply()
    }

    fun savePerApp(value: Boolean) {
        perApp = value
        prefs.edit().putBoolean("per_app", value).apply()
    }

    fun saveUseBridges(value: Boolean) {
        useBridges = value
        prefs.edit().putBoolean(SayaVpnService.KEY_USE_BRIDGES, value).apply()
    }

    fun saveBridgeLines(value: String) {
        bridgeLines = value
        prefs.edit().putString(SayaVpnService.KEY_BRIDGE_LINES, value).apply()
    }

    fun startServiceNow() {
        val pkgList = if (perApp) selected.toList() else emptyList()
        prefs.edit().putString(SayaVpnService.KEY_LAST_ERROR, "").apply()
        lastError = ""
        val intent = Intent(activity, SayaVpnService::class.java)
            .setAction(SayaVpnService.ACTION_START)
            .putStringArrayListExtra(SayaVpnService.EXTRA_PACKAGES, ArrayList(pkgList))
        ContextCompat.startForegroundService(activity, intent)
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == android.app.Activity.RESULT_OK) {
            startServiceNow()
        }
    }
    val notificationLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { }

    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(activity, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        while (true) {
            running = SayaVpnService.running
            status = safeCoreStatus()
            lastError = prefs.getString(SayaVpnService.KEY_LAST_ERROR, "") ?: ""
            delay(800)
        }
    }

    Surface(modifier = Modifier.fillMaxSize(), color = Bg) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Column {
                Text(
                    text = "SAYA CLIENT",
                    color = RedBright,
                    fontSize = 30.sp,
                    fontWeight = FontWeight.Black,
                    letterSpacing = 2.sp,
                )
                Text(
                    text = "ANDROID VPN · TOR (ARTI) · RED-BLACK",
                    color = Muted,
                    fontSize = 10.sp,
                    letterSpacing = 1.4.sp,
                )
            }

            PanelCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(12.dp)
                            .clip(CircleShape)
                            .background(stateColor(status.state)),
                    )
                    Spacer(Modifier.width(10.dp))
                    Column {
                        Text(
                            text = stateLabel(status.state),
                            color = stateColor(status.state),
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold,
                            letterSpacing = 1.sp,
                        )
                        val detail = when {
                            lastError.isNotEmpty() -> lastError
                            status.message.isNotEmpty() -> status.message
                            running -> "VPN-сервис запущен"
                            else -> "VPN выключен"
                        }
                        Text(text = detail, color = TextMain, fontSize = 12.sp)
                    }
                }
                if (status.state == "connected" && status.socksPort > 0) {
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = "SOCKS5 127.0.0.1:${status.socksPort}",
                        color = RedBright,
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                }
                Spacer(Modifier.height(14.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (running) {
                        OutlinedButton(
                            onClick = {
                                activity.startService(
                                    Intent(activity, SayaVpnService::class.java)
                                        .setAction(SayaVpnService.ACTION_STOP),
                                )
                            },
                            modifier = Modifier
                                .weight(1f)
                                .height(52.dp),
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, RedBright),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = RedBright),
                        ) {
                            Text("ОТКЛЮЧИТЬ", fontWeight = FontWeight.Bold, letterSpacing = 1.sp)
                        }
                    } else {
                        Button(
                            onClick = {
                                if (perApp && selected.isEmpty()) {
                                    lastError = "Выберите хотя бы одно приложение или включите «Все»"
                                } else {
                                    val prepare = VpnService.prepare(activity)
                                    if (prepare != null) {
                                        vpnPermissionLauncher.launch(prepare)
                                    } else {
                                        startServiceNow()
                                    }
                                }
                            },
                            modifier = Modifier
                                .weight(1f)
                                .height(52.dp),
                            shape = RoundedCornerShape(12.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = Red,
                                contentColor = Color.White,
                            ),
                        ) {
                            Text("ПОДКЛЮЧИТЬ", fontWeight = FontWeight.Bold, letterSpacing = 1.sp)
                        }
                    }
                }
                if (!running && lastError.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    Text(text = lastError, color = RedBright, fontSize = 12.sp)
                }
            }

            PanelCard {
                PanelTitle("РЕЖИМ МАРШРУТИЗАЦИИ")
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ModeButton(
                        text = "Все приложения",
                        selected = !perApp,
                        modifier = Modifier.weight(1f),
                        onClick = { savePerApp(false) },
                    )
                    ModeButton(
                        text = "Выбранные",
                        selected = perApp,
                        modifier = Modifier.weight(1f),
                        onClick = { savePerApp(true) },
                    )
                }
                if (perApp) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "Только отмеченные приложения пойдут через Tor; остальные — напрямую (split tunneling средствами Android VpnService).",
                        color = Muted,
                        fontSize = 11.sp,
                    )
                    Spacer(Modifier.height(8.dp))
                    LazyColumn(modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 280.dp)
                        .border(1.dp, RedDark, RoundedCornerShape(10.dp))) {
                        items(apps, key = { it.packageName }) { app ->
                            val checked = app.packageName in selected
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        val next = selected.toMutableSet()
                                        if (checked) next.remove(app.packageName) else next.add(app.packageName)
                                        saveSelection(next)
                                    }
                                    .padding(end = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Checkbox(
                                    checked = checked,
                                    onCheckedChange = { value ->
                                        val next = selected.toMutableSet()
                                        if (value) next.add(app.packageName) else next.remove(app.packageName)
                                        saveSelection(next)
                                    },
                                    colors = CheckboxDefaults.colors(
                                        checkedColor = Red,
                                        checkmarkColor = Color.White,
                                        uncheckedColor = Muted,
                                    ),
                                )
                                Column {
                                    Text(text = app.label, color = TextMain, fontSize = 14.sp)
                                    Text(text = app.packageName, color = Muted, fontSize = 10.sp)
                                }
                            }
                        }
                    }
                }
            }

            PanelCard {
                PanelTitle("МОСТЫ И PT")
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ModeButton(
                        text = "Прямой Tor",
                        selected = !useBridges,
                        modifier = Modifier.weight(1f),
                        onClick = { saveUseBridges(false) },
                    )
                    ModeButton(
                        text = "Мосты (PT)",
                        selected = useBridges,
                        modifier = Modifier.weight(1f),
                        onClick = { saveUseBridges(true) },
                    )
                }
                if (useBridges) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "Строки Bridge ... (obfs4, snowflake, webtunnel или vanilla). " +
                            "Встроенный PT-плагин lyrebird запускается через Arti автоматически.",
                        color = Muted,
                        fontSize = 11.sp,
                    )
                    Spacer(Modifier.height(8.dp))
                    BasicTextField(
                        value = bridgeLines,
                        onValueChange = { saveBridgeLines(it) },
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 96.dp, max = 180.dp)
                            .border(1.dp, RedDark, RoundedCornerShape(10.dp)),
                        textStyle = TextStyle(
                            color = TextMain,
                            fontSize = 11.sp,
                            lineHeight = 15.sp,
                            fontFamily = FontFamily.Monospace,
                        ),
                        cursorBrush = SolidColor(RedBright),
                        maxLines = 8,
                        decorationBox = { innerTextField ->
                            Box(modifier = Modifier.padding(10.dp)) {
                                if (bridgeLines.isEmpty()) {
                                    Text(
                                        text = "Bridge obfs4 1.2.3.4:443 ... cert=... iat-mode=0",
                                        color = Muted,
                                        fontSize = 11.sp,
                                        fontFamily = FontFamily.Monospace,
                                    )
                                }
                                innerTextField()
                            }
                        },
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "По умолчанию подставлена Snowflake-строка. Для obfs4/webtunnel " +
                            "вставьте свежие строки из bridges.torproject.org.",
                        color = Muted,
                        fontSize = 10.sp,
                    )
                } else {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "Прямое подключение к сети Tor. Если провайдер блокирует Tor, " +
                            "выберите «Мосты (PT)» и при необходимости вставьте свои строки мостов.",
                        color = Muted,
                        fontSize = 11.sp,
                    )
                }
            }

            PanelCard {
                PanelTitle("ЖУРНАЛ")
                val logText = status.logs.takeLast(8).joinToString("\n").ifEmpty { "—" }
                Text(
                    text = logText,
                    color = TextMain,
                    fontSize = 10.sp,
                    lineHeight = 14.sp,
                    fontFamily = FontFamily.Monospace,
                )
            }

            Text(
                text = "Ядро: Rust + Arti (Tor) · TUN через VpnService · IPv6/UDP(кроме DNS) блокируются",
                color = Muted,
                fontSize = 10.sp,
            )
        }
    }
}
