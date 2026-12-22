package com.saya.client

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import java.io.File

class SayaVpnService : VpnService() {
    companion object {
        const val ACTION_START = "com.saya.client.action.START"
        const val ACTION_STOP = "com.saya.client.action.STOP"
        const val EXTRA_PACKAGES = "packages"
        const val CHANNEL_ID = "saya_vpn"
        const val NOTIFICATION_ID = 1001
        const val TUN_ADDRESS = "10.66.0.1"
        const val TUN_DNS = "10.66.0.53"
        const val TUN_PREFIX = 24
        const val TUN_MTU = 1400
        const val SOCKS_PORT = 9150
        const val PREFS = "saya"
        const val KEY_LAST_ERROR = "last_error"
        const val KEY_USE_BRIDGES = "use_bridges"
        const val KEY_BRIDGE_LINES = "bridge_lines"
        const val DEFAULT_BRIDGE_LINES =
            "Bridge snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 " +
                "fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 " +
                "url=https://snowflake-broker.torproject.net.global.prod.fastly.net/ " +
                "front=cdn.sstatic.net " +
                "ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478," +
                "stun:stun.dus.net:3478,stun:stun.epygi.com:3478,stun:stun.sonetel.com:3478," +
                "stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.voys.nl:3478 " +
                "utls-imitate=hellorandomizedalpn"

        @Volatile
        var running: Boolean = false
            private set
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private var poller: Thread? = null
    private var lastStatus: CoreStatus = idleStatus()

    override fun onCreate() {
        super.onCreate()
        createChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val packages = intent?.getStringArrayListExtra(EXTRA_PACKAGES) ?: arrayListOf()
                startForegroundNotification(buildNotification(lastStatus))
                startTunnel(packages)
            }
            else -> {
                // Service restarted without an explicit action: tear down cleanly.
                stopTunnel()
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        stopTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopNativeAndVpn()
        super.onDestroy()
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Saya VPN",
            NotificationManager.IMPORTANCE_LOW,
        )
        channel.description = "Состояние VPN-подключения Saya Client"
        manager.createNotificationChannel(channel)
    }

    private fun startForegroundNotification(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun buildNotification(status: CoreStatus): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            1,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this,
            2,
            Intent(this, SayaVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val text = when (status.state) {
            "connected" -> "Tor подключён · SOCKS5 127.0.0.1:${status.socksPort}"
            "bootstrapping" -> status.message.ifEmpty { "Подключение к сети Tor…" }
            "starting" -> "Запуск ядра…"
            "error" -> "Ошибка: ${status.message}"
            else -> "VPN активен"
        }
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Saya Client")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_saya)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(0, "Отключить", stopIntent)
            .build()
    }

    private fun startTunnel(packages: List<String>) {
        stopNativeAndVpn()
        val prefs = getSharedPreferences(PREFS, MODE_PRIVATE)
        prefs.edit().putString(KEY_LAST_ERROR, "").apply()
        val useBridges = prefs.getBoolean(KEY_USE_BRIDGES, false)
        val bridgeLines = if (useBridges) {
            (prefs.getString(KEY_BRIDGE_LINES, DEFAULT_BRIDGE_LINES) ?: DEFAULT_BRIDGE_LINES).trim()
        } else {
            ""
        }
        if (useBridges && bridgeLines.isEmpty()) {
            failStart("Укажите хотя бы одну строку моста (Bridge ...)")
            return
        }
        val ptPath = File(applicationInfo.nativeLibraryDir, "liblyrebird.so").let {
            if (it.isFile) it.absolutePath else ""
        }

        val builder = Builder()
            .setSession("Saya Client")
            .setMtu(TUN_MTU)
            .setBlocking(true)
            .addAddress(TUN_ADDRESS, TUN_PREFIX)
            // IPv6 route is accepted by the VPN but dropped by the Rust engine
            // (fail-closed: no IPv6 leak outside Tor).
            .addAddress("fd00:66::1", 64)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .addDnsServer(TUN_DNS)
        // Android allows either an allowed list OR a disallowed list, never both
        // (mixing them throws UnsupportedOperationException).
        if (packages.isEmpty()) {
            try {
                // All apps are routed through the VPN, except Saya itself: its
                // Arti/Tor sockets (same UID) must bypass the TUN to avoid a loop.
                builder.addDisallowedApplication(packageName)
            } catch (_: PackageManager.NameNotFoundException) {
            }
        } else {
            var allowed = 0
            for (pkg in packages) {
                if (pkg == packageName) continue
                try {
                    builder.addAllowedApplication(pkg)
                    allowed++
                } catch (_: PackageManager.NameNotFoundException) {
                }
            }
            if (allowed == 0) {
                failStart("Не выбрано ни одного установленного приложения")
                return
            }
            // In allowed-list mode Saya is not on the list, so its own Tor sockets
            // bypass the VPN automatically; unlisted apps also go directly.
        }

        val pfd: ParcelFileDescriptor? = try {
            builder.establish()
        } catch (t: Throwable) {
            failStart("VpnService.establish failed: ${t.message}")
            return
        }
        if (pfd == null) {
            failStart("VPN permission missing or another VPN is active")
            return
        }
        val fd = pfd.detachFd()
        val stateDir = "${filesDir.absolutePath}/arti-state"
        val cacheDir = "${cacheDir.absolutePath}/arti-cache"
        val rc = try {
            MobileCore.nativeStart(fd, stateDir, cacheDir, SOCKS_PORT, bridgeLines, ptPath)
        } catch (t: Throwable) {
            -100
        }
        if (rc != 0) {
            // Native core rejected the start; we still own the detached fd.
            try {
                ParcelFileDescriptor.adoptFd(fd).close()
            } catch (_: Throwable) {
            }
            failStart(if (rc == -100) "native core unavailable" else "nativeStart failed ($rc)")
            return
        }
        running = true
        lastStatus = CoreStatus("starting", "Запуск ядра…", 0, false, emptyList())
        startPoller()
    }

    private fun failStart(message: String) {
        getSharedPreferences(PREFS, MODE_PRIVATE).edit().putString(KEY_LAST_ERROR, message).apply()
        lastStatus = CoreStatus("error", message, 0, false, emptyList())
        stopForegroundCompat()
        running = false
        stopSelf()
    }

    private fun startPoller() {
        poller?.interrupt()
        poller = Thread {
            while (running && !Thread.currentThread().isInterrupted) {
                val status = safeCoreStatus()
                lastStatus = status
                val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                manager.notify(NOTIFICATION_ID, buildNotification(status))
                if (status.state == "error") {
                    getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                        .putString(KEY_LAST_ERROR, status.message).apply()
                    mainHandler.post {
                        if (running) stopTunnel()
                    }
                    break
                }
                try {
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }.also {
            it.isDaemon = true
            it.start()
        }
    }

    private fun stopNativeAndVpn() {
        running = false
        poller?.interrupt()
        poller = null
        try {
            MobileCore.nativeStop()
        } catch (_: Throwable) {
        }
    }

    private fun stopForegroundCompat() {
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    private fun stopTunnel() {
        stopNativeAndVpn()
        stopForegroundCompat()
        stopSelf()
    }
}
