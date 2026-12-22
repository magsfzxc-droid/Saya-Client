package com.saya.client

import org.json.JSONObject

data class CoreStatus(
    val state: String,
    val message: String,
    val socksPort: Int,
    val bootstrapped: Boolean,
    val logs: List<String>,
)

fun idleStatus(): CoreStatus = CoreStatus("idle", "", 0, false, emptyList())

object MobileCore {
    init {
        System.loadLibrary("saya_mobile")
    }

    external fun nativeStart(
        fd: Int,
        stateDir: String,
        cacheDir: String,
        socksPort: Int,
        bridgeLines: String,
        ptPath: String,
    ): Int
    external fun nativeStop()
    external fun nativeStatus(): String
    external fun nativeSocksPort(): Int

    fun status(): CoreStatus {
        val raw = nativeStatus() ?: return idleStatus()
        if (raw.isEmpty()) return idleStatus()
        val obj = JSONObject(raw)
        val logs = ArrayList<String>()
        val array = obj.optJSONArray("logs")
        if (array != null) {
            for (i in 0 until array.length()) {
                logs.add(array.optString(i))
            }
        }
        return CoreStatus(
            state = obj.optString("state", "idle"),
            message = obj.optString("message", ""),
            socksPort = obj.optInt("socks_port", 0),
            bootstrapped = obj.optBoolean("bootstrapped", false),
            logs = logs,
        )
    }
}

/// Never lets a missing/incompatible native library crash the UI.
fun safeCoreStatus(): CoreStatus =
    try {
        MobileCore.status()
    } catch (t: Throwable) {
        CoreStatus("error", "native core unavailable: ${t.message ?: t.javaClass.simpleName}", 0, false, emptyList())
    }
