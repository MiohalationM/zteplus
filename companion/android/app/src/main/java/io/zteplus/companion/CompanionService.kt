package io.zteplus.companion

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.wifi.WifiManager
import android.os.Binder
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.FileProvider
import io.zteplus.core.mobile.APKInstaller
import io.zteplus.core.mobile.ActivityListener
import io.zteplus.core.mobile.LocalServer
import io.zteplus.core.mobile.Mobile
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/**
 * Foreground service hosting the embedded Go local UI HTTP/SSE server and
 * Wi-Fi process network binding.
 */
class CompanionService : Service() {

    enum class Status {
        Starting,
        Running,
        Error,
        Stopped,
    }

    data class ServiceState(
        val status: Status = Status.Starting,
        val url: String = "",
        val baseUrl: String = "",
        val token: String = "",
        val workDir: String = "",
        val busy: Boolean = false,
        val activitySummary: String = "",
        val wifiState: WifiNetworkBinder.State = WifiNetworkBinder.State.Idle,
        val errorMessage: String? = null,
    )

    inner class LocalBinder : Binder() {
        val service: CompanionService
            get() = this@CompanionService
    }

    private val binder = LocalBinder()
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private lateinit var wifiBinder: WifiNetworkBinder

    private val serverLock = Any()
    private var localServer: LocalServer? = null
    private var startInFlight = false
    private var shutdownRequested = false
    private var isForeground = false

    private val keepAwakeLock = Any()
    private var cpuWakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null

    private val _state = MutableStateFlow(ServiceState())
    val state: StateFlow<ServiceState> = _state.asStateFlow()

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
        wifiBinder = WifiNetworkBinder(this)

        serviceScope.launch {
            wifiBinder.state.collect { wifiState ->
                _state.update { it.copy(wifiState = wifiState) }
                refreshNotification()
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            requestStop()
            return START_NOT_STICKY
        }

        synchronized(serverLock) {
            shutdownRequested = false
        }
        promoteToForeground(buildNotification(_state.value))
        wifiBinder.start()
        ensureServerStarted()
        return START_NOT_STICKY
    }

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onTimeout(startId: Int, fgsType: Int) {
        Log.w(TAG, "Foreground service timeout reached (startId=$startId, type=$fgsType); stopping")
        requestStop()
    }

    override fun onDestroy() {
        isForeground = false
        releaseKeepAwakeLocks()
        wifiBinder.stop()
        stopServerInBackground()
        serviceScope.cancel()
        super.onDestroy()
    }

    fun retryStart() {
        synchronized(serverLock) {
            if (localServer != null || startInFlight) {
                return
            }
            shutdownRequested = false
        }
        promoteToForeground(buildNotification(_state.value))
        wifiBinder.start()
        ensureServerStarted()
    }

    fun requestStop() {
        isForeground = false
        releaseKeepAwakeLocks()
        wifiBinder.stop()
        stopServerInBackground()
        _state.update {
            it.copy(
                status = Status.Stopped,
                url = "",
                baseUrl = "",
                token = "",
                busy = false,
                activitySummary = "",
            )
        }
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun ensureServerStarted() {
        synchronized(serverLock) {
            if (shutdownRequested || localServer != null || startInFlight) {
                return
            }
            startInFlight = true
        }

        _state.update {
            it.copy(
                status = Status.Starting,
                errorMessage = null,
            )
        }
        refreshNotification()

        val workDir = resolveWorkDir()
        val profileDir = resolveProfileDir()
        val listener = object : ActivityListener {
            override fun onActivity(busy: Boolean, summary: String?) {
                val cleanSummary = summary?.trim().orEmpty()
                setKeepAwake(busy)
                _state.update { current ->
                    current.copy(
                        busy = busy,
                        activitySummary = if (busy) cleanSummary else "",
                    )
                }
                serviceScope.launch {
                    refreshNotification()
                }
            }
        }

        val apkInstaller = object : APKInstaller {
            override fun installAPK(apkPath: String?) {
                val cleanPath = apkPath?.trim().orEmpty()
                if (cleanPath.isEmpty()) {
                    throw IllegalArgumentException("安装包路径为空")
                }
                val apkFile = File(cleanPath)
                if (!apkFile.isFile) {
                    throw IllegalStateException("找不到已校验的 APK 安装包")
                }
                val contentUri = FileProvider.getUriForFile(
                    this@CompanionService,
                    "${BuildConfig.APPLICATION_ID}.fileprovider",
                    apkFile,
                )
                val installIntent = Intent(Intent.ACTION_VIEW).apply {
                    setDataAndType(contentUri, "application/vnd.android.package-archive")
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                val transfers = getSharedPreferences(MainActivity.TRANSFER_PREFS, MODE_PRIVATE)
                if (!transfers.edit().putInt(MainActivity.INSTALL_VERSION, BuildConfig.VERSION_CODE).commit()) {
                    throw IllegalStateException("无法记录升级状态，请重试")
                }
                try {
                    startActivity(installIntent)
                } catch (e: RuntimeException) {
                    transfers.edit().remove(MainActivity.INSTALL_VERSION).apply()
                    throw e
                }
            }
        }

        serviceScope.launch(Dispatchers.IO) {
            try {
                val server = Mobile.startLocalUIWithInstaller(
                    workDir,
                    profileDir,
                    BuildConfig.VERSION_NAME,
                    listener,
                    apkInstaller,
                )

                val shouldDiscard: Boolean
                synchronized(serverLock) {
                    startInFlight = false
                    shouldDiscard = shutdownRequested
                    if (!shouldDiscard) {
                        localServer = server
                    }
                }

                if (shouldDiscard) {
                    runCatching { server.stop() }
                    return@launch
                }

                val readyUrl = server.url().orEmpty()
                val readyBaseUrl = server.baseURL().orEmpty()
                val readyToken = server.token().orEmpty()
                val effectiveWorkDir = server.workDir().orEmpty()

                _state.update { current ->
                    current.copy(
                        status = Status.Running,
                        url = readyUrl,
                        baseUrl = readyBaseUrl,
                        token = readyToken,
                        workDir = effectiveWorkDir,
                        errorMessage = null,
                    )
                }
                serviceScope.launch { refreshNotification() }
                Log.i(TAG, "Embedded local UI started on $readyBaseUrl")
            } catch (t: Throwable) {
                Log.e(TAG, "Failed to start embedded local UI", t)
                synchronized(serverLock) {
                    startInFlight = false
                }
                _state.update { current ->
                    current.copy(
                        status = Status.Error,
                        busy = false,
                        activitySummary = "",
                        errorMessage = t.message?.takeIf { it.isNotBlank() } ?: t.javaClass.simpleName,
                    )
                }
                serviceScope.launch { refreshNotification() }
            }
        }
    }

    private fun stopServerInBackground() {
        val serverToStop: LocalServer?
        synchronized(serverLock) {
            shutdownRequested = true
            serverToStop = localServer
            localServer = null
        }

        if (serverToStop != null) {
            Thread(
                {
                    try {
                        serverToStop.stop()
                    } catch (t: Throwable) {
                        Log.w(TAG, "Error stopping embedded local UI", t)
                    }
                },
                "zteplus-localui-stop",
            ).apply {
                isDaemon = true
                start()
            }
        }
    }

    private fun resolveWorkDir(): String {
        val baseDir = getExternalFilesDir(null) ?: filesDir
        val dir = File(baseDir, "ZTEPlus")
        dir.mkdirs()
        return dir.absolutePath
    }

    private fun resolveProfileDir(): String {
        val dir = File(noBackupFilesDir, "ZTEPlus-Tool")
        dir.mkdirs()
        return dir.absolutePath
    }

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notification_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.notification_channel_description)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun promoteToForeground(notification: Notification) {
        val serviceType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
        } else {
            0
        }
        ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, serviceType)
        isForeground = true
    }

    private fun refreshNotification() {
        val current = _state.value
        if (!isForeground || current.status == Status.Stopped) {
            return
        }
        val manager = getSystemService(NotificationManager::class.java) ?: return
        manager.notify(NOTIFICATION_ID, buildNotification(current))
    }

    private fun buildNotification(state: ServiceState): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPendingIntent = PendingIntent.getActivity(
            this,
            REQUEST_OPEN_APP,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val stopPendingIntent = PendingIntent.getService(
            this,
            REQUEST_STOP_SERVICE,
            stopIntent(this),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val contentText = when {
            state.busy -> state.activitySummary.ifBlank {
                getString(R.string.notification_busy_default)
            }
            state.status == Status.Starting -> getString(R.string.notification_starting)
            state.status == Status.Error -> getString(R.string.notification_error)
            state.wifiState == WifiNetworkBinder.State.Bound -> getString(R.string.notification_running_wifi)
            else -> getString(R.string.notification_running)
        }

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(contentText)
            .setStyle(NotificationCompat.BigTextStyle().bigText(contentText))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .setContentIntent(openPendingIntent)
            .addAction(
                0,
                getString(R.string.notification_action_stop),
                stopPendingIntent,
            )
            .build()
    }

    private fun setKeepAwake(active: Boolean) {
        if (active) {
            acquireKeepAwakeLocks()
        } else {
            releaseKeepAwakeLocks()
        }
    }

    private fun acquireKeepAwakeLocks() {
        synchronized(keepAwakeLock) {
            runCatching {
                val pm = applicationContext.getSystemService(PowerManager::class.java)
                if (pm != null) {
                    val wl = cpuWakeLock ?: pm.newWakeLock(
                        PowerManager.PARTIAL_WAKE_LOCK,
                        "$TAG:WorkflowWakeLock",
                    ).apply {
                        setReferenceCounted(false)
                        cpuWakeLock = this
                    }
                    if (!wl.isHeld) {
                        wl.acquire(KEEP_AWAKE_TIMEOUT_MS)
                    }
                }
            }.onFailure { err ->
                Log.w(TAG, "Unable to acquire partial wake lock", err)
            }
            runCatching {
                val wm = applicationContext.getSystemService(WifiManager::class.java)
                if (wm != null) {
                    val lock = wifiLock ?: createWifiLock(wm).apply {
                        setReferenceCounted(false)
                        wifiLock = this
                    }
                    if (!lock.isHeld) {
                        lock.acquire()
                    }
                }
            }.onFailure { err ->
                Log.w(TAG, "Unable to acquire Wi-Fi lock", err)
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun createWifiLock(wm: WifiManager): WifiManager.WifiLock {
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            WifiManager.WIFI_MODE_FULL_LOW_LATENCY
        } else {
            WifiManager.WIFI_MODE_FULL_HIGH_PERF
        }
        return wm.createWifiLock(mode, "$TAG:WorkflowWifiLock")
    }

    private fun releaseKeepAwakeLocks() {
        synchronized(keepAwakeLock) {
            runCatching {
                if (cpuWakeLock?.isHeld == true) {
                    cpuWakeLock?.release()
                }
            }.onFailure { err ->
                Log.w(TAG, "Unable to release partial wake lock", err)
            }
            runCatching {
                if (wifiLock?.isHeld == true) {
                    wifiLock?.release()
                }
            }.onFailure { err ->
                Log.w(TAG, "Unable to release Wi-Fi lock", err)
            }
        }
    }

    companion object {
        private const val TAG = "CompanionService"
        private const val CHANNEL_ID = "zteplus_companion_service"
        private const val NOTIFICATION_ID = 1001
        private const val REQUEST_OPEN_APP = 100
        private const val REQUEST_STOP_SERVICE = 101
        private const val KEEP_AWAKE_TIMEOUT_MS = 15L * 60L * 1000L

        const val ACTION_START = "io.zteplus.companion.action.START"
        const val ACTION_STOP = "io.zteplus.companion.action.STOP"

        fun startIntent(context: Context): Intent =
            Intent(context, CompanionService::class.java).setAction(ACTION_START)

        fun stopIntent(context: Context): Intent =
            Intent(context, CompanionService::class.java).setAction(ACTION_STOP)
    }
}
