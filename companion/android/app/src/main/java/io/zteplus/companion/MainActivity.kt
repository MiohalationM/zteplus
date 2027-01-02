package io.zteplus.companion

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.provider.DocumentsContract
import android.util.Log
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.webkit.CookieManager
import android.webkit.DownloadListener
import android.webkit.JavascriptInterface
import android.webkit.URLUtil
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.updatePadding
import androidx.lifecycle.lifecycleScope
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLDecoder
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

class MainActivity : AppCompatActivity() {

    private data class PendingDownload(val url: String)

    private lateinit var rootContainer: View
    private lateinit var webView: WebView
    private lateinit var loadingContainer: View
    private lateinit var errorContainer: View
    private lateinit var errorText: TextView
    private lateinit var retryButton: Button

    private var companionService: CompanionService? = null
    private var serviceBound = false
    private var serviceStateJob: Job? = null

    private var loadedUrl: String = ""
    private var lastWifiState = WifiNetworkBinder.State.Idle
    private var lastBusyState = false
    @Volatile
    private var allowedLocalPort: Int = -1
    @Volatile
    private var sessionToken: String = ""

    private var pendingFileCallback: ValueCallback<Array<Uri>>? = null
    private var pendingDownload: PendingDownload? = null
    private var extBindingGen: Long = 0
    private var pendingAutoSyncPath: String? = null

    // Persist only the unfinished stage. A recreated Activity cannot reuse
    // callbacks, destination URIs, session tokens or previous requests.
    private val transfers by lazy { getSharedPreferences(TRANSFER_PREFS, MODE_PRIVATE) }
    private val extBackupPrefs by lazy { getSharedPreferences(EXT_BACKUP_PREFS, MODE_PRIVATE) }

    private fun beginTransfer(stage: String, silentIfBusy: Boolean = false): Boolean {
        if (transfers.contains(FILE_STAGE)) {
            if (!silentIfBusy) {
                Toast.makeText(this, R.string.toast_transfer_busy, Toast.LENGTH_SHORT).show()
            }
            return false
        }
        if (!transfers.edit().putString(FILE_STAGE, stage).commit()) {
            transfers.edit().remove(FILE_STAGE).apply()
            if (!silentIfBusy) {
                Toast.makeText(this, R.string.toast_transfer_interrupted, Toast.LENGTH_LONG).show()
            }
            return false
        }
        return true
    }

    private fun endTransfer() {
        transfers.edit().remove(FILE_STAGE).apply()
    }

    private fun cancelTransfer() {
        endTransfer()
        Toast.makeText(this, R.string.toast_transfer_cancelled, Toast.LENGTH_SHORT).show()
        drainPendingAutoSync()
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { /* Non-blocking: foreground service operates even if notification permission is declined. */ }

    private val openSingleDocumentLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        deliverFileChooserResult(if (uri != null) arrayOf(uri) else null)
    }

    private val openMultipleDocumentsLauncher = registerForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments(),
    ) { uris: List<Uri> ->
        deliverFileChooserResult(uris.takeIf { it.isNotEmpty() }?.toTypedArray())
    }

    private val createDocumentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val download = pendingDownload
        pendingDownload = null
        val destUri = if (result.resultCode == Activity.RESULT_OK) result.data?.data else null
        if (download != null) {
            when {
                destUri == null -> cancelTransfer()
                destUri.scheme != "content" || !isAllowedLocalUri(Uri.parse(download.url)) -> {
                    endTransfer()
                    Toast.makeText(this, R.string.toast_transfer_interrupted, Toast.LENGTH_LONG).show()
                }
                else -> streamBackupToUri(download, destUri)
            }
        }
    }

    private val openDocumentTreeLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val data = result.data
        val treeUri = if (result.resultCode == Activity.RESULT_OK) data?.data else null
        if (treeUri == null) {
            cancelTransfer()
            return@registerForActivityResult
        }
        endTransfer()
        if (treeUri.scheme != "content" || !DocumentsContract.isTreeUri(treeUri)) {
            Toast.makeText(this, R.string.toast_ext_dir_invalid, Toast.LENGTH_LONG).show()
            return@registerForActivityResult
        }
        val grantedFlags = (data?.flags ?: 0) and
            (Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
        val persistFlags = if (grantedFlags != 0) {
            grantedFlags
        } else {
            Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
        }
        try {
            val previousRaw = extBackupPrefs.getString(EXT_TREE_URI, null)
            contentResolver.takePersistableUriPermission(treeUri, persistFlags)
            if (!previousRaw.isNullOrBlank() && previousRaw != treeUri.toString()) {
                runCatching {
                    contentResolver.releasePersistableUriPermission(
                        Uri.parse(previousRaw),
                        Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
                    )
                }
            }
            val changedTree = previousRaw != treeUri.toString()
            if (changedTree) {
                extBindingGen++
            }
            extBackupPrefs.edit().apply {
                putString(EXT_TREE_URI, treeUri.toString())
                if (changedTree) {
                    remove(EXT_LAST_SYNC_AT)
                    remove(EXT_LAST_SYNC_NAME)
                }
                if (!extBackupPrefs.contains(EXT_AUTO_SYNC)) {
                    putBoolean(EXT_AUTO_SYNC, true)
                }
            }.apply()
            dispatchExternalBackupEvent("bound")
            Toast.makeText(this, R.string.toast_ext_dir_bound, Toast.LENGTH_SHORT).show()
            drainPendingAutoSync()
        } catch (e: SecurityException) {
            Log.w(TAG, "Failed to persist document tree permission", e)
            Toast.makeText(this, R.string.toast_ext_dir_invalid, Toast.LENGTH_LONG).show()
        }
    }

    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            val localBinder = service as? CompanionService.LocalBinder ?: return
            val boundService = localBinder.service
            companionService = boundService
            serviceStateJob?.cancel()
            serviceStateJob = lifecycleScope.launch {
                boundService.state.collect { state ->
                    renderServiceState(state)
                }
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            serviceStateJob?.cancel()
            serviceStateJob = null
            companionService = null
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WindowCompat.setDecorFitsSystemWindows(window, false)
        setContentView(R.layout.activity_main)
        applySystemBarAppearance()

        rootContainer = findViewById(R.id.root_container)
        webView = findViewById(R.id.web_view)
        loadingContainer = findViewById(R.id.loading_container)
        errorContainer = findViewById(R.id.error_container)
        errorText = findViewById(R.id.error_text)
        retryButton = findViewById(R.id.btn_retry)

        ViewCompat.setOnApplyWindowInsetsListener(rootContainer) { view, windowInsets ->
            val insets = windowInsets.getInsets(
                WindowInsetsCompat.Type.systemBars() or
                    WindowInsetsCompat.Type.displayCutout() or
                    WindowInsetsCompat.Type.ime(),
            )
            view.updatePadding(
                left = insets.left,
                top = insets.top,
                right = insets.right,
                bottom = insets.bottom,
            )
            windowInsets
        }

        retryButton.setOnClickListener {
            companionService?.retryStart()
        }

        if (transfers.contains(FILE_STAGE)) {
            endTransfer()
            Toast.makeText(this, R.string.toast_transfer_interrupted, Toast.LENGTH_LONG).show()
        }
        configureWebView()
        registerBackNavigation()
        requestNotificationPermissionIfNeeded()
        startAndBindCompanionService()
    }

    override fun onResume() {
        super.onResume()
        if (transfers.contains(INSTALL_VERSION)) {
            val before = transfers.getInt(INSTALL_VERSION, -1)
            transfers.edit().remove(INSTALL_VERSION).apply()
            if (BuildConfig.VERSION_CODE <= before) {
                Toast.makeText(this, R.string.toast_install_unconfirmed, Toast.LENGTH_LONG).show()
            }
        }
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        applySystemBarAppearance()
        val bgColor = ContextCompat.getColor(this, R.color.brand_background)
        rootContainer.setBackgroundColor(bgColor)
        webView.setBackgroundColor(bgColor)
    }

    override fun onDestroy() {
        window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        pendingFileCallback?.onReceiveValue(null)
        pendingFileCallback = null
        pendingDownload = null
        pendingAutoSyncPath = null
        serviceStateJob?.cancel()
        serviceStateJob = null

        if (serviceBound) {
            serviceBound = false
            try {
                unbindService(serviceConnection)
            } catch (e: IllegalArgumentException) {
                Log.d(TAG, "Service was already unbound", e)
            }
        }
        companionService = null

        webView.stopLoading()
        webView.removeJavascriptInterface(JS_BRIDGE_NAME)
        webView.webChromeClient = null
        webView.setDownloadListener(null)
        (webView.parent as? ViewGroup)?.removeView(webView)
        webView.destroy()

        super.onDestroy()
    }

    private fun applySystemBarAppearance() {
        val isNight = (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) ==
            Configuration.UI_MODE_NIGHT_YES
        val controller = WindowCompat.getInsetsController(window, window.decorView)
        controller.isAppearanceLightStatusBars = !isNight
        controller.isAppearanceLightNavigationBars = !isNight
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun startAndBindCompanionService() {
        val startIntent = CompanionService.startIntent(this)
        ContextCompat.startForegroundService(this, startIntent)
        serviceBound = bindService(
            Intent(this, CompanionService::class.java),
            serviceConnection,
            Context.BIND_AUTO_CREATE,
        )
    }

    private fun registerBackNavigation() {
        onBackPressedDispatcher.addCallback(
            this,
            object : OnBackPressedCallback(true) {
                override fun handleOnBackPressed() {
                    if (webView.visibility == View.VISIBLE && webView.canGoBack()) {
                        webView.goBack()
                    } else {
                        moveTaskToBack(true)
                    }
                }
            },
        )
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun configureWebView() {
        CookieManager.getInstance().setAcceptCookie(true)
        webView.setBackgroundColor(ContextCompat.getColor(this, R.color.brand_background))

        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            cacheMode = WebSettings.LOAD_NO_CACHE
            allowFileAccess = false
            allowContentAccess = false
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            setSupportMultipleWindows(false)
        }

        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(
                view: WebView,
                request: WebResourceRequest,
            ): Boolean {
                val uri = request.url ?: return true
                if (isAllowedLocalUri(uri)) {
                    return false
                }
                val scheme = uri.scheme?.lowercase(Locale.ROOT)
                if (scheme == "https" || scheme == "http") {
                    openExternalBrowser(uri)
                }
                return true
            }
        }

        webView.webChromeClient = object : WebChromeClient() {
            override fun onShowFileChooser(
                webView: WebView?,
                filePathCallback: ValueCallback<Array<Uri>>?,
                fileChooserParams: FileChooserParams?,
            ): Boolean {
                if (filePathCallback == null) {
                    return false
                }
                if (!beginTransfer("choose")) {
                    filePathCallback.onReceiveValue(null)
                    return true
                }
                pendingFileCallback = filePathCallback

                val allowMultiple = fileChooserParams?.mode == FileChooserParams.MODE_OPEN_MULTIPLE
                return try {
                    if (allowMultiple) {
                        openMultipleDocumentsLauncher.launch(arrayOf("*/*"))
                    } else {
                        openSingleDocumentLauncher.launch(arrayOf("*/*"))
                    }
                    true
                } catch (_: RuntimeException) {
                    pendingFileCallback = null
                    endTransfer()
                    filePathCallback.onReceiveValue(null)
                    Toast.makeText(
                        this@MainActivity,
                        R.string.toast_no_file_picker,
                        Toast.LENGTH_SHORT,
                    ).show()
                    true
                }
            }
        }

        webView.addJavascriptInterface(AndroidJsBridge(), JS_BRIDGE_NAME)

        webView.setDownloadListener(
            DownloadListener { url, _, contentDisposition, mimeType, _ ->
                handleLocalDownload(url, contentDisposition, mimeType)
            },
        )
    }

    private fun renderServiceState(state: CompanionService.ServiceState) {
        if (state.busy) {
            window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
            if (!lastBusyState && hasActiveVpn()) {
                Toast.makeText(this, R.string.toast_vpn_active, Toast.LENGTH_LONG).show()
            }
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }
        lastBusyState = state.busy

        // Mobile data can keep WebView online after the router Wi-Fi drops.
        // Never reload the tool or resend a request on a network transition.
        if (state.status == CompanionService.Status.Running &&
            lastWifiState == WifiNetworkBinder.State.Bound &&
            state.wifiState == WifiNetworkBinder.State.Searching
        ) {
            Toast.makeText(this, R.string.toast_wifi_lost, Toast.LENGTH_LONG).show()
        }
        lastWifiState = state.wifiState
        when (state.status) {
            CompanionService.Status.Starting -> {
                if (loadedUrl.isEmpty()) {
                    loadingContainer.visibility = View.VISIBLE
                    errorContainer.visibility = View.GONE
                    webView.visibility = View.GONE
                }
            }

            CompanionService.Status.Running -> {
                val parsedBase = runCatching { Uri.parse(state.baseUrl) }.getOrNull()
                allowedLocalPort = parsedBase?.port ?: -1
                sessionToken = state.token

                loadingContainer.visibility = View.GONE
                errorContainer.visibility = View.GONE
                webView.visibility = View.VISIBLE

                if (state.url.isNotEmpty() && state.url != loadedUrl) {
                    loadedUrl = state.url
                    webView.loadUrl(state.url)
                }
            }

            CompanionService.Status.Error -> {
                loadingContainer.visibility = View.GONE
                webView.visibility = View.GONE
                errorContainer.visibility = View.VISIBLE
                errorText.text = state.errorMessage?.takeIf { it.isNotBlank() }
                    ?: getString(R.string.error_unknown)
            }

            CompanionService.Status.Stopped -> {
                finish()
            }
        }
    }

    private fun hasActiveVpn(): Boolean {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return false
        val active = cm.activeNetwork
        if (active != null &&
            cm.getNetworkCapabilities(active)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        ) {
            return true
        }
        @Suppress("DEPRECATION")
        return cm.allNetworks.any { net ->
            cm.getNetworkCapabilities(net)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }
    }

    private fun isAllowedLocalUri(uri: Uri): Boolean {
        val port = allowedLocalPort
        if (port <= 0) {
            return false
        }
        return uri.scheme.equals("http", ignoreCase = true) &&
            uri.host == LOOPBACK_HOST &&
            uri.port == port
    }

    private fun openExternalBrowser(uri: Uri) {
        val intent = Intent(Intent.ACTION_VIEW, uri).apply {
            addCategory(Intent.CATEGORY_BROWSABLE)
        }
        try {
            startActivity(intent)
        } catch (e: ActivityNotFoundException) {
            Log.w(TAG, "No external browser found")
            Toast.makeText(this, R.string.toast_no_browser, Toast.LENGTH_SHORT).show()
        }
    }

    private fun deliverFileChooserResult(uris: Array<Uri>?) {
        val callback = pendingFileCallback ?: return
        pendingFileCallback = null
        if (uris == null) {
            cancelTransfer()
        } else {
            endTransfer()
            drainPendingAutoSync()
        }
        callback.onReceiveValue(uris)
    }

    private fun handleLocalDownload(
        url: String?,
        contentDisposition: String?,
        mimeType: String?,
    ) {
        val rawUrl = url?.trim().orEmpty()
        if (rawUrl.isEmpty()) {
            return
        }
        val resolvedUrl = if (rawUrl.startsWith("/") && allowedLocalPort > 0) {
            "http://$LOOPBACK_HOST:$allowedLocalPort$rawUrl"
        } else {
            rawUrl
        }
        val uri = runCatching { Uri.parse(resolvedUrl) }.getOrNull()
        if (uri == null || !isAllowedLocalUri(uri)) {
            Toast.makeText(this, R.string.toast_download_blocked, Toast.LENGTH_SHORT).show()
            return
        }

        val suggestedName = resolveDownloadFilename(resolvedUrl, uri, contentDisposition, mimeType)
        val createMime = resolveExportMimeType(suggestedName, mimeType)
        if (!beginTransfer("save")) return
        pendingDownload = PendingDownload(url = resolvedUrl)
        try {
            val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = createMime
                putExtra(Intent.EXTRA_TITLE, suggestedName)
            }
            createDocumentLauncher.launch(intent)
        } catch (_: RuntimeException) {
            pendingDownload = null
            endTransfer()
            Toast.makeText(this, R.string.toast_no_file_picker, Toast.LENGTH_SHORT).show()
        }
    }

    private fun isAllowedLocalWebViewOrigin(): Boolean {
        val current = webView.url?.trim().orEmpty()
        if (current.isEmpty()) return false
        val uri = runCatching { Uri.parse(current) }.getOrNull() ?: return false
        return isAllowedLocalUri(uri)
    }

    private fun hasPersistedTreePermission(treeUri: Uri): Boolean {
        return contentResolver.persistedUriPermissions.any { perm ->
            perm.uri == treeUri && perm.isReadPermission && perm.isWritePermission
        }
    }

    private fun getActiveExternalTreeUri(): Pair<Uri?, Boolean> {
        val stored = extBackupPrefs.getString(EXT_TREE_URI, null)?.trim().orEmpty()
        if (stored.isEmpty()) return Pair(null, false)
        val uri = runCatching { Uri.parse(stored) }.getOrNull() ?: return Pair(null, true)
        if (uri.scheme != "content" || !DocumentsContract.isTreeUri(uri)) {
            return Pair(null, true)
        }
        if (!hasPersistedTreePermission(uri)) {
            return Pair(null, true)
        }
        return Pair(uri, false)
    }

    private fun buildExternalBackupStateJson(): String {
        val (treeUri, permissionLost) = getActiveExternalTreeUri()
        val label = if (treeUri != null) {
            val docId = runCatching { DocumentsContract.getTreeDocumentId(treeUri) }.getOrNull()
            formatExternalTreeLabel(docId, treeUri.lastPathSegment)
        } else {
            ""
        }
        return JSONObject().apply {
            put("supported", true)
            put("bound", treeUri != null)
            put("permissionLost", permissionLost)
            put("label", label)
            put("autoSync", extBackupPrefs.getBoolean(EXT_AUTO_SYNC, true))
            put("lastSyncAt", extBackupPrefs.getString(EXT_LAST_SYNC_AT, "").orEmpty())
            put("lastSyncName", extBackupPrefs.getString(EXT_LAST_SYNC_NAME, "").orEmpty())
        }.toString()
    }

    private fun dispatchExternalBackupEvent(
        event: String,
        fileName: String? = null,
        error: String? = null,
        auto: Boolean = false,
    ) {
        val payload = JSONObject().apply {
            put("event", event)
            put("auto", auto)
            if (!fileName.isNullOrEmpty()) put("fileName", fileName)
            if (!error.isNullOrEmpty()) put("error", error)
        }.toString()
        val quoted = JSONObject.quote(payload)
        runOnUiThread {
            if (!isDestroyed && !isFinishing) {
                webView.evaluateJavascript(
                    "window.__zteplusExternalBackupEvent && window.__zteplusExternalBackupEvent($quoted);",
                    null,
                )
            }
        }
    }

    private fun launchExternalDirPicker() {
        if (!beginTransfer("pick_tree")) return
        try {
            val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
                addFlags(
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or
                        Intent.FLAG_GRANT_WRITE_URI_PERMISSION or
                        Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION or
                        Intent.FLAG_GRANT_PREFIX_URI_PERMISSION,
                )
            }
            openDocumentTreeLauncher.launch(intent)
        } catch (_: RuntimeException) {
            endTransfer()
            Toast.makeText(this, R.string.toast_no_file_picker, Toast.LENGTH_SHORT).show()
        }
    }

    private fun clearExternalDirBinding() {
        extBindingGen++
        pendingAutoSyncPath = null
        val stored = extBackupPrefs.getString(EXT_TREE_URI, null)?.trim().orEmpty()
        if (stored.isNotEmpty()) {
            runCatching {
                contentResolver.releasePersistableUriPermission(
                    Uri.parse(stored),
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
                )
            }
        }
        extBackupPrefs.edit()
            .remove(EXT_TREE_URI)
            .remove(EXT_LAST_SYNC_AT)
            .remove(EXT_LAST_SYNC_NAME)
            .apply()
        dispatchExternalBackupEvent("cleared")
    }

    private fun syncBackupToExternalTree(rawPath: String, isAuto: Boolean) {
        val (treeUri, permissionLost) = getActiveExternalTreeUri()
        if (treeUri == null) {
            if (permissionLost) {
                dispatchExternalBackupEvent("permission_lost", auto = isAuto)
            } else if (!isAuto) {
                Toast.makeText(this, R.string.toast_ext_dir_unbound, Toast.LENGTH_SHORT).show()
            }
            return
        }
        val port = allowedLocalPort
        if (port <= 0 || !isAllowedExportRelativePath(rawPath)) {
            if (!isAuto) {
                Toast.makeText(this, R.string.toast_download_blocked, Toast.LENGTH_SHORT).show()
            }
            return
        }
        val resolvedUrl = "http://$LOOPBACK_HOST:$port${rawPath.trim()}"
        val parsedUri = runCatching { Uri.parse(resolvedUrl) }.getOrNull()
        if (parsedUri == null || !isAllowedLocalUri(parsedUri)) {
            return
        }
        if (!beginTransfer("ext_sync", silentIfBusy = isAuto)) {
            if (isAuto) {
                pendingAutoSyncPath = rawPath
            }
            return
        }

        val bindingGenSnapshot = extBindingGen
        val tokenSnapshot = sessionToken
        val cookieSnapshot = CookieManager.getInstance().getCookie(resolvedUrl).orEmpty()

        lifecycleScope.launch(Dispatchers.IO) {
            var createdUri: Uri? = null
            var savedFilename = ""
            val result = runCatching {
                val connection = (URL(resolvedUrl).openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    instanceFollowRedirects = false
                    setRequestProperty("Accept-Encoding", "identity")
                    connectTimeout = 10_000
                    readTimeout = 60_000
                    if (cookieSnapshot.isNotEmpty()) {
                        setRequestProperty("Cookie", cookieSnapshot)
                    }
                    if (tokenSnapshot.isNotEmpty()) {
                        setRequestProperty("Authorization", "Bearer $tokenSnapshot")
                    }
                }
                try {
                    val disposition = connection.getHeaderField("Content-Disposition").orEmpty()
                    if (connection.responseCode != HttpURLConnection.HTTP_OK ||
                        !disposition.startsWith("attachment", ignoreCase = true)
                    ) {
                        throw IOException("导出接口未返回完整附件")
                    }
                    val fileName = sanitizeExportFilename(
                        extractDispositionFilename(disposition)
                            ?: suggestExportFilenameFromPath(rawPath, currentUtcCompactStamp()),
                        "zteplus-migration-${currentUtcCompactStamp()}.zip",
                    )
                    savedFilename = fileName
                    val mime = resolveExportMimeType(fileName, connection.contentType)
                    val parentDocId = DocumentsContract.getTreeDocumentId(treeUri)
                    val parentDocUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, parentDocId)
                    val destUri = DocumentsContract.createDocument(
                        contentResolver,
                        parentDocUri,
                        mime,
                        fileName,
                    ) ?: throw IOException("无法在外置目录创建文件")
                    createdUri = destUri

                    connection.inputStream.use { input ->
                        exportVerified(
                            connection.contentLengthLong,
                            input,
                            { contentResolver.openOutputStream(destUri, "wt") },
                            { contentResolver.openInputStream(destUri) },
                            { ensureActive() },
                        )
                    }
                } finally {
                    connection.disconnect()
                }
            }

            if (result.isFailure) {
                createdUri?.let { orphan ->
                    runCatching { DocumentsContract.deleteDocument(contentResolver, orphan) }
                }
            }

            withContext(Dispatchers.Main) {
                endTransfer()
                val bindingUnchanged = bindingGenSnapshot == extBindingGen &&
                    !extBackupPrefs.getString(EXT_TREE_URI, null).isNullOrBlank()
                if (result.isSuccess) {
                    if (bindingUnchanged) {
                        val nowIso = currentUtcIsoTimestamp()
                        extBackupPrefs.edit()
                            .putString(EXT_LAST_SYNC_AT, nowIso)
                            .putString(EXT_LAST_SYNC_NAME, savedFilename)
                            .apply()
                        dispatchExternalBackupEvent("synced", fileName = savedFilename, auto = isAuto)
                        val toastRes = if (isAuto) {
                            R.string.toast_ext_sync_auto_saved
                        } else {
                            R.string.toast_ext_sync_saved
                        }
                        Toast.makeText(this@MainActivity, toastRes, Toast.LENGTH_LONG).show()
                    }
                } else {
                    val errMsg = result.exceptionOrNull()?.message?.take(120) ?: "写入或回读核验失败"
                    Log.w(TAG, "External tree sync failed", result.exceptionOrNull())
                    if (bindingUnchanged) {
                        dispatchExternalBackupEvent("sync_failed", error = errMsg, auto = isAuto)
                        if (!isAuto) {
                            Toast.makeText(this@MainActivity, R.string.toast_download_failed, Toast.LENGTH_LONG).show()
                        }
                    }
                }
                drainPendingAutoSync()
            }
        }
    }

    private fun drainPendingAutoSync() {
        val nextPath = pendingAutoSyncPath ?: return
        if (transfers.contains(FILE_STAGE)) return
        pendingAutoSyncPath = null
        val (treeUri, _) = getActiveExternalTreeUri()
        if (treeUri != null && extBackupPrefs.getBoolean(EXT_AUTO_SYNC, true)) {
            syncBackupToExternalTree(nextPath, isAuto = true)
        }
    }

    private inner class AndroidJsBridge {
        @JavascriptInterface
        fun getExternalBackupState(): String {
            return if (allowedLocalPort > 0) buildExternalBackupStateJson() else """{"supported":false}"""
        }

        @JavascriptInterface
        fun saveExport(rawPath: String?) {
            val candidate = rawPath?.trim().orEmpty()
            runOnUiThread {
                if (!isAllowedLocalWebViewOrigin() || !isAllowedExportRelativePath(candidate)) {
                    Toast.makeText(this@MainActivity, R.string.toast_download_blocked, Toast.LENGTH_SHORT).show()
                    return@runOnUiThread
                }
                handleLocalDownload(candidate, null, null)
            }
        }

        @JavascriptInterface
        fun pickExternalDir() {
            runOnUiThread {
                if (!isAllowedLocalWebViewOrigin()) return@runOnUiThread
                launchExternalDirPicker()
            }
        }

        @JavascriptInterface
        fun clearExternalDir() {
            runOnUiThread {
                if (!isAllowedLocalWebViewOrigin()) return@runOnUiThread
                clearExternalDirBinding()
            }
        }

        @JavascriptInterface
        fun setExternalAutoSync(enabled: Boolean) {
            runOnUiThread {
                if (!isAllowedLocalWebViewOrigin()) return@runOnUiThread
                extBackupPrefs.edit().putBoolean(EXT_AUTO_SYNC, enabled).apply()
            }
        }

        @JavascriptInterface
        fun syncExternalBackup(rawPath: String?, isAuto: Boolean) {
            val candidate = rawPath?.trim().orEmpty()
            runOnUiThread {
                if (!isAllowedLocalWebViewOrigin() || !isAllowedExportRelativePath(candidate)) {
                    if (!isAuto) {
                        Toast.makeText(this@MainActivity, R.string.toast_download_blocked, Toast.LENGTH_SHORT).show()
                    }
                    return@runOnUiThread
                }
                syncBackupToExternalTree(candidate, isAuto)
            }
        }
    }

    private fun streamBackupToUri(download: PendingDownload, destUri: Uri) {
        val tokenSnapshot = sessionToken
        val cookieSnapshot = CookieManager.getInstance().getCookie(download.url).orEmpty()

        lifecycleScope.launch(Dispatchers.IO) {
            val result = runCatching {
                val connection = (URL(download.url).openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    instanceFollowRedirects = false
                    setRequestProperty("Accept-Encoding", "identity")
                    connectTimeout = 10_000
                    readTimeout = 60_000
                    if (cookieSnapshot.isNotEmpty()) {
                        setRequestProperty("Cookie", cookieSnapshot)
                    }
                    if (tokenSnapshot.isNotEmpty()) {
                        setRequestProperty("Authorization", "Bearer $tokenSnapshot")
                    }
                }
                try {
                    if (connection.responseCode != HttpURLConnection.HTTP_OK ||
                        !connection.getHeaderField("Content-Disposition").orEmpty().startsWith("attachment", true)
                    ) {
                        throw IOException("Expected a complete download")
                    }
                    connection.inputStream.use { input ->
                        exportVerified(
                            connection.contentLengthLong,
                            input,
                            { contentResolver.openOutputStream(destUri, "wt") },
                            { contentResolver.openInputStream(destUri) },
                            { ensureActive() },
                        )
                    }
                } finally {
                    connection.disconnect()
                }
            }

            withContext(Dispatchers.Main) {
                endTransfer()
                val message = if (result.isSuccess) {
                    R.string.toast_download_saved
                } else {
                    R.string.toast_download_failed
                }
                Toast.makeText(this@MainActivity, message, Toast.LENGTH_LONG).show()
                drainPendingAutoSync()
            }
        }
    }

    private fun resolveDownloadFilename(
        url: String,
        uri: Uri,
        contentDisposition: String?,
        mimeType: String?,
    ): String {
        val fromHeader = extractDispositionFilename(contentDisposition)
        if (!fromHeader.isNullOrBlank()) {
            return sanitizeExportFilename(fromHeader, DEFAULT_BACKUP_FILENAME)
        }
        val relPathWithQuery = buildString {
            append(uri.path.orEmpty())
            uri.encodedQuery?.takeIf { it.isNotEmpty() }?.let {
                append('?')
                append(it)
            }
        }
        if (isAllowedExportRelativePath(relPathWithQuery)) {
            return suggestExportFilenameFromPath(relPathWithQuery, currentUtcCompactStamp())
        }
        val guessed = runCatching {
            URLUtil.guessFileName(url, contentDisposition, mimeType)
        }.getOrNull()?.takeIf { it.isNotBlank() && !it.equals("download", ignoreCase = true) }

        return sanitizeExportFilename(guessed ?: DEFAULT_BACKUP_FILENAME, DEFAULT_BACKUP_FILENAME)
    }

    private fun currentUtcCompactStamp(): String {
        val fmt = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US)
        fmt.timeZone = TimeZone.getTimeZone("UTC")
        return fmt.format(Date())
    }

    private fun currentUtcIsoTimestamp(): String {
        val fmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US)
        fmt.timeZone = TimeZone.getTimeZone("UTC")
        return fmt.format(Date())
    }

    private fun extractDispositionFilename(contentDisposition: String?): String? {
        if (contentDisposition.isNullOrBlank()) {
            return null
        }
        val rfc5987 = FILENAME_STAR_REGEX.find(contentDisposition)?.groupValues?.getOrNull(1)
        if (!rfc5987.isNullOrBlank()) {
            val decoded = runCatching { URLDecoder.decode(rfc5987.trim(), "UTF-8") }.getOrNull()
            if (!decoded.isNullOrBlank()) {
                return decoded
            }
        }
        val quoted = FILENAME_QUOTED_REGEX.find(contentDisposition)?.groupValues?.getOrNull(1)
        if (!quoted.isNullOrBlank()) {
            return quoted.trim()
        }
        val plain = FILENAME_PLAIN_REGEX.find(contentDisposition)?.groupValues?.getOrNull(1)
        return plain?.trim()?.takeIf { it.isNotEmpty() }
    }

    companion object {
        internal const val TRANSFER_PREFS = "transfer_status"
        internal const val INSTALL_VERSION = "installer_previous_version"
        private const val EXT_BACKUP_PREFS = "external_backup_prefs"
        private const val EXT_TREE_URI = "tree_uri"
        private const val EXT_AUTO_SYNC = "auto_sync"
        private const val EXT_LAST_SYNC_AT = "last_sync_at"
        private const val EXT_LAST_SYNC_NAME = "last_sync_name"
        private const val JS_BRIDGE_NAME = "ZTEPlusAndroid"
        private const val FILE_STAGE = "file_stage"
        private const val TAG = "MainActivity"
        private const val LOOPBACK_HOST = "127.0.0.1"
        private const val DEFAULT_BACKUP_FILENAME = "config.bin"

        private val FILENAME_STAR_REGEX = Regex(
            """filename\*\s*=\s*(?:UTF-8|utf-8)''([^;\r\n]+)""",
        )
        private val FILENAME_QUOTED_REGEX = Regex(
            """filename\s*=\s*"([^"\r\n]+)"""",
        )
        private val FILENAME_PLAIN_REGEX = Regex(
            """filename\s*=\s*([^;\s"\r\n]+)""",
        )
    }
}
