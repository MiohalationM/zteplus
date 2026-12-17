package io.zteplus.companion

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Binds this process to an active Wi-Fi network even when the router has no
 * upstream internet connectivity (for example, a factory-reset ZTE router at
 * 192.168.5.1 while 4G/5G cellular data is active).
 *
 * Local loopback traffic (127.0.0.1) continues routing via the kernel local
 * table unaffected by process network binding.
 */
class WifiNetworkBinder(context: Context) {

    enum class State {
        Idle,
        Searching,
        Bound,
        Unavailable,
    }

    private val connectivityManager: ConnectivityManager? =
        context.applicationContext.getSystemService(ConnectivityManager::class.java)

    private val lock = Any()
    private var activeCallback: ConnectivityManager.NetworkCallback? = null
    private var boundNetwork: Network? = null

    private val _state = MutableStateFlow(State.Idle)
    val state: StateFlow<State> = _state.asStateFlow()

    fun start() {
        val cm = connectivityManager
        if (cm == null) {
            _state.value = State.Unavailable
            return
        }

        val callback: ConnectivityManager.NetworkCallback
        synchronized(lock) {
            if (activeCallback != null) {
                return
            }
            callback = createCallback()
            activeCallback = callback
            _state.value = State.Searching
        }

        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()

        try {
            cm.requestNetwork(request, callback)
        } catch (se: SecurityException) {
            Log.w(TAG, "requestNetwork denied; falling back to passive callback", se)
            try {
                cm.registerNetworkCallback(request, callback)
            } catch (e: RuntimeException) {
                Log.w(TAG, "registerNetworkCallback failed", e)
                clearFailedStart(callback)
            }
        } catch (e: RuntimeException) {
            Log.w(TAG, "requestNetwork failed", e)
            clearFailedStart(callback)
        }
    }

    fun stop() {
        val cm = connectivityManager
        val callbackToUnregister: ConnectivityManager.NetworkCallback?
        synchronized(lock) {
            callbackToUnregister = activeCallback
            activeCallback = null
            boundNetwork = null
        }

        if (cm != null && callbackToUnregister != null) {
            try {
                cm.unregisterNetworkCallback(callbackToUnregister)
            } catch (e: IllegalArgumentException) {
                Log.d(TAG, "Network callback was already unregistered", e)
            }
        }

        if (cm != null) {
            try {
                cm.bindProcessToNetwork(null)
            } catch (e: RuntimeException) {
                Log.w(TAG, "Failed to clear process network binding", e)
            }
        }

        _state.value = State.Idle
    }

    private fun createCallback(): ConnectivityManager.NetworkCallback =
        object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                bindIfActive(this, network)
            }

            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities,
            ) {
                synchronized(lock) {
                    if (activeCallback !== this || boundNetwork != null) {
                        return
                    }
                }
                bindIfActive(this, network)
            }

            override fun onLost(network: Network) {
                unbindIfMatching(this, network)
            }

            override fun onUnavailable() {
                synchronized(lock) {
                    if (activeCallback === this && boundNetwork == null) {
                        _state.value = State.Unavailable
                    }
                }
            }
        }

    private fun bindIfActive(
        callback: ConnectivityManager.NetworkCallback,
        network: Network,
    ) {
        val cm = connectivityManager ?: return
        synchronized(lock) {
            if (activeCallback !== callback) {
                return
            }
            val bound = try {
                cm.bindProcessToNetwork(network)
            } catch (e: RuntimeException) {
                Log.w(TAG, "bindProcessToNetwork failed", e)
                false
            }
            if (bound) {
                boundNetwork = network
                _state.value = State.Bound
                Log.i(TAG, "Bound process sockets to Wi-Fi network $network")
            } else {
                _state.value = State.Unavailable
            }
        }
    }

    private fun unbindIfMatching(
        callback: ConnectivityManager.NetworkCallback,
        network: Network,
    ) {
        val cm = connectivityManager ?: return
        synchronized(lock) {
            if (activeCallback !== callback) {
                return
            }
            if (boundNetwork == network) {
                try {
                    cm.bindProcessToNetwork(null)
                } catch (e: RuntimeException) {
                    Log.w(TAG, "bindProcessToNetwork(null) failed on Wi-Fi loss", e)
                }
                boundNetwork = null
                _state.value = State.Searching
                Log.i(TAG, "Wi-Fi network $network lost; cleared binding while waiting for reconnect")
            }
        }
    }

    private fun clearFailedStart(callback: ConnectivityManager.NetworkCallback) {
        synchronized(lock) {
            if (activeCallback === callback) {
                activeCallback = null
                boundNetwork = null
                _state.value = State.Unavailable
            }
        }
    }

    companion object {
        private const val TAG = "WifiNetworkBinder"
    }
}
