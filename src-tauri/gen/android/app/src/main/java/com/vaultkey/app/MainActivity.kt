package com.vaultkey.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.Proxy
import android.net.ProxyInfo
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.enableEdgeToEdge
import java.io.File
import java.net.InetSocketAddress
import java.net.Proxy as JavaProxy
import java.net.ProxySelector
import java.net.URI

class MainActivity : TauriActivity() {
  private var networkCallback: ConnectivityManager.NetworkCallback? = null
  private var proxyReceiver: BroadcastReceiver? = null

  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    // Block screenshots, screen recording, and Android Recents task-switcher thumbnails
    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    syncSystemProxyToDisk()
    super.onCreate(savedInstanceState)
    registerProxyWatchers()
  }

  override fun onResume() {
    super.onResume()
    syncSystemProxyToDisk()
  }

  override fun onDestroy() {
    unregisterProxyWatchers()
    super.onDestroy()
  }

  private fun registerProxyWatchers() {
    try {
      val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
      if (cm != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
        val cb = object : ConnectivityManager.NetworkCallback() {
          override fun onAvailable(network: Network) {
            syncSystemProxyToDisk()
          }

          override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            syncSystemProxyToDisk()
          }

          override fun onLost(network: Network) {
            syncSystemProxyToDisk()
          }
        }
        cm.registerDefaultNetworkCallback(cb)
        networkCallback = cb
      }
    } catch (_: Throwable) {
      // Best-effort network watcher; onResume still refreshes proxy state.
    }

    try {
      val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
          syncSystemProxyToDisk()
        }
      }
      val filter = IntentFilter(Proxy.PROXY_CHANGE_ACTION)
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
      } else {
        registerReceiver(receiver, filter)
      }
      proxyReceiver = receiver
    } catch (_: Throwable) {
      // Ignore if receiver registration is restricted.
    }
  }

  private fun unregisterProxyWatchers() {
    try {
      val cb = networkCallback
      if (cb != null) {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        cm?.unregisterNetworkCallback(cb)
        networkCallback = null
      }
    } catch (_: Throwable) {
      // Ignore
    }

    try {
      val receiver = proxyReceiver
      if (receiver != null) {
        unregisterReceiver(receiver)
        proxyReceiver = null
      }
    } catch (_: Throwable) {
      // Ignore
    }
  }

  private fun formatProxyInfo(info: ProxyInfo?): String? {
    if (info == null) return null
    val host = info.host?.trim().orEmpty()
    val port = info.port
    if (host.isEmpty() || port <= 0) return null
    return "http://$host:$port"
  }

  private fun resolveSystemProxyUrl(): String {
    try {
      val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
      if (cm != null) {
        // 1. Default system proxy (covers Android 10+ VpnService.setHttpProxy & Wi-Fi HTTP proxy)
        formatProxyInfo(cm.defaultProxy)?.let { return it }

        // 2. Active network link proxy
        val activeNet = cm.activeNetwork
        if (activeNet != null) {
          formatProxyInfo(cm.getLinkProperties(activeNet)?.httpProxy)?.let { return it }
        }
      }
    } catch (_: Throwable) {
      // Fall through to ProxySelector
    }

    try {
      // 3. JVM ProxySelector (covers PAC scripts and system proxy properties)
      val proxies = ProxySelector.getDefault()?.select(URI("https://oauth2.googleapis.com"))
      if (proxies != null) {
        for (p in proxies) {
          if (p.type() == JavaProxy.Type.DIRECT) continue
          val addr = p.address() as? InetSocketAddress ?: continue
          val host = addr.hostString?.trim().orEmpty()
          val port = addr.port
          if (host.isEmpty() || port <= 0) continue
          return when (p.type()) {
            JavaProxy.Type.SOCKS -> "socks5h://$host:$port"
            else -> "http://$host:$port"
          }
        }
      }
    } catch (_: Throwable) {
      // Fall through to system properties
    }

    try {
      val httpsHost = System.getProperty("https.proxyHost")?.trim().orEmpty()
      val httpsPort = System.getProperty("https.proxyPort")?.trim()?.toIntOrNull() ?: 0
      if (httpsHost.isNotEmpty() && httpsPort > 0) {
        return "http://$httpsHost:$httpsPort"
      }
      val httpHost = System.getProperty("http.proxyHost")?.trim().orEmpty()
      val httpPort = System.getProperty("http.proxyPort")?.trim()?.toIntOrNull() ?: 0
      if (httpHost.isNotEmpty() && httpPort > 0) {
        return "http://$httpHost:$httpPort"
      }
    } catch (_: Throwable) {
      // Direct / VPN TUN mode (no HTTP proxy)
    }

    return ""
  }

  @Synchronized
  private fun syncSystemProxyToDisk() {
    try {
      val baseDir = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
        dataDir
      } else {
        File(applicationInfo.dataDir)
      }
      val target = File(baseDir, "android_system_proxy.txt")
      val tmp = File(baseDir, "android_system_proxy.txt.tmp")
      val proxyUrl = resolveSystemProxyUrl()
      tmp.writeText(proxyUrl, Charsets.UTF_8)
      if (!tmp.renameTo(target)) {
        target.writeText(proxyUrl, Charsets.UTF_8)
        tmp.delete()
      }
    } catch (_: Throwable) {
      // Non-fatal
    }
  }
}
