package com.nitrobsx

import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.util.Log

/**
 * Keeps the hosting process alive while a swap is in flight. The service has no
 * work of its own: the swap core runs on a native thread, and Android will kill
 * a backgrounded process and take that thread with it mid-swap.
 */
class BSXForegroundService : Service() {
  companion object {
    private const val TAG = "BSXForegroundService"
    private val lock = Any()
    private var running = false
    private var swapActive = false

    fun setSwapActive(context: Context, active: Boolean) {
      synchronized(lock) {
        swapActive = active
        if (running) {
          context.getSystemService(NotificationManager::class.java)
            ?.notify(BSXNotifications.FOREGROUND_ID, buildNotification(context))
        }
      }
    }

    private fun buildNotification(context: Context) =
      BSXNotifications.build(context, if (swapActive) "Swap in progress" else "Ready for swaps")
  }

  override fun onBind(intent: Intent?): IBinder? = null

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    BSXNotifications.createChannel(this)
    val notification = synchronized(lock) {
      running = true
      buildNotification(this)
    }

    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
      startForeground(
        BSXNotifications.FOREGROUND_ID,
        notification,
        ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
      )
    } else {
      startForeground(BSXNotifications.FOREGROUND_ID, notification)
    }

    // Not START_STICKY: a restart would revive the notification without the js
    // side having re-initialised the core, showing a swap running when none is.
    return START_NOT_STICKY
  }

  override fun onDestroy() {
    synchronized(lock) {
      running = false
      // A notify racing the stop would otherwise outlive the service
      getSystemService(NotificationManager::class.java)?.cancel(BSXNotifications.FOREGROUND_ID)
    }
    super.onDestroy()
  }

  override fun onTaskRemoved(rootIntent: Intent?) {
    // Nothing but a marker for now: whether the service should stop here turns
    // on whether the react context outlives the swipe, and that is measured
    // against this line rather than assumed.
    Log.i(TAG, "onTaskRemoved")
    super.onTaskRemoved(rootIntent)
  }
}
