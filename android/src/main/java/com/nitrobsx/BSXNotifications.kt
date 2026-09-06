package com.nitrobsx

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import androidx.core.app.NotificationCompat

/**
 * The one notification both services show. Shared because a service started with
 * startForegroundService has a few seconds to call startForeground or the system
 * kills the app, so the wake needs the same notification the long-running
 * service uses.
 */
object BSXNotifications {
  const val CHANNEL_ID = "BSXForegroundServiceChannel"
  const val FOREGROUND_ID = 101
  const val WAKE_ID = 102

  fun createChannel(context: Context) {
    val channel = NotificationChannel(
      CHANNEL_ID,
      "Swaps",
      NotificationManager.IMPORTANCE_LOW
    )
    context.getSystemService(NotificationManager::class.java)?.createNotificationChannel(channel)
  }

  fun build(context: Context, text: String): Notification {
    val label = context.applicationInfo.loadLabel(context.packageManager)
    val launch = context.packageManager.getLaunchIntentForPackage(context.packageName)?.let {
      PendingIntent.getActivity(
        context, 0, it, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
      )
    }

    return NotificationCompat.Builder(context, CHANNEL_ID)
      .setContentTitle(label)
      .setContentText(text)
      .setSmallIcon(R.drawable.bsx_ic_stat_swap)
      .setContentIntent(launch)
      .setOngoing(true)
      .setPriority(NotificationCompat.PRIORITY_LOW)
      .build()
  }
}
