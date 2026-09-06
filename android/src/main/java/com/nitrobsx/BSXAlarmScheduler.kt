package com.nitrobsx

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.PowerManager
import android.util.Log
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.OutOfQuotaPolicy
import androidx.work.WorkManager

object BSXAlarmScheduler {
  private const val TAG = "BSXAlarmScheduler"

  // One alarm for the app, not one per swap. The wake brings the core up and
  // lets the engine act on everything that is due, so a second alarm would only
  // start a second identical task - and a per-swap request code keyed on a
  // string hash could collide and drop one silently.
  private const val REQUEST_CODE = 1

  private const val WAKE_LOCK_MS = 30_000L

  private fun pendingIntent(context: Context): PendingIntent {
    val intent = Intent(context, BSXAlarmReceiver::class.java).apply {
      action = BSXAlarmReceiver.ACTION_WAKE
    }
    return PendingIntent.getBroadcast(
      context,
      REQUEST_CODE,
      intent,
      PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
    )
  }

  /**
   * Wakes the device at [atMillis], replacing whatever was armed before.
   *
   * Exact only where the permission is already held. An exact alarm needs
   * SCHEDULE_EXACT_ALARM, which the user grants by hand, or USE_EXACT_ALARM,
   * which the play store keeps for clocks and calendars - and against a timelock
   * measured in days, a wake batched into the next few minutes costs nothing
   * while not waking at all costs the swap.
   */
  fun schedule(context: Context, atMillis: Long) {
    val manager = context.getSystemService(AlarmManager::class.java) ?: run {
      Log.e(TAG, "No AlarmManager")
      return
    }
    val exact = Build.VERSION.SDK_INT < Build.VERSION_CODES.S || manager.canScheduleExactAlarms()
    try {
      if (exact) {
        manager.setExactAndAllowWhileIdle(
          AlarmManager.RTC_WAKEUP, atMillis, pendingIntent(context)
        )
      } else {
        manager.setAndAllowWhileIdle(
          AlarmManager.RTC_WAKEUP, atMillis, pendingIntent(context)
        )
      }
      Log.i(TAG, "Wake at $atMillis, exact $exact")
    } catch (e: SecurityException) {
      // canScheduleExactAlarms can be revoked between the check and the call.
      Log.w(TAG, "Exact alarm refused, falling back: ${e.message}")
      manager.setAndAllowWhileIdle(
        AlarmManager.RTC_WAKEUP, atMillis, pendingIntent(context)
      )
    }
  }

  /**
   * Keeps the device awake from the broadcast returning until the job starts.
   * Timed and never released by hand: nothing here outlives onReceive to do it.
   */
  private fun bridgeToWorker(context: Context) {
    val power = context.getSystemService(PowerManager::class.java) ?: return
    try {
      power.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "nitrobsx:wake-enqueue")
        .acquire(WAKE_LOCK_MS)
    } catch (e: Exception) {
      Log.w(TAG, "Could not hold a wake lock for the handover: ${e.message}")
    }
  }

  fun cancel(context: Context) {
    context.getSystemService(AlarmManager::class.java)?.cancel(pendingIntent(context))
    Log.i(TAG, "Cancelled wake")
  }

  /**
   * Hands the wake to WorkManager, which the system starts on our behalf.
   *
   * Not a foreground service: android 12 refuses one started from a broadcast
   * unless the caller is exempt, and only an exact alarm is.
   */
  fun startWakeTask(context: Context) {
    bridgeToWorker(context)
    val request = OneTimeWorkRequestBuilder<BSXWakeWorker>()
      .setExpedited(OutOfQuotaPolicy.RUN_AS_NON_EXPEDITED_WORK_REQUEST)
      .build()
    try {
      WorkManager.getInstance(context).enqueueUniqueWork(
        BSXWakeWorker.WORK_NAME, ExistingWorkPolicy.KEEP, request
      )
      Log.i(TAG, "Wake task enqueued")
    } catch (e: Exception) {
      Log.e(TAG, "Could not enqueue the wake task: ${e.message}")
    }
  }
}
