package com.nitrobsx

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log

/**
 * Receives a scheduled wake and hands it to the headless task.
 *
 * The alarm is what makes a closed app survivable without trusting anyone to
 * watch the chain on our behalf: a swap's deadlines are known when it is set up,
 * they are hours or days out, and the device can wake itself for them.
 */
class BSXAlarmReceiver : BroadcastReceiver() {
  companion object {
    const val ACTION_WAKE = "com.nitrobsx.action.WAKE"
    private const val TAG = "BSXAlarmReceiver"
  }

  override fun onReceive(context: Context, intent: Intent) {
    Log.i(TAG, "Wake: ${intent.action}")

    // The same for a boot or a package replacement as for the alarm itself:
    // both clear the alarms while leaving the swaps that needed them, and the
    // task reads the db and re-arms either way.
    BSXAlarmScheduler.startWakeTask(context)
  }
}
