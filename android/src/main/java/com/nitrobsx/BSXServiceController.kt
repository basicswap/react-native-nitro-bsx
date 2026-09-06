package com.nitrobsx

import android.content.Intent
import android.os.Process
import android.util.Log
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod

class BSXServiceController(reactContext: ReactApplicationContext) :
  ReactContextBaseJavaModule(reactContext) {

  companion object {
    private const val TAG = "BSXServiceController"
  }

  override fun getName(): String = "BSXServiceController"

  /**
   * Never throws: a wake has no ui, so android refuses this start, and failing
   * here would take the core start down with it.
   */
  @ReactMethod
  fun startForegroundService() {
    val context = reactApplicationContext
    try {
      context.startForegroundService(Intent(context, BSXForegroundService::class.java))
    } catch (e: Exception) {
      Log.w(TAG, "Could not start the foreground service: ${e.message}")
    }
  }

  @ReactMethod
  fun stopForegroundService() {
    val context = reactApplicationContext
    context.stopService(Intent(context, BSXForegroundService::class.java))
  }

  @ReactMethod
  fun setSwapActive(active: Boolean) {
    BSXForegroundService.setSwapActive(reactApplicationContext, active)
  }

  @ReactMethod
  fun scheduleWake(atMillis: Double) {
    BSXAlarmScheduler.schedule(reactApplicationContext, atMillis.toLong())
  }

  @ReactMethod
  fun cancelWake() {
    BSXAlarmScheduler.cancel(reactApplicationContext)
  }

  /**
   * This process's own logcat output, the most recent [maxLines] lines.
   *
   * The engine logs to logcat and nowhere else, so a bug report without this
   * carries the js half of a swap and none of the native half.
   *
   * No permission is involved and none can be: READ_LOGS is a system permission
   * an app cannot hold, and logd instead lets a process read back what its own
   * uid wrote. `--pid` narrows that to this process, so another app's output
   * cannot be collected even by accident.
   */
  @ReactMethod
  fun readLog(maxLines: Double, promise: Promise) {
    try {
      val process = Runtime.getRuntime().exec(
        arrayOf("logcat", "-d", "-v", "time", "--pid=${Process.myPid()}")
      )
      // Bounded while reading rather than after: the module logs a line per db
      // open, so a busy session is megabytes, and only the tail is wanted.
      val keep = maxLines.toInt().coerceAtLeast(1)
      val lines = ArrayDeque<String>()
      process.inputStream.bufferedReader().useLines { seq ->
        for (line in seq) {
          if (lines.size == keep) {
            lines.removeFirst()
          }
          lines.addLast(line)
        }
      }
      process.waitFor()
      promise.resolve(lines.joinToString("\n"))
    } catch (e: Exception) {
      promise.reject("readLog", e)
    }
  }
}
