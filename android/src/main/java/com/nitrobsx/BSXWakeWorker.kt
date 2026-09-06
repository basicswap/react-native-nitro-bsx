package com.nitrobsx

import android.content.Context
import android.os.Bundle
import android.util.Log
import androidx.work.CoroutineWorker
import androidx.work.ForegroundInfo
import androidx.work.WorkerParameters
import com.facebook.react.ReactApplication
import com.facebook.react.ReactInstanceEventListener
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.ReactContext
import com.facebook.react.bridge.UiThreadUtil
import com.facebook.react.jstasks.HeadlessJsTaskConfig
import com.facebook.react.jstasks.HeadlessJsTaskContext
import com.facebook.react.jstasks.HeadlessJsTaskEventListener
import kotlin.coroutines.resume
import kotlinx.coroutines.suspendCancellableCoroutine

/**
 * Runs the swap engine when there is no ui to run it.
 *
 * A headless task rather than a plain Service: the core is owned by the js side,
 * so resuming a swap needs a React context, which only a headless task brings up
 * without an activity.
 *
 * An expedited job rather than a foreground service: android 12 refuses a
 * foreground service started from the alarm's broadcast, while work enqueued
 * here is started by the system.
 */
class BSXWakeWorker(appContext: Context, params: WorkerParameters) :
  CoroutineWorker(appContext, params) {

  companion object {
    private const val TAG = "BSXWakeWorker"
    const val WORK_NAME = "bsx-wake"

    // Must match the host's AppRegistry.registerHeadlessTask; nothing checks it.
    const val TASK_NAME = "BSXWakeTask"

    // Long enough for the engine to reach the chain and act; it is killed here.
    const val TIMEOUT_MS = 5L * 60L * 1000L
  }

  /** Only reached below android 12, where an expedited job runs as a service. */
  override suspend fun getForegroundInfo(): ForegroundInfo {
    BSXNotifications.createChannel(applicationContext)
    val notification = BSXNotifications.build(applicationContext, "Checking a swap")
    return ForegroundInfo(BSXNotifications.WAKE_ID, notification)
  }

  override suspend fun doWork(): Result {
    val application = applicationContext as? ReactApplication ?: run {
      Log.e(TAG, "Not a ReactApplication, cannot run the wake task")
      return Result.failure()
    }

    return suspendCancellableCoroutine { continuation ->
      UiThreadUtil.runOnUiThread {
        val context = currentReactContext(application)
        if (context != null) {
          startTask(context, continuation::resume)
        } else {
          startReactAndTask(application, continuation::resume)
        }
      }
    }
  }

  private fun currentReactContext(application: ReactApplication): ReactContext? =
    try {
      application.reactHost?.currentReactContext
    } catch (e: Throwable) {
      @Suppress("DEPRECATION")
      application.reactNativeHost.reactInstanceManager.currentReactContext
    }

  private fun startReactAndTask(application: ReactApplication, done: (Result) -> Unit) {
    val host = application.reactHost
    if (host == null) {
      @Suppress("DEPRECATION")
      val manager = application.reactNativeHost.reactInstanceManager
      manager.addReactInstanceEventListener(
        object : ReactInstanceEventListener {
          override fun onReactContextInitialized(context: ReactContext) {
            manager.removeReactInstanceEventListener(this)
            startTask(context, done)
          }
        }
      )
      manager.createReactContextInBackground()
      return
    }
    host.addReactInstanceEventListener(
      object : ReactInstanceEventListener {
        override fun onReactContextInitialized(context: ReactContext) {
          host.removeReactInstanceEventListener(this)
          startTask(context, done)
        }
      }
    )
    host.start()
  }

  private fun startTask(reactContext: ReactContext, done: (Result) -> Unit) {
    val taskContext = HeadlessJsTaskContext.getInstance(reactContext)
    val config = HeadlessJsTaskConfig(
      TASK_NAME,
      Arguments.fromBundle(Bundle()),
      TIMEOUT_MS,
      true
    )

    // Registered before the task starts: a task that finishes synchronously
    // would otherwise leave the worker waiting for an event already sent.
    val listener = object : HeadlessJsTaskEventListener {
      override fun onHeadlessJsTaskStart(taskId: Int) = Unit

      override fun onHeadlessJsTaskFinish(taskId: Int) {
        taskContext.removeTaskEventListener(this)
        Log.i(TAG, "Wake task $taskId finished")
        done(Result.success())
      }
    }
    taskContext.addTaskEventListener(listener)

    try {
      val taskId = taskContext.startTask(config)
      Log.i(TAG, "Wake task $taskId started")
    } catch (e: Throwable) {
      taskContext.removeTaskEventListener(listener)
      Log.e(TAG, "Could not start the wake task: ${e.message}")
      done(Result.failure())
    }
  }
}
