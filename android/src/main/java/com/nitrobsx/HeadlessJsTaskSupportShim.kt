package com.nitrobsx

import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.jstasks.HeadlessJsTaskContext

/**
 * React Native 0.83 ships HeadlessJsTaskSupportModule but registers it in no
 * package, so AppRegistry's notifyTaskFinished() finds no module and silently
 * does nothing - every headless task then runs to its native timeout, and the
 * wake service holds its notification for the full five minutes after the task
 * has already returned. Fixed upstream in facebook/react-native#56267; this is
 * that registration, done from here because the app cannot reach the internal
 * class. Delete once the host app is on a release containing the fix - it
 * declares canOverrideExistingModule for exactly that overlap.
 */
class HeadlessJsTaskSupportShim(reactContext: ReactApplicationContext) :
  ReactContextBaseJavaModule(reactContext) {

  override fun getName() = "HeadlessJsTaskSupport"

  override fun canOverrideExistingModule() = true

  @ReactMethod
  fun notifyTaskFinished(taskId: Double) {
    val taskContext = HeadlessJsTaskContext.getInstance(reactApplicationContext)
    val id = taskId.toInt()
    if (taskContext.isTaskRunning(id)) {
      taskContext.finishTask(id)
    }
  }

  @ReactMethod
  fun notifyTaskRetry(taskId: Double, promise: Promise) {
    val taskContext = HeadlessJsTaskContext.getInstance(reactApplicationContext)
    val id = taskId.toInt()
    promise.resolve(taskContext.isTaskRunning(id) && taskContext.retryTask(id))
  }
}
