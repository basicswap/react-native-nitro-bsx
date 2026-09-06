package com.nativelocalstorage

import android.content.Context
import android.content.SharedPreferences
import android.util.Log
import com.nativelocalstorage.NativeLocalStorageSpec
import com.facebook.react.bridge.ReactApplicationContext

import com.facebook.react.bridge.Arguments
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeout
import io.ktor.server.cio.*
import io.ktor.server.engine.*
import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.ktor.server.request.*
import kotlin.concurrent.thread
import java.util.UUID


private const val TAG = "NativeLocalStorageModule"

class NativeLocalStorageModule(reactContext: ReactApplicationContext) : NativeLocalStorageSpec(reactContext) {

  override fun getName() = NAME

  override fun setItem(value: String, key: String) {
    val sharedPref = getReactApplicationContext().getSharedPreferences("my_prefs", Context.MODE_PRIVATE)
    val editor = sharedPref.edit()
    editor.putString(key, value)
    editor.apply()
  }

  override fun getItem(key: String): String? {
    val sharedPref = getReactApplicationContext().getSharedPreferences("my_prefs", Context.MODE_PRIVATE)
    val username = sharedPref.getString(key, null)
    return username.toString()
  }

  override fun removeItem(key: String) {
    val sharedPref = getReactApplicationContext().getSharedPreferences("my_prefs", Context.MODE_PRIVATE)
    val editor = sharedPref.edit()
    editor.remove(key)
    editor.apply()
  }

  override fun clear() {
    val sharedPref = getReactApplicationContext().getSharedPreferences("my_prefs", Context.MODE_PRIVATE)
    val editor = sharedPref.edit()
    editor.clear()
    editor.apply()
  }

  private var server: CIOApplicationEngine? = null
  private val pendingCalls = mutableMapOf<String, CompletableDeferred<String>>()

  suspend fun emitAndAwait(method: String, payload: String): String {
    val requestId = UUID.randomUUID().toString()
    val deferred = CompletableDeferred<String>()
    pendingCalls[requestId] = deferred
    val req_params = Arguments.createMap().apply {
      putString("reqid", requestId) // internal id
      putString("method", method)
      putString("data", payload)
    }
    emitOnRpcData(req_params)
    // Wait for JS to call resolveRpc, or timeout after 10s
    return withTimeout(10000) {
      deferred.await()
    }
  }

  override fun startServer(port: Double) {
    // Use a standard Java/Kotlin thread to ensure the
    // RN Bridge thread isn't held up during initialization
    thread(start = true) {
      try {
        server = embeddedServer(CIO, port = port.toInt()) {
          routing {
            post("/getinfo") {
              val body = call.receiveText()
              try {
                  val result = emitAndAwait("getinfo", body)
                  call.respondText(result)
              } catch (e: Exception) {
                  call.respondText("JS Response Timeout", status = io.ktor.http.HttpStatusCode.GatewayTimeout)
              }
            }
            post("/prevout") {
              val body = call.receiveText()
              try {
                  val result = emitAndAwait("prevout", body)
                  call.respondText(result)
              } catch (e: Exception) {
                  call.respondText("JS Response Timeout", status = io.ktor.http.HttpStatusCode.GatewayTimeout)
              }
            }
            post("/") {
              val body = call.receiveText()
              try {
                  val result = emitAndAwait("", body)
                  call.respondText(result)
              } catch (e: Exception) {
                  call.respondText("JS Response Timeout", status = io.ktor.http.HttpStatusCode.GatewayTimeout)
              }

            }
          }
        }
        // start(wait = false) returns immediately after starting the engine
        server?.start(wait = false)
      } catch (e: Exception) {
        e.printStackTrace()
      }
    }
  }

  override fun resolveRpc(requestId: String, response: String) {
    Log.d(TAG, "resolveRpc")
    pendingCalls.remove(requestId)?.complete(response)
  }

  override fun stopServer() {
    // Stops the server gracefully
    server?.stop(1000, 5000)
    server = null
  }
  companion object {
    const val NAME = "NativeLocalStorage"
  }
}
