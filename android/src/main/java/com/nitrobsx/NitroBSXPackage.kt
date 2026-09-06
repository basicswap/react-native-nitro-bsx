package com.nitrobsx

import com.facebook.react.ReactPackage
import com.facebook.react.bridge.NativeModule
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.uimanager.ViewManager
import com.margelo.nitro.nitrobsx.NitroBSXOnLoad

/**
 * Autolinking instantiates this at startup, which is what loads the native
 * library and lets NitroBSXOnLoad register the hybrid object. Without it the
 * registry stays empty and createHybridObject("NitroBSX") throws.
 *
 * The foreground service controller is exported from here rather than from a
 * package of its own so that host apps gain it through autolinking, with no
 * entry to add to their MainApplication.
 */
class NitroBSXPackage : ReactPackage {
  init {
    NitroBSXOnLoad.initializeNative()
  }

  override fun createNativeModules(reactContext: ReactApplicationContext): List<NativeModule> =
    listOf(BSXServiceController(reactContext), HeadlessJsTaskSupportShim(reactContext))

  override fun createViewManagers(reactContext: ReactApplicationContext): List<ViewManager<*, *>> =
    emptyList()
}
