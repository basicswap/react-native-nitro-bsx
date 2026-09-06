#include <fbjni/fbjni.h>
#include <jni.h>

#include "NitroBSXOnLoad.hpp"

// Nitrogen generates registerAllNatives() but not the entry point that calls
// it. Without this the library loads cleanly and the HybridObjectRegistry stays
// empty, which surfaces in js as "NitroBSX has not yet been registered".
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *) {
  return facebook::jni::initialize(
      vm, []() { margelo::nitro::nitrobsx::registerAllNatives(); });
}
