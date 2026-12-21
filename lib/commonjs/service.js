"use strict";

Object.defineProperty(exports, "__esModule", {
  value: true
});
exports.stopBackgroundService = exports.startBackgroundService = exports.setBackgroundSwapActive = exports.scheduleWake = exports.readLog = exports.cancelWake = exports.WAKE_TASK_NAME = void 0;
var _reactNative = require("react-native");
/**
 * Android foreground service. It runs no code of its own — it exists so the OS
 * keeps the process, and with it the core's native thread, alive while a swap
 * is in flight. iOS has no equivalent: a swap there stops when the app is
 * suspended.
 */
const controller = _reactNative.NativeModules.BSXServiceController;
const call = (method, ...args) => {
  if (_reactNative.Platform.OS !== "android") {
    return;
  }
  if (!controller) {
    // Reaching here means autolinking did not pick the module up. Swaps still
    // run, but only while the app is foregrounded, so say so loudly.
    console.warn("BSXServiceController is not linked: swaps will not survive backgrounding");
    return;
  }
  controller[method](...args);
};
const startBackgroundService = () => call("startForegroundService");
exports.startBackgroundService = startBackgroundService;
const stopBackgroundService = () => call("stopForegroundService");
exports.stopBackgroundService = stopBackgroundService;
const setBackgroundSwapActive = active => call("setSwapActive", active);

/**
 * The name the host registers the wake task under. It is a string on both sides
 * and nothing checks the two agree, so it is exported rather than written twice.
 */
exports.setBackgroundSwapActive = setBackgroundSwapActive;
const WAKE_TASK_NAME = exports.WAKE_TASK_NAME = "BSXWakeTask";

/**
 * Wakes the device once, replacing whatever was armed before.
 *
 * One alarm covers every swap: the wake starts the core and the engine acts on
 * everything that is due, so a second would only start a second identical task.
 */
const scheduleWake = atMillis => call("scheduleWake", atMillis);
exports.scheduleWake = scheduleWake;
const cancelWake = () => call("cancelWake");

/**
 * The app's own native log, most recent lines first cut to `maxLines`.
 *
 * Android only. Everything the engine reports goes to logcat, which js cannot
 * otherwise see, so this is the half of a bug report that says what the core was
 * doing. On iOS the engine writes the same log to `debug.log` in the directory
 * given to setDataDir, and once past 4 MiB moves it to `debug_01.log`.
 *
 * Never throws: a report missing the native log is worth more than no report, so
 * a failure comes back as the text of itself.
 */
exports.cancelWake = cancelWake;
const readLog = async (maxLines = 2000) => {
  if (_reactNative.Platform.OS !== "android") {
    return "not available on this platform";
  }
  if (!controller) {
    return "BSXServiceController is not linked";
  }
  try {
    return await controller.readLog(maxLines);
  } catch (e) {
    return `could not be read: ${e.message}`;
  }
};
exports.readLog = readLog;
//# sourceMappingURL=service.js.map