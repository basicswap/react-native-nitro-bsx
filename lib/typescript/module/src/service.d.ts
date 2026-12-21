export declare const startBackgroundService: () => void;
export declare const stopBackgroundService: () => void;
export declare const setBackgroundSwapActive: (active: boolean) => void;
/**
 * The name the host registers the wake task under. It is a string on both sides
 * and nothing checks the two agree, so it is exported rather than written twice.
 */
export declare const WAKE_TASK_NAME = "BSXWakeTask";
/**
 * Wakes the device once, replacing whatever was armed before.
 *
 * One alarm covers every swap: the wake starts the core and the engine acts on
 * everything that is due, so a second would only start a second identical task.
 */
export declare const scheduleWake: (atMillis: number) => void;
export declare const cancelWake: () => void;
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
export declare const readLog: (maxLines?: number) => Promise<string>;
//# sourceMappingURL=service.d.ts.map