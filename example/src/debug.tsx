import { useEffect, useState, useContext } from "react";
import { StyleSheet, View, Text, Button, useColorScheme } from "react-native";
import { NotificationsDispatchContext } from "./contexts";
import { stringifyRpc } from "./json";
import { JS_VERSION } from "./version";
import MessageList from "./messageList";

import NitroBSX from "../../src/NativeNitroBSX";

// getInfo is declared as Object in the codegen spec, which cannot describe a
// record, so the shape the module actually returns is named here instead.
type BSXInfo = {
  connected: boolean;
  coins: Record<string, { chain_height: number }>;
};

type ChainRow = { ticker: string; chain_height: number };

const startNitroBSXModule = async () => {
  console.info("startNitroBSXModule");
  try {
    if (NitroBSX.isRunning()) {
      throw new Error("BSX Module is already running");
    }
    const rv = await NitroBSX.initialise();
    console.log("NitroBSX initialised " + rv);
  } catch (error: any) {
    console.error("NitroBSX error:", error.message);
  }
};

const stopNitroBSXModule = async () => {
  console.info("stopNitroBSXModule");
  try {
    if (!NitroBSX.isRunning()) {
      throw new Error("BSX Module is not running");
    }
    NitroBSX.stop();
  } catch (error: any) {
    console.error("NitroBSX error:", error.message);
  }
};

// Regtest only. Clears the db and the cached chain so the next handshake can anchor
// to a new chain, without restarting the app or losing the settings.
const resetNitroBSXModule = async () => {
  console.info("resetNitroBSXModule");
  try {
    const rv: any = NitroBSX.resetState();
    if (rv.error) {
      throw new Error(rv.error);
    }
    console.log("NitroBSX state reset");
  } catch (error: any) {
    console.error("NitroBSX error:", error.message);
  }
};

export default function DebugScreen() {
  const colour_scheme = useColorScheme();
  const is_dark_mode = colour_scheme === "dark";
  const [is_running, setIsRunning] = useState(false);
  const [connected, setConnected] = useState(false);
  const [chain_rows, setChainRows] = useState<ChainRow[]>([]);
  const [native_version, setNativeVersion] = useState("?");
  let setMessageRows = useContext(NotificationsDispatchContext);
  const text_style = { color: is_dark_mode ? "#FFFFFF" : "#000000" };

  // Polled rather than driven by onMessage so the heights keep updating while
  // the module is idle. Each setter is given the previous value when nothing
  // changed, so a tick that finds no new block does not re-render the screen.
  const refreshInfo = () => {
    if (!NitroBSX.isRunning()) {
      setIsRunning(false);
      setConnected(false);
      setChainRows((prev) => (prev.length === 0 ? prev : []));
      return;
    }
    setIsRunning(true);
    try {
      const info = NitroBSX.getInfo() as BSXInfo;
      setConnected(Boolean(info.connected));
      const rows: ChainRow[] = Object.entries(info.coins ?? {}).map(
        ([ticker, coin]) => ({ ticker, chain_height: coin.chain_height })
      );
      setChainRows((prev) =>
        prev.length === rows.length &&
        prev.every(
          (p, i) =>
            p.ticker === rows[i]!.ticker &&
            p.chain_height === rows[i]!.chain_height
        )
          ? prev
          : rows
      );
    } catch (error: any) {
      console.error("getInfo failed:", error.message);
    }
  };

  useEffect(() => {
    refreshInfo();
    const intervalId = setInterval(refreshInfo, 1000);
    return () => clearInterval(intervalId);
  }, []);

  useEffect(() => {
    try {
      setNativeVersion(NitroBSX.getVersionString());
    } catch (error: any) {
      setNativeVersion("unavailable");
    }
  }, []);

  return (
    <View style={styles.container}>
      <Button title="Start BSX" onPress={startNitroBSXModule} />
      <Button title="Stop BSX" onPress={stopNitroBSXModule} />
      <Button
        title="Reset BSX"
        onPress={() => {
          resetNitroBSXModule();
          setMessageRows([]);
        }}
      />
      <Button
        title="Log Mem Stats"
        onPress={() => {
          // Logged rather than rendered: this is for diffing successive samples
          // in logcat, and polling it would add churn to what it measures.
          try {
            console.log("MEMSTATS " + stringifyRpc(NitroBSX.getMemStats()));
          } catch (e) {
            console.log("MEMSTATS failed: " + String(e));
          }
        }}
      />
      <Text style={text_style}>
        JS: {JS_VERSION} Native: {native_version}
      </Text>
      <Text style={text_style}>Is Running: {String(is_running)}</Text>
      <Text style={text_style}>Connected: {String(connected)}</Text>

      <View style={styles.chains}>
        {chain_rows.length === 0 && (
          <Text style={text_style}>No active chains</Text>
        )}
        {chain_rows.map((row) => (
          <View key={row.ticker} style={styles.chain_row}>
            <Text style={text_style}>{row.ticker}</Text>
            <Text style={text_style}>{String(row.chain_height)}</Text>
          </View>
        ))}
      </View>

      <MessageList style={styles.messages} />
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
    alignItems: "center",
  },
  messages: { flex: 1, alignSelf: "stretch" },
  chains: { alignSelf: "stretch", paddingHorizontal: 10, paddingVertical: 5 },
  chain_row: {
    flexDirection: "row",
    justifyContent: "space-between",
    paddingVertical: 2,
  },
});
