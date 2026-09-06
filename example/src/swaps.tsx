import { useState, useEffect, useCallback } from "react";
import {
  StyleSheet,
  View,
  Text,
  TouchableOpacity,
  ScrollView,
  Button,
} from "react-native";
import { useFocusEffect } from "@react-navigation/native";

import NitroBSX from "../../src/NativeNitroBSX";
import RemoveButton from "./RemoveButton";
import { describeRemoval, removeRequests, requestFinished } from "./remove";
import type { SwapSummary } from "./types";

export default function SwapsScreen({ navigation }: any) {
  const [swap_rows, setSwapRows] = useState<SwapSummary[]>([]);

  const fetchSwaps = () => {
    if (!NitroBSX.isRunning()) {
      return;
    }
    const rv: any = NitroBSX.listSwaps();
    if (rv.error) {
      // "busy" means the module held its locks; the next onMessage tick retries
      if (rv.error !== "busy") {
        console.error("listSwaps failed: ", rv.error);
      }
      return;
    }
    setSwapRows(rv.swaps ?? []);
  };

  useFocusEffect(
    useCallback(() => {
      fetchSwaps();
    }, [])
  );

  useEffect(() => {
    const subscription = NitroBSX.onMessage(() => {
      fetchSwaps();
    });
    return () => subscription.remove();
  }, []);

  return (
    <View style={styles.container}>
      <View style={styles.newSwap}>
        <Button
          title="New swap"
          onPress={() => navigation.navigate("NewSwap")}
        />
      </View>
      {/* Removes the request each finished swap belongs to, since a swap on its
          own leaves the request that funded it behind. */}
      <RemoveButton
        label="Remove finished"
        confirm="Permanently delete every finished swap and the requests they belong to?"
        onConfirm={async () => {
          const rv = removeRequests(requestFinished);
          fetchSwaps();
          return describeRemoval(rv, "Nothing finished to remove");
        }}
      />
      <ScrollView>
        {swap_rows.length === 0 && <Text style={styles.empty}>No swaps</Text>}
        {swap_rows.map((row) => (
          <TouchableOpacity
            key={row.id}
            style={styles.stackedRow}
            onPress={() => navigation.navigate("Swap", { swap_id: row.id })}
          >
            <Text style={styles.coins}>
              {row.coin_from} → {row.coin_to} · {row.state}
            </Text>
            <Text style={styles.secondary}>{row.created_at}</Text>
            <Text style={styles.secondary}>{row.id}</Text>
          </TouchableOpacity>
        ))}
      </ScrollView>
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
    alignItems: "stretch",
    justifyContent: "center",
  },
  empty: { textAlign: "center", padding: 20 },
  coins: { fontWeight: "bold" },
  secondary: { color: "#666" },
  newSwap: { padding: 10 },
  stackedRow: {
    alignItems: "flex-start",
    padding: 10,
    borderBottomWidth: 1,
    borderColor: "#ccc",
  },
  row: {
    flexDirection: "row",
    justifyContent: "space-between",
    padding: 10,
    borderBottomWidth: 1,
    borderColor: "#ccc",
  },
});
