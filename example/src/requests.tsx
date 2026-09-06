import { useState, useEffect, useCallback } from "react";
import {
  StyleSheet,
  View,
  Text,
  TouchableOpacity,
  ScrollView,
} from "react-native";
import { useFocusEffect } from "@react-navigation/native";

import NitroBSX from "../../src/NativeNitroBSX";
import RemoveButton from "./RemoveButton";
import { describeRemoval, removeRequests, requestExpired } from "./remove";
import type { SwapRequestSummary } from "./types";

export default function RequestsScreen({ navigation }: any) {
  const [request_rows, setRequestRows] = useState<SwapRequestSummary[]>([]);

  const fetchRequests = () => {
    if (!NitroBSX.isRunning()) {
      return;
    }
    const rv: any = NitroBSX.listRequests();
    if (rv.error) {
      // "busy" means the module held its locks; the next onMessage tick retries
      if (rv.error !== "busy") {
        console.error("listRequests failed: ", rv.error);
      }
      return;
    }
    setRequestRows(rv.requests ?? []);
  };

  useFocusEffect(
    useCallback(() => {
      fetchRequests();
    }, [])
  );

  useEffect(() => {
    const subscription = NitroBSX.onMessage(() => {
      fetchRequests();
    });
    return () => subscription.remove();
  }, []);

  return (
    <View style={styles.container}>
      <RemoveButton
        label="Remove expired"
        confirm="Permanently delete every request that drew no offer it can still accept?"
        onConfirm={async () => {
          const rv = removeRequests(requestExpired);
          fetchRequests();
          return describeRemoval(rv, "Nothing expired to remove");
        }}
      />
      <ScrollView>
        {request_rows.length === 0 && (
          <Text style={styles.empty}>No requests</Text>
        )}
        {request_rows.map((row) => (
          <TouchableOpacity
            key={row.id}
            style={styles.row}
            onPress={() =>
              navigation.navigate("Request", { request_id: row.id })
            }
          >
            <Text style={styles.coins}>
              {row.coin_from} → {row.coin_to}
            </Text>
            <Text>{row.state}</Text>
            <Text>{row.created_at}</Text>
            <Text>{row.id.slice(0, 8)}…</Text>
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
  row: {
    flexDirection: "row",
    justifyContent: "space-between",
    padding: 10,
    borderBottomWidth: 1,
    borderColor: "#ccc",
  },
});
