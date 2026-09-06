import { useState, useEffect, useCallback } from "react";
import { BackHandler, StyleSheet, View, Text, ScrollView } from "react-native";
import { useFocusEffect } from "@react-navigation/native";

import NitroBSX from "../../src/NativeNitroBSX";
import RemoveButton from "./RemoveButton";
import { removeSwap } from "./remove";
import type { SwapDetails, SwapEvent } from "./types";

const LabeledRow = ({ label, value }: { label: string; value: string }) => (
  <View style={styles.row}>
    <Text style={styles.label}>{label}</Text>
    <Text>{value}</Text>
  </View>
);

const EventRow = ({ event }: { event: SwapEvent }) => (
  <View style={styles.stackedRow}>
    <Text style={styles.label}>
      {event.event_type}
      {event.event_sub_type ? `: ${event.event_sub_type}` : ""}
    </Text>
    <Text style={styles.secondary}>{event.time}</Text>
    {(event.event_msg ?? event.event_data) ? (
      <Text>{String(event.event_msg ?? event.event_data)}</Text>
    ) : null}
  </View>
);

export default function SwapScreen({ route, navigation }: any) {
  const swap_id = route?.params?.swap_id;
  const [swap_info, setSwapInfo] = useState<SwapDetails | null>(null);

  useFocusEffect(
    useCallback(() => {
      const subscription = BackHandler.addEventListener(
        "hardwareBackPress",
        () => {
          navigation.navigate("Swaps");
          return true;
        }
      );
      return () => subscription.remove();
    }, [navigation])
  );

  const fetchSwap = useCallback(() => {
    if (!swap_id || !NitroBSX.isRunning()) {
      return;
    }
    const rv = NitroBSX.getSwapInfo(swap_id) as SwapDetails;
    if (rv.error === "busy") {
      return;
    }
    if (rv.error) {
      navigation.navigate("Swaps");
      return;
    }
    setSwapInfo(rv);
  }, [swap_id, navigation]);

  useFocusEffect(fetchSwap);

  useEffect(() => {
    const subscription = NitroBSX.onMessage(() => {
      fetchSwap();
    });
    return () => subscription.remove();
  }, [fetchSwap]);

  if (!swap_info) {
    return (
      <View style={styles.container}>
        <Text style={styles.empty}>No swap selected</Text>
      </View>
    );
  }

  return (
    <View style={styles.container}>
      <ScrollView>
        {swap_info.error && (
          <LabeledRow label="Error" value={swap_info.error} />
        )}
        <View style={styles.stackedRow}>
          <Text style={styles.label}>ID</Text>
          <Text selectable>{swap_info.id}</Text>
        </View>
        <LabeledRow label="State" value={swap_info.state} />
        <LabeledRow label="Created" value={swap_info.created_at} />
        {swap_info.expire_at && (
          <LabeledRow label="Expires" value={swap_info.expire_at} />
        )}
        <LabeledRow
          label="Role"
          value={
            swap_info.initiating ? "Leader (pushed)" : "Follower (bridged)"
          }
        />
        <LabeledRow
          label="From"
          value={`${swap_info.amount_from} ${swap_info.coin_from}`}
        />
        <LabeledRow
          label="To"
          value={`${swap_info.amount_to} ${swap_info.coin_to}`}
        />
        {swap_info.lock_type && (
          <LabeledRow
            label="Locks"
            value={`${swap_info.lock_type} ${swap_info.lock_time_1} / ${swap_info.lock_time_2}`}
          />
        )}

        <Text style={styles.section}>Chain fees</Text>
        <LabeledRow
          label={swap_info.coin_from}
          value={`~${swap_info.chain_fee_from ?? "?"} (${swap_info.fee_rate_from} sat/kvB)`}
        />
        <LabeledRow
          label={swap_info.coin_to}
          value={`~${swap_info.chain_fee_to ?? "?"} (${swap_info.fee_rate_to} sat/kvB)`}
        />

        <Text style={styles.section}>Swap fees</Text>
        {(swap_info.fees ?? []).length === 0 ? (
          <Text style={styles.empty}>No fees configured</Text>
        ) : (
          <>
            {swap_info.fees?.map((fee) => (
              <LabeledRow
                key={fee.desc}
                label={`${fee.desc} (${Number(fee.bps) / 100}%)`}
                value={`${fee.amount} ${swap_info.fees_coin}`}
              />
            ))}
            <LabeledRow
              label="Total"
              value={`${swap_info.fees_total} ${swap_info.fees_coin}`}
            />
          </>
        )}

        <Text style={styles.section}>Events</Text>
        {(swap_info.events ?? []).map((event) => (
          <EventRow key={event.id} event={event} />
        ))}

        <RemoveButton
          label="Delete swap"
          confirm="Permanently delete this swap and its events?"
          onConfirm={async () => {
            removeSwap(swap_id);
            navigation.navigate("Swaps");
            return "Removed";
          }}
        />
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
  label: { fontWeight: "bold" },
  section: { fontWeight: "bold", fontSize: 16, padding: 10 },
  row: {
    flexDirection: "row",
    justifyContent: "space-between",
    padding: 10,
    borderBottomWidth: 1,
    borderColor: "#ccc",
  },
  // An event's message is free text, and on one line it runs off the screen -
  // which is the thing most worth reading when a swap fails.
  stackedRow: {
    alignItems: "flex-start",
    padding: 10,
    borderBottomWidth: 1,
    borderColor: "#ccc",
  },
  secondary: { color: "#666" },
});
