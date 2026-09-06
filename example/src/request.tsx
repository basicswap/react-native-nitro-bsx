import { useState, useEffect, useCallback } from "react";
import {
  BackHandler,
  StyleSheet,
  View,
  Text,
  Button,
  TouchableOpacity,
  ScrollView,
} from "react-native";
import { useFocusEffect } from "@react-navigation/native";

import NitroBSX from "../../src/NativeNitroBSX";
import RemoveButton from "./RemoveButton";
import { removeRequest } from "./remove";
import type { SwapDetails, SwapRequestDetails } from "./types";

const LabeledRow = ({ label, value }: { label: string; value: string }) => (
  <View style={styles.row}>
    <Text style={styles.label}>{label}</Text>
    <Text>{value}</Text>
  </View>
);

// An id or a message on the same line as its label runs off the screen, and
// those are the two things most worth reading in full.
const StackedRow = ({ label, value }: { label: string; value: string }) => (
  <View style={styles.stackedRow}>
    <Text style={styles.label}>{label}</Text>
    <Text selectable>{value}</Text>
  </View>
);

export default function RequestScreen({ route, navigation }: any) {
  const request_id = route?.params?.request_id;
  const [request_info, setRequestInfo] = useState<SwapRequestDetails | null>(
    null
  );
  const [swaps, setSwaps] = useState<SwapDetails[]>([]);
  const [accept_error, setAcceptError] = useState("");

  useFocusEffect(
    useCallback(() => {
      const subscription = BackHandler.addEventListener(
        "hardwareBackPress",
        () => {
          navigation.navigate("Requests");
          return true;
        }
      );
      return () => subscription.remove();
    }, [navigation])
  );

  const fetchRequest = useCallback(() => {
    if (!request_id || !NitroBSX.isRunning()) {
      return;
    }
    const rv = NitroBSX.getRequestInfo(request_id) as SwapRequestDetails;
    if (rv.error === "busy") {
      return;
    }
    if (rv.error) {
      // The request is gone, most likely reset away: don't strand the user here.
      navigation.navigate("Requests");
      return;
    }
    setRequestInfo(rv);
  }, [request_id, navigation]);

  useFocusEffect(fetchRequest);

  useEffect(() => {
    const subscription = NitroBSX.onMessage(() => {
      fetchRequest();
    });
    return () => subscription.remove();
  }, [fetchRequest]);

  // getRequestInfo sets swapids to "error" when the lookup fails
  const swap_ids = Array.isArray(request_info?.swapids)
    ? request_info.swapids
    : [];

  // Keyed on the ids rather than refetched per notification: one getSwapInfo per
  // swap on every main loop pass would be a lot of db locks for a screen.
  const swap_id_key = swap_ids.join(",");
  useEffect(() => {
    const ids = swap_id_key ? swap_id_key.split(",") : [];
    const load = () =>
      setSwaps(
        ids
          .map((id) => NitroBSX.getSwapInfo(id) as SwapDetails)
          .filter((swap) => swap && !swap.error)
      );
    load();
    if (ids.length === 0) {
      return;
    }
    const timer = setInterval(load, 2000);
    return () => clearInterval(timer);
  }, [swap_id_key]);

  const acceptOffer = async (offer_id: string) => {
    try {
      const rv: any = await NitroBSX.acceptOffer(offer_id);
      setAcceptError(rv.error ?? "");
      fetchRequest();
    } catch (e: any) {
      setAcceptError(e.message);
    }
  };

  if (!request_info) {
    return (
      <View style={styles.container}>
        <Text style={styles.empty}>No request selected</Text>
      </View>
    );
  }

  return (
    <View style={styles.container}>
      <ScrollView>
        <StackedRow label="ID" value={request_info.id} />
        <LabeledRow label="State" value={request_info.state} />
        <LabeledRow label="Created" value={request_info.created_at} />
        <LabeledRow label="Expires" value={request_info.expire_at} />
        <LabeledRow
          label="From"
          value={`${request_info.amount_from} ${request_info.coin_from}`}
        />
        <LabeledRow
          label="To (min)"
          value={`${request_info.min_amount_to} ${request_info.coin_to}`}
        />

        <Text style={styles.section}>Swap fees</Text>
        {(request_info.fees ?? []).length === 0 ? (
          <Text style={styles.empty}>No fees configured</Text>
        ) : (
          <>
            {request_info.fees?.map((fee) => (
              <LabeledRow
                key={fee.desc}
                label={`${fee.desc} (${Number(fee.bps) / 100}%)`}
                value={`${fee.amount} ${request_info.fees_coin}`}
              />
            ))}
            <LabeledRow
              label="Total"
              value={`${request_info.fees_total} ${request_info.fees_coin}`}
            />
            <Text style={styles.note}>
              {swaps.length === 0
                ? `On the ${request_info.fees_coin} chain if the offer is private. A bridged offer moves them to the chain it makes us follow.`
                : "Chain fees per swap below."}
            </Text>
          </>
        )}

        <Text style={styles.section}>Offers</Text>
        {(request_info.offers ?? []).length === 0 && (
          <Text style={styles.empty}>No offers</Text>
        )}
        {request_info.offers?.map((offer) => (
          <View key={offer.id} style={styles.stackedRow}>
            <Text style={styles.label}>
              {`${offer.kind === "PRIVATE" ? "Private" : "Bridged"} — send ${offer.amount_send} ${offer.coin_send}, receive ${offer.amount_receive} ${offer.coin_receive}`}
            </Text>
            <Text style={styles.secondary}>
              {`${offer.accepted ? "Accepted" : offer.state} · expires ${offer.expire_at}`}
            </Text>
            {offer.offerer_address && (
              <Text style={styles.secondary}>
                {`Offerer ${offer.offerer_address} (${offer.offerer_reliability}%)`}
              </Text>
            )}
            <Button
              title="Accept"
              onPress={() => acceptOffer(offer.id)}
              disabled={
                request_info.state !== "OFFER_RECEIVED" ||
                offer.state !== "RECEIVED"
              }
            />
          </View>
        ))}
        {accept_error !== "" && (
          <Text style={styles.error}>{accept_error}</Text>
        )}

        <Text style={styles.section}>Swaps</Text>
        {swaps.length === 0 && <Text style={styles.empty}>No swap yet</Text>}
        {swaps.map((swap) => {
          // A bridged swap reports chain a / chain b, which is the reverse of
          // the request's own from/to.
          const send_coin = swap.initiating ? swap.coin_from : swap.coin_to;
          const send_amount = swap.initiating
            ? swap.amount_from
            : swap.amount_to;
          const recv_coin = swap.initiating ? swap.coin_to : swap.coin_from;
          const recv_amount = swap.initiating
            ? swap.amount_to
            : swap.amount_from;
          return (
            <TouchableOpacity
              key={swap.id}
              style={styles.stackedRow}
              onPress={() => navigation.navigate("Swap", { swap_id: swap.id })}
            >
              <Text style={styles.label}>
                {`${swap.initiating ? "Private" : "Bridged"} — send ${send_amount} ${send_coin}, receive ${recv_amount} ${recv_coin}`}
              </Text>
              <Text style={styles.secondary}>
                {`${swap.state}${swap.expire_at ? ` · expires ${swap.expire_at}` : ""}`}
              </Text>
              <Text style={styles.secondary}>
                {`Chain fee ${swap.coin_from} ~${swap.chain_fee_from ?? "?"} (${swap.fee_rate_from} sat/kvB)`}
              </Text>
              <Text style={styles.secondary}>
                {`Chain fee ${swap.coin_to} ~${swap.chain_fee_to ?? "?"} (${swap.fee_rate_to} sat/kvB)`}
              </Text>
              {swap.fees_coin && (
                <Text style={styles.secondary}>
                  {`Swap fees ${swap.fees_total} ${swap.fees_coin}`}
                </Text>
              )}
            </TouchableOpacity>
          );
        })}

        <RemoveButton
          label="Delete request"
          confirm="Permanently delete this request and every offer under it?"
          onConfirm={async () => {
            removeRequest(request_id);
            navigation.navigate("Requests");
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
  error: { color: "red", textAlign: "center", padding: 10 },
  note: { color: "#666", padding: 10 },
  label: { fontWeight: "bold" },
  secondary: { color: "#666" },
  section: { fontWeight: "bold", fontSize: 16, padding: 10 },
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
