import { useContext } from "react";
import { StyleSheet, View, Text, TextInput, Button } from "react-native";

import NitroBSX from "../../src/NativeNitroBSX";
import CoinSelector from "./CoinSelector";

import { SwapFormContext, prevouts_map } from "./contexts";
import MessageList from "./messageList";

// The final app manages funds itself; for tests coin from is fixed
const coin_from = "LTC";

export default function NewSwapScreen() {
  // Shared with the app level RPC harness, which prefills the form and owns the
  // funding prevouts (hex outpoint+output, keyed by coin ticker) and their keys.
  let {
    coin_to,
    setCoinTo,
    address_to,
    setAddressTo,
    amount_from,
    setAmountFrom,
    amount_to,
    setAmountTo,
    request_result,
    setRequestResult,
    request_error,
    setRequestError,
  } = useContext(SwapFormContext);

  const requestBSXSwap = async () => {
    setRequestResult("");
    try {
      if (!NitroBSX.isRunning()) {
        throw new Error("BSX Module is not running");
      }
      if (!coin_to) {
        throw new Error("Select coin to");
      }
      if (!address_to) {
        throw new Error("Missing address to");
      }
      const amount_from_sats = Number(amount_from);
      if (!Number.isSafeInteger(amount_from_sats) || amount_from_sats <= 0) {
        throw new Error("Invalid amount from");
      }
      const amount_to_sats = Number(amount_to);
      if (!Number.isSafeInteger(amount_to_sats) || amount_to_sats <= 0) {
        throw new Error("Invalid amount to");
      }
      const outputs = prevouts_map.get(coin_from);
      if (!outputs || outputs.length === 0) {
        throw new Error("No prevouts stored for " + coin_from);
      }
      const rv: any = await NitroBSX.requestSwap({
        coin_from: coin_from,
        coin_to: coin_to,
        amount_from: amount_from_sats,
        amount_to: amount_to_sats,
        address_to: address_to,
        outputs: outputs,
      });
      if ("error" in rv) {
        throw new Error(rv.error);
      }
      setRequestError("");
      setRequestResult("Request sent: " + rv.request_id);
    } catch (error: any) {
      console.error("NitroBSX error:", error.message);
      setRequestError(error.message);
    }
  };

  return (
    <View style={styles.container}>
      <CoinSelector value={coin_to} setValue={setCoinTo} />
      <TextInput
        style={styles.input}
        placeholder="Address to"
        value={address_to}
        onChangeText={setAddressTo}
      />
      <TextInput
        style={styles.input}
        placeholder="Amount to"
        value={amount_to}
        onChangeText={setAmountTo}
      />
      <TextInput
        style={styles.input}
        placeholder={"Amount from (" + coin_from + ")"}
        value={amount_from}
        onChangeText={setAmountFrom}
      />
      <Button title="Request Swap" onPress={requestBSXSwap} />
      {request_error !== "" && (
        <Text style={styles.error}>{request_error}</Text>
      )}
      {request_result !== "" && (
        <Text style={styles.status}>{request_result}</Text>
      )}

      <MessageList />
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
  },
  input: {
    height: 45,
    borderColor: "gray",
    borderWidth: 1,
    marginBottom: 15,
    paddingHorizontal: 10,
    borderRadius: 5,
  },
  error: { color: "red", textAlign: "center", padding: 10 },
  status: { textAlign: "center", padding: 10 },
});
