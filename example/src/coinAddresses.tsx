import { useCallback, useContext, useState } from "react";
import {
  Button,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from "react-native";
import { useFocusEffect } from "@react-navigation/native";

import NitroBSX from "../../src/NativeNitroBSX";
import { formatPrice, formatUpdatedAt } from "../../src/format";
import { AddressesContext } from "./addresses";
import type { CoinPrices } from "./types";

export default function CoinAddressesScreen({ route }: any) {
  const coin = route?.params?.coin;
  const { by_coin, rememberAddress, forgetAddress } =
    useContext(AddressesContext);
  const saved = by_coin[coin] ?? [];

  const [address, setAddress] = useState("");
  const [label, setLabel] = useState("");
  const [prices, setPrices] = useState<CoinPrices | null>(null);
  const price = prices?.prices?.[coin];

  useFocusEffect(
    useCallback(() => {
      try {
        setPrices(NitroBSX.getCoinPrices() as CoinPrices);
      } catch (error: any) {
        console.warn("getCoinPrices failed:", error.message);
        setPrices(null);
      }
    }, [])
  );

  const add = () => {
    const trimmed = address.trim();
    if (!trimmed) {
      return;
    }
    rememberAddress(coin, trimmed, label.trim());
    setAddress("");
    setLabel("");
  };

  return (
    <View style={styles.container}>
      <ScrollView>
        <View style={styles.stackedRow}>
          {price ? (
            <>
              <Text style={styles.label}>
                {`1 ${coin} = ${formatPrice(price)} ${prices?.currency}`}
              </Text>
              <Text style={styles.secondary}>
                {`Updated ${formatUpdatedAt(prices?.updated_at ?? "")}`}
              </Text>
            </>
          ) : (
            <Text style={styles.secondary}>No price available</Text>
          )}
        </View>

        <Text style={styles.label}>{`${coin} address`}</Text>
        <TextInput
          style={styles.input}
          placeholder="Address"
          value={address}
          onChangeText={setAddress}
          autoCapitalize="none"
        />
        <Text style={styles.label}>Label</Text>
        <TextInput
          style={styles.input}
          placeholder="Optional"
          value={label}
          onChangeText={setLabel}
        />
        <Button title="Save address" onPress={add} disabled={!address.trim()} />

        <Text style={styles.section}>Saved</Text>
        {saved.length === 0 ? (
          <Text style={styles.secondary}>No addresses</Text>
        ) : (
          saved.map((entry) => (
            <View key={entry.address} style={styles.stackedRow}>
              {entry.label ? (
                <Text style={styles.label}>{entry.label}</Text>
              ) : null}
              <Text>{entry.address}</Text>
              <TouchableOpacity
                onPress={() => forgetAddress(coin, entry.address)}
              >
                <Text style={styles.link}>Remove</Text>
              </TouchableOpacity>
            </View>
          ))
        )}
      </ScrollView>
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, padding: 16 },
  stackedRow: {
    paddingVertical: 12,
    borderBottomWidth: 0.5,
    borderBottomColor: "gray",
  },
  label: { fontWeight: "bold", fontSize: 16 },
  secondary: { color: "gray" },
  section: { fontWeight: "bold", fontSize: 18, paddingVertical: 12 },
  input: {
    borderWidth: 0.5,
    borderColor: "gray",
    borderRadius: 8,
    paddingHorizontal: 8,
    marginBottom: 12,
  },
  link: { color: "blue" },
});
