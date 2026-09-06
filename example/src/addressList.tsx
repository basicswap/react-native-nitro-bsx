import { useContext } from "react";
import {
  ScrollView,
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
} from "react-native";

import { AddressesContext } from "./addresses";
import { COINS } from "./CoinSelector";

export default function AddressListScreen({ navigation }: any) {
  const { by_coin } = useContext(AddressesContext);

  return (
    <View style={styles.container}>
      <ScrollView>
        {COINS.map((coin) => {
          const saved = by_coin[coin] ?? [];
          return (
            <TouchableOpacity
              key={coin}
              style={styles.stackedRow}
              onPress={() => navigation.navigate("CoinAddresses", { coin })}
            >
              <Text style={styles.label}>{coin}</Text>
              <Text style={styles.secondary}>
                {saved.length === 0
                  ? "No addresses"
                  : `${saved.length} address${saved.length === 1 ? "" : "es"}`}
              </Text>
            </TouchableOpacity>
          );
        })}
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
});
