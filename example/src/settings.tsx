import { useState, useEffect } from "react";
import { StyleSheet, View, Text, TextInput, Button } from "react-native";
import type { TextInputProps } from "react-native";
import NitroBSX from "../../src/NativeNitroBSX";

type BSXSettings = {
  bridge_pubkey: string;
  bridge_host: string;
  bridge_port: number;
};

const updateBSXSettings = async () => {};

const resetBSXSettings = async () => {};

const LabeledInput = ({
  label,
  ...props
}: { label: string } & TextInputProps) => (
  <View style={styles.input_container}>
    <Text style={styles.input_label}>{label}</Text>
    <TextInput style={styles.input} {...props} />
  </View>
);

export default function SettingsScreen() {
  const [bridge_pubkey, setBridgePubkey] = useState("");
  const [bridge_host, setBridgeHost] = useState("");
  const [bridge_port, setBridgePort] = useState("");

  const fetchSettings = () => {
    const settings = NitroBSX.getSettings() as BSXSettings;

    setBridgePubkey(settings.bridge_pubkey);
    setBridgeHost(settings.bridge_host);
    setBridgePort(settings.bridge_port.toString());
  };

  useEffect(() => {
    fetchSettings();
  }, []);

  useEffect(() => {
    const subscription = NitroBSX.onSettingsChanged(() => {
      fetchSettings();
    });
    return () => subscription.remove();
  }, []);

  return (
    <View style={styles.container}>
      <LabeledInput
        label="BSX Bridge Pubkey"
        placeholder="BSX Bridge Pubkey"
        value={bridge_pubkey}
        onChangeText={setBridgePubkey}
        autoCapitalize="none"
      />
      <LabeledInput
        label="BSX Bridge Host"
        placeholder="BSX Bridge Host"
        value={bridge_host}
        onChangeText={setBridgeHost}
        autoCapitalize="none"
      />
      <LabeledInput
        label="BSX Bridge Port"
        placeholder="BSX Bridge Port"
        value={bridge_port}
        onChangeText={setBridgePort}
        keyboardType="numeric"
        autoCapitalize="none"
      />
      <Button title="Update Settings" onPress={updateBSXSettings} />
      <Button title="Reset Settings" onPress={resetBSXSettings} />
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
  },
  input_container: { marginBottom: 15 },
  input_label: { fontSize: 16, marginBottom: 5, fontWeight: "bold" },
  input: {
    height: 45,
    borderColor: "gray",
    borderWidth: 1,
    marginBottom: 15,
    paddingHorizontal: 10,
    borderRadius: 5,
  },
  row: {
    flexDirection: "row",
    justifyContent: "space-between",
    padding: 10,
    borderBottomWidth: 1,
    borderColor: "#ccc",
  },
});
