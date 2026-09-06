import { useState } from "react";
import { Alert, Button, StyleSheet, Text, View } from "react-native";

type Props = {
  label: string;
  confirm: string;
  disabled?: boolean;
  // Resolves with what to show afterwards; a bulk removal reports its count so
  // the button can say nothing matched rather than looking as if it failed.
  onConfirm: () => Promise<string>;
};

// Removal purges the rows, so there is nothing to undo it with.
export default function RemoveButton({
  label,
  confirm,
  disabled,
  onConfirm,
}: Props) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");

  const run = async () => {
    setBusy(true);
    setError("");
    setStatus("");
    try {
      setStatus(await onConfirm());
    } catch (e: any) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const ask = () =>
    Alert.alert(label, confirm, [
      { text: "Cancel", style: "cancel" },
      { text: "Remove", style: "destructive", onPress: run },
    ]);

  return (
    <View style={styles.container}>
      <Button
        title={busy ? "Removing…" : label}
        color="#b3261e"
        disabled={disabled || busy}
        onPress={ask}
      />
      {error !== "" && <Text style={styles.error}>{error}</Text>}
      {status !== "" && <Text style={styles.status}>{status}</Text>}
    </View>
  );
}

const styles = StyleSheet.create({
  container: { padding: 10 },
  error: { color: "#b3261e", textAlign: "center", paddingTop: 5 },
  status: { color: "#2e7d32", textAlign: "center", paddingTop: 5 },
});
