import { useEffect, useState } from "react";
import {
  ActivityIndicator,
  Button,
  StyleSheet,
  Text,
  TextInput,
  View,
} from "react-native";

import { checkPincode, hasPincode, setPincode } from "./auth";

const MIN_LENGTH = 4;

type Mode = "loading" | "create" | "confirm" | "enter" | "unlocked";

/**
 * Gates the ui only. The pin protects nothing on disk: the keychain is what
 * guards the module's key, and it is already tied to the device unlock.
 */
export default function PinGate({ children }: { children: React.ReactNode }) {
  const [mode, setMode] = useState<Mode>("loading");
  const [entry, setEntry] = useState("");
  const [firstEntry, setFirstEntry] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    hasPincode()
      .then((exists) => setMode(exists ? "enter" : "create"))
      .catch((e) => setError(String(e?.message ?? e)));
  }, []);

  if (mode === "unlocked") {
    return <>{children}</>;
  }
  if (mode === "loading") {
    return (
      <View style={styles.container}>
        <ActivityIndicator />
      </View>
    );
  }

  const submit = async () => {
    setError("");
    if (mode === "create") {
      if (entry.length < MIN_LENGTH) {
        setError(`At least ${MIN_LENGTH} digits`);
        return;
      }
      setFirstEntry(entry);
      setEntry("");
      setMode("confirm");
      return;
    }
    if (mode === "confirm") {
      if (entry !== firstEntry) {
        setEntry("");
        setFirstEntry("");
        setMode("create");
        setError("Pins did not match");
        return;
      }
      await setPincode(entry);
      setMode("unlocked");
      return;
    }
    if (await checkPincode(entry)) {
      setMode("unlocked");
      return;
    }
    setEntry("");
    setError("Incorrect pin");
  };

  const prompt =
    mode === "create"
      ? "Choose a pin"
      : mode === "confirm"
        ? "Repeat the pin"
        : "Enter your pin";

  return (
    <View style={styles.container}>
      <Text style={styles.prompt}>{prompt}</Text>
      <TextInput
        style={styles.input}
        value={entry}
        onChangeText={setEntry}
        secureTextEntry
        keyboardType="number-pad"
        autoFocus
        onSubmitEditing={submit}
      />
      {error !== "" && <Text style={styles.error}>{error}</Text>}
      <Button title="Continue" onPress={submit} />
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, justifyContent: "center", padding: 32, gap: 12 },
  prompt: { fontSize: 18, textAlign: "center" },
  input: {
    borderWidth: 1,
    borderColor: "#888",
    borderRadius: 4,
    padding: 12,
    fontSize: 24,
    textAlign: "center",
  },
  error: { color: "#b00", textAlign: "center" },
});
