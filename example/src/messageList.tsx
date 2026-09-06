import { memo, useCallback, useContext } from "react";
import { FlatList, StyleSheet, Text, View } from "react-native";
import type { StyleProp, ViewStyle } from "react-native";

import { NotificationsContext } from "./contexts";
import type { MessageRow } from "./contexts";

// A row's text never changes once appended, so memoising means appending a
// message leaves the rows already on screen untouched.
const Row = memo(function Row({ data }: { data: string }) {
  return (
    <View style={styles.row}>
      <Text>{data}</Text>
    </View>
  );
});

// Subscribes to the messages itself rather than taking them as a prop, so a new
// message re-renders the list and not the screen hosting it.
export default function MessageList({
  style,
}: {
  style?: StyleProp<ViewStyle>;
}) {
  const message_rows = useContext(NotificationsContext);

  // Both must keep their identity across renders or FlatList discards its cells.
  const renderItem = useCallback(
    ({ item }: { item: MessageRow }) => <Row data={item.data} />,
    []
  );
  const keyExtractor = useCallback((item: MessageRow) => String(item.id), []);

  return (
    <FlatList
      style={style}
      data={message_rows}
      renderItem={renderItem}
      keyExtractor={keyExtractor}
      initialNumToRender={12}
      windowSize={5}
      removeClippedSubviews
    />
  );
}

const styles = StyleSheet.create({
  row: {
    flexDirection: "row",
    justifyContent: "space-between",
    padding: 10,
    borderBottomWidth: 1,
    borderColor: "#ccc",
  },
});
