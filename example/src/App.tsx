import { createDrawerNavigator } from "@react-navigation/drawer";
import { NavigationContainer } from "@react-navigation/native";

import NewSwapScreen from "./newSwap";
import SwapScreen from "./swap";
import SwapsScreen from "./swaps";
import RequestScreen from "./request";
import RequestsScreen from "./requests";
import AddressListScreen from "./addressList";
import CoinAddressesScreen from "./coinAddresses";
import SettingsScreen from "./settings";
import DebugScreen from "./debug";
import RpcHarness from "./RpcHarness";

import { Text, StyleSheet } from "react-native";
import { useEffect } from "react";
import { NotificationsProvider, SwapFormProvider } from "./contexts";
import { AddressesProvider } from "./addresses";

import NitroBSX from "../../src/NativeNitroBSX";
import { startBackgroundService } from "../../src/service";
import { startBSX } from "./BSX";
import PinGate from "./PinGate";

const Drawer = createDrawerNavigator();

export default function App() {
  return (
    <PinGate>
      <UnlockedApp />
    </PinGate>
  );
}

// Rendered only once the pin gate opens, so the core starts after unlock rather
// than behind it.
function UnlockedApp() {
  const app_version = NitroBSX.getVersionString();

  // The service only holds the process up; it runs no code of its own, so the
  // core has to be initialised here rather than from inside it.
  useEffect(() => {
    startBackgroundService();
    startBSX();
  }, []);

  return (
    <NotificationsProvider>
      <SwapFormProvider>
        <AddressesProvider>
          {/* Test harness: keeps the debug RPC server up on every screen */}
          <RpcHarness />
          <NavigationContainer>
            <Drawer.Navigator
              initialRouteName="NewSwap"
              backBehavior="history"
              screenOptions={({ route }) => ({
                headerTitle: () => (
                  <Text style={styles.header}>
                    BSX {app_version} - {route.name}
                  </Text>
                ),
              })}
            >
              <Drawer.Screen name="NewSwap" component={NewSwapScreen} />
              <Drawer.Screen name="Swaps" component={SwapsScreen} />
              <Drawer.Screen
                name="Swap"
                component={SwapScreen}
                options={{ drawerItemStyle: { display: "none" } }}
              />
              <Drawer.Screen name="Requests" component={RequestsScreen} />
              <Drawer.Screen
                name="Request"
                component={RequestScreen}
                options={{ drawerItemStyle: { display: "none" } }}
              />
              <Drawer.Screen name="Addresses" component={AddressListScreen} />
              <Drawer.Screen
                name="CoinAddresses"
                component={CoinAddressesScreen}
                options={{ drawerItemStyle: { display: "none" } }}
              />
              <Drawer.Screen name="Settings" component={SettingsScreen} />
              <Drawer.Screen name="Debug" component={DebugScreen} />
            </Drawer.Navigator>
          </NavigationContainer>
        </AddressesProvider>
      </SwapFormProvider>
    </NotificationsProvider>
  );
}

const styles = StyleSheet.create({
  header: { fontWeight: "bold", fontSize: 18 },
});
