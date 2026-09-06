import * as Keychain from "react-native-keychain";

const USER = "mbsx";

// WHEN_UNLOCKED_THIS_DEVICE_ONLY: hardware backed where the device offers it,
// never synced to iCloud or carried into a device backup, and unreadable while
// the screen is locked. The same class Nexus uses.
const options = {
  accessible: Keychain.ACCESSIBLE.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
};

export const setItem = async (key: string, value: string) => {
  await Keychain.setInternetCredentials(key, USER, value, options);
};

export const getItem = async (key: string): Promise<string | null> => {
  const credentials = await Keychain.getInternetCredentials(key);
  return credentials ? credentials.password : null;
};

export const resetItem = async (key: string) => {
  await Keychain.resetInternetCredentials({ server: key });
};
