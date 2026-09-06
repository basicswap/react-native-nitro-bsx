import NitroBSX from "../../src/NativeNitroBSX";

import { getItem, setItem } from "./keychain";

const PINCODE = "PINCODE";
const MAIN_KEY_PASSWORD = "MAIN_KEY_PASSWORD";

/**
 * Gates the ui and nothing else. It is not a key: no secret is derived from it
 * and nothing is encrypted with it, which is also how Nexus treats its pin.
 */
export const setPincode = (pincode: string) => setItem(PINCODE, pincode);

export const hasPincode = async () => (await getItem(PINCODE)) !== null;

export const checkPincode = async (pincode: string) =>
  (await getItem(PINCODE)) === pincode;

/**
 * Seals the module's stored extended key. Generated once and kept in the
 * keychain: there is no user to hold one, so the keychain is what protects it.
 */
export const loadOrCreateMainKeyPassword = async (): Promise<string> => {
  const existing = await getItem(MAIN_KEY_PASSWORD);
  if (existing !== null) {
    return existing;
  }
  // From the module, not from js: Hermes has no global crypto.
  const password = NitroBSX.getRandomBytes(32);
  await setItem(MAIN_KEY_PASSWORD, password);
  return password;
};
