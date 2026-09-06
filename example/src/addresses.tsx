import { createContext, useEffect, useState } from "react";
import type { ReactNode } from "react";
import * as RNFS from "@dr.pogodin/react-native-fs";

// Where a swap's proceeds land: an address the user controls elsewhere, since
// the module holds no coins on the receiving chain.
export type SavedAddress = {
  address: string;
  label: string;
  last_used_at: number;
};

type AddressesByCoin = Record<string, SavedAddress[]>;

const MAX_PER_COIN = 20;

// Beside the module's data dir rather than inside it: resetBSXState wipes the
// module db on every start for the tests, and an address book is the app's.
const STORE_PATH = RNFS.DocumentDirectoryPath + "/mbsx_addresses.json";

const readStore = async (): Promise<AddressesByCoin> => {
  try {
    if (!(await RNFS.exists(STORE_PATH))) {
      return {};
    }
    return JSON.parse(
      await RNFS.readFile(STORE_PATH, "utf8")
    ) as AddressesByCoin;
  } catch (error: any) {
    console.warn("Could not read saved addresses:", error.message);
    return {};
  }
};

const writeStore = async (by_coin: AddressesByCoin) => {
  try {
    await RNFS.writeFile(STORE_PATH, JSON.stringify(by_coin, null, 2), "utf8");
  } catch (error: any) {
    console.warn("Could not save addresses:", error.message);
  }
};

type AddressesContextValue = {
  by_coin: AddressesByCoin;
  rememberAddress: (coin: string, address: string, label?: string) => void;
  forgetAddress: (coin: string, address: string) => void;
};

export const AddressesContext = createContext<AddressesContextValue>({
  by_coin: {},
  rememberAddress: () => {},
  forgetAddress: () => {},
});

export function AddressesProvider({ children }: { children: ReactNode }) {
  const [by_coin, setByCoin] = useState<AddressesByCoin>({});

  // Read once on mount rather than at module scope: the document directory is
  // not guaranteed usable before the app renders.
  useEffect(() => {
    readStore().then(setByCoin);
  }, []);

  const rememberAddress = (coin: string, address: string, label?: string) => {
    if (!address) {
      return;
    }
    setByCoin((prev) => {
      const existing = prev[coin] ?? [];
      const previous = existing.find((entry) => entry.address === address);
      const entry: SavedAddress = {
        address,
        // Re-saving without a label keeps the one it already had.
        label: label ?? previous?.label ?? "",
        last_used_at: Date.now(),
      };
      const next = {
        ...prev,
        [coin]: [entry, ...existing.filter((e) => e.address !== address)].slice(
          0,
          MAX_PER_COIN
        ),
      };
      writeStore(next);
      return next;
    });
  };

  const forgetAddress = (coin: string, address: string) => {
    setByCoin((prev) => {
      const next = {
        ...prev,
        [coin]: (prev[coin] ?? []).filter((entry) => entry.address !== address),
      };
      writeStore(next);
      return next;
    });
  };

  return (
    <AddressesContext.Provider
      value={{ by_coin, rememberAddress, forgetAddress }}
    >
      {children}
    </AddressesContext.Provider>
  );
}
