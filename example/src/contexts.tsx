import { createContext, useEffect, useRef, useState } from "react";
import type { Dispatch, ReactNode, SetStateAction } from "react";

import NitroBSX from "../../src/NativeNitroBSX";

export type MessageRow = { id: number; data: string };

// The rows and the setter are separate contexts so that a new message only
// re-renders what displays it. Anything that just needs to clear the list reads
// the setter context, whose value never changes, and so never re-renders.
export const NotificationsContext = createContext<MessageRow[]>([]);
export const NotificationsDispatchContext = createContext<
  Dispatch<SetStateAction<MessageRow[]>>
>(() => {});

// A notification arrives every main loop pass, so the list is capped to keep the
// retained set bounded over a long session.
const MAX_MESSAGE_ROWS = 200;

export function NotificationsProvider({ children }: { children: ReactNode }) {
  const [message_rows, setMessageRows] = useState<MessageRow[]>([]);
  const next_id = useRef(0);

  useEffect(() => {
    const subscription = NitroBSX.onMessage((payload) => {
      const row = { id: next_id.current++, data: `${payload.data}` };
      setMessageRows((prev_rows) => {
        const rows =
          prev_rows.length < MAX_MESSAGE_ROWS
            ? prev_rows
            : prev_rows.slice(prev_rows.length - MAX_MESSAGE_ROWS + 1);
        return [...rows, row];
      });
    });
    return () => subscription.remove();
  }, []);

  return (
    <NotificationsDispatchContext.Provider value={setMessageRows}>
      <NotificationsContext.Provider value={message_rows}>
        {children}
      </NotificationsContext.Provider>
    </NotificationsDispatchContext.Provider>
  );
}

// The funding keys and prevouts standing in for the encompassing app's wallet.
// Deliberately not React state: they are mutated in place and never rendered, and
// the signing key callback holds a reference for the life of the app, so a remount
// must not swap them for empty maps.
export const keys_map = new Map<string, string>();
export const prevouts_map = new Map<string, string[]>();

// Shared between the app level RPC harness and the NewSwap screen: the harness
// prefills the form, which the screen reads to build a swap request.
type SwapFormContextValue = {
  coin_to: string;
  setCoinTo: Dispatch<SetStateAction<string>>;
  address_to: string;
  setAddressTo: Dispatch<SetStateAction<string>>;
  amount_from: string;
  setAmountFrom: Dispatch<SetStateAction<string>>;
  amount_to: string;
  setAmountTo: Dispatch<SetStateAction<string>>;
  request_result: string;
  setRequestResult: Dispatch<SetStateAction<string>>;
  request_error: string;
  setRequestError: Dispatch<SetStateAction<string>>;
};

export const SwapFormContext = createContext<SwapFormContextValue>({
  coin_to: "",
  setCoinTo: () => {},
  address_to: "",
  setAddressTo: () => {},
  amount_from: "",
  setAmountFrom: () => {},
  amount_to: "",
  setAmountTo: () => {},
  request_result: "",
  setRequestResult: () => {},
  request_error: "",
  setRequestError: () => {},
});

export function SwapFormProvider({ children }: { children: ReactNode }) {
  const [coin_to, setCoinTo] = useState("");
  const [address_to, setAddressTo] = useState("");
  const [amount_from, setAmountFrom] = useState("");
  const [amount_to, setAmountTo] = useState("");
  const [request_result, setRequestResult] = useState("");
  const [request_error, setRequestError] = useState("");

  return (
    <SwapFormContext.Provider
      value={{
        coin_to,
        setCoinTo,
        address_to,
        setAddressTo,
        amount_from,
        setAmountFrom,
        amount_to,
        setAmountTo,
        request_result,
        setRequestResult,
        request_error,
        setRequestError,
      }}
    >
      {children}
    </SwapFormContext.Provider>
  );
}
