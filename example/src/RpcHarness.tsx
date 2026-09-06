import { useEffect, useContext } from "react";

import NitroBSX from "../../src/NativeNitroBSX";
import NativeLocalStorage from "../specs/NativeLocalStorage";
import type { RPCPair } from "../specs/NativeLocalStorage";
import {
  NotificationsDispatchContext,
  SwapFormContext,
  keys_map,
  prevouts_map,
} from "./contexts";
import { stringifyRpc } from "./json";

const rpc_port = 31311;

function resolveResult(reqid: string, rv: any) {
  const response = rv.error
    ? '{"error":' + stringifyRpc(rv.error) + "}"
    : '{"result":' + stringifyRpc(rv) + "}";
  NativeLocalStorage.resolveRpc(reqid, response);
}

// Test-only debug harness. Mounted once at app level so the RPC server and its
// handler stay up regardless of which screen is showing, and so the signing key
// callback is registered for the lifetime of the app.
export default function RpcHarness() {
  let setMessageRows = useContext(NotificationsDispatchContext);
  let {
    setCoinTo,
    setAddressTo,
    setAmountFrom,
    setAmountTo,
    setRequestResult,
    setRequestError,
  } = useContext(SwapFormContext);

  // keys_map is a module level map mutated in place, so registering once is enough.
  useEffect(() => {
    NitroBSX.setGetKey((key_id: string) => {
      console.log("C++ requested key for ID:", key_id);
      console.log("output_keys.get:", keys_map.get(key_id) || "");
      return keys_map.get(key_id) || "";
    });
  }, []);

  useEffect(() => {
    NativeLocalStorage.startServer(rpc_port);

    const subscription = NativeLocalStorage.onRpcData(async (data: RPCPair) => {
      console.log("Received from RPC:", data.method, " ", data.data);
      try {
        const j = JSON.parse(data.data);

        if (j.method == "setprevouts") {
          // Test-only: stores funding prevouts and their keys on the JS side,
          // standing in for the encompassing app's wallet.
          if (!("coin" in j.params) || !("outputs" in j.params)) {
            throw new Error('Missing "coin" or "outputs" parameter.');
          }
          const coin = String(j.params.coin).toUpperCase();
          prevouts_map.set(coin, j.params.outputs);

          if ("output_keys" in j.params) {
            for (const output_key of j.params.output_keys) {
              let key_id = NitroBSX.getKeyID(output_key);
              keys_map.set(key_id, output_key);
            }
          }

          // Optional form prefill, so a test only needs the button pressed
          if ("coin_to" in j.params) {
            setCoinTo(String(j.params.coin_to).toUpperCase());
          }
          if ("address_to" in j.params) {
            setAddressTo(j.params.address_to);
          }
          if ("amount_from" in j.params) {
            setAmountFrom(String(j.params.amount_from));
          }
          if ("amount_to" in j.params) {
            setAmountTo(String(j.params.amount_to));
          }

          NativeLocalStorage.resolveRpc(data.reqid, '{"result":"ok"}');
        } else if (j.method == "getinfo") {
          const module_info = NitroBSX.getInfo();
          let response = '{"result":' + stringifyRpc(module_info) + "}";
          NativeLocalStorage.resolveRpc(data.reqid, response);
        } else if (j.method == "initswap") {
          if ("address_to" in j.params) {
            setAddressTo(j.params.address_to);
          }
          if ("amount_to" in j.params) {
            setAmountTo(j.params.amount_to);
          }

          // Store keys for test
          if ("output_keys" in j.params) {
            for (const output_key of j.params.output_keys) {
              let key_id = NitroBSX.getKeyID(output_key);
              keys_map.set(key_id, output_key);
            }
          }

          const request_info: any = await NitroBSX.requestSwap(j.params);
          let response: string;
          if ("error" in request_info) {
            response = '{"error":' + stringifyRpc(request_info.error) + "}";
          } else {
            response = '{"result":' + stringifyRpc(request_info) + "}";
          }
          NativeLocalStorage.resolveRpc(data.reqid, response);
        } else if (j.method == "getrequestinfo") {
          if (!("request_id" in j.params)) {
            throw new Error('Missing "request_id" parameter.');
          }
          const request_info = NitroBSX.getRequestInfo(j.params.request_id);
          let response = '{"result":' + stringifyRpc(request_info) + "}";
          NativeLocalStorage.resolveRpc(data.reqid, response);
        } else if (j.method == "getswapinfo") {
          if (!("swap_id" in j.params)) {
            throw new Error('Missing "swap_id" parameter.');
          }
          const swap_info = NitroBSX.getSwapInfo(j.params.swap_id);
          let response = '{"result":' + stringifyRpc(swap_info) + "}";
          NativeLocalStorage.resolveRpc(data.reqid, response);
        } else if (j.method == "acceptoffer") {
          if (!("offer_id" in j.params)) {
            throw new Error('Missing "offer_id" parameter.');
          }
          const accept_rv = await NitroBSX.acceptOffer(j.params.offer_id);
          let response = '{"result":' + stringifyRpc(accept_rv) + "}";
          NativeLocalStorage.resolveRpc(data.reqid, response);
        } else if (j.method == "setdebugflag") {
          resolveResult(data.reqid, NitroBSX.setDebugFlag(j.params));
        } else if (j.method == "revokerequest") {
          if (!("request_id" in j.params)) {
            throw new Error('Missing "request_id" parameter.');
          }
          // A host app cancels one request by removing it, which revokes it at the glue
          resolveResult(
            data.reqid,
            NitroBSX.removeRequest(j.params.request_id)
          );
        } else if (j.method == "getmemstats") {
          resolveResult(data.reqid, NitroBSX.getMemStats());
        } else if (j.method == "addcacert") {
          if (!("pem" in j.params)) {
            throw new Error('Missing "pem" parameter.');
          }
          resolveResult(
            data.reqid,
            NitroBSX.addCaCert(
              String(j.params.label ?? ""),
              String(j.params.host ?? ""),
              Number(j.params.port ?? 0),
              String(j.params.pem)
            )
          );
        } else if (j.method == "listcacerts") {
          resolveResult(data.reqid, NitroBSX.listCaCerts());
        } else if (j.method == "removecacert") {
          if (!("id" in j.params)) {
            throw new Error('Missing "id" parameter.');
          }
          resolveResult(data.reqid, NitroBSX.removeCaCert(BigInt(j.params.id)));
        } else if (j.method == "reset") {
          // Test-only: wipe native state, then the js-side state standing in for the
          // encompassing app's wallet. Keys and prevouts from the previous chain are
          // unspendable on the new one.
          const reset_rv: any = NitroBSX.resetState();
          keys_map.clear();
          prevouts_map.clear();
          setCoinTo("");
          setAddressTo("");
          setAmountFrom("");
          setAmountTo("");
          setRequestResult("");
          setRequestError("");
          setMessageRows([]);
          resolveResult(data.reqid, reset_rv);
        } else {
          let response = '{"error": "Unhandled method"}';
          NativeLocalStorage.resolveRpc(data.reqid, response);
        }
      } catch (error: any) {
        // Without this an unhandled throw leaves the caller waiting out the
        // native side's 10s timeout with no reply.
        console.error("RPC error:", error.message);
        NativeLocalStorage.resolveRpc(
          data.reqid,
          '{"error":' + stringifyRpc(error.message) + "}"
        );
      }
    });

    return () => {
      subscription.remove();
      NativeLocalStorage.stopServer();
    };
  }, [
    setCoinTo,
    setAddressTo,
    setAmountFrom,
    setAmountTo,
    setRequestResult,
    setRequestError,
    setMessageRows,
  ]);

  return null;
}
