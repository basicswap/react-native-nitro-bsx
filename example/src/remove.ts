import NitroBSX from "../../src/NativeNitroBSX";
import type {
  SwapDetails,
  SwapRequestDetails,
  SwapRequestSummary,
} from "./types";

// From SwapStates::to_str. Anything else, an unrecognised state included, counts
// as still running: the module refuses to remove a swap that has not ended, and
// swapkeys holds the only copy of a keyshare recovered from chain.
const TERMINAL_STATES = new Set([
  "COMPLETED",
  "FAILED",
  "FAILED_REFUNDED",
  "FAILED_SWIPED",
  "FAILED_SWIPED_USED_MERCY",
  // Not FAILED_SWIPED_USING_MERCY: chain b is still being recovered.
  "FAILED_SWIPED_MERCY_UNUSED",
  "TIMEDOUT",
  "ABANDONED",
  "REJECTED",
  "EXPIRED",
  "ERROR",
]);

export const isTerminalState = (state: string) => TERMINAL_STATES.has(state);

const listRequests = (): SwapRequestSummary[] => {
  if (!NitroBSX.isRunning()) {
    return [];
  }
  const rv: any = NitroBSX.listRequests();
  return rv.error ? [] : (rv.requests ?? []);
};

const getRequest = (request_id: string): SwapRequestDetails | null => {
  if (!NitroBSX.isRunning()) {
    return null;
  }
  const rv = NitroBSX.getRequestInfo(request_id) as SwapRequestDetails;
  return rv.error ? null : rv;
};

// Null when any of them could not be read. getSwapInfo reports "busy" when the
// module cannot take its locks, and dropping that swap would let the request read
// as finished on the strength of the ones that did answer.
const swapsOf = (request: SwapRequestDetails): SwapDetails[] | null => {
  const swaps: SwapDetails[] = [];
  for (const swap_id of request.swapids ?? []) {
    const swap = NitroBSX.getSwapInfo(swap_id) as SwapDetails;
    if (!swap || swap.error) {
      return null;
    }
    swaps.push(swap);
  }
  return swaps;
};

export const requestFinished = (request: SwapRequestDetails): boolean => {
  const swaps = swapsOf(request);
  return (
    swaps !== null &&
    swaps.length > 0 &&
    swaps.every((swap) => TERMINAL_STATES.has(swap.state))
  );
};

export const requestExpired = (request: SwapRequestDetails): boolean => {
  const swaps = swapsOf(request);
  if (swaps === null) {
    return false;
  }
  if (swaps.length === 0) {
    return (
      request.state === "EXPIRED" ||
      Date.parse(`${request.expire_at}Z`) <= Date.now()
    );
  }
  return swaps.every((swap) => {
    if (!TERMINAL_STATES.has(swap.state) && swap.state !== "RECEIVED") {
      return false;
    }
    return (
      swap.state !== "RECEIVED" ||
      Date.parse(`${swap.expire_at}Z`) <= Date.now()
    );
  });
};

export const removeRequest = (request_id: string) => {
  const rv: any = NitroBSX.removeRequest(request_id);
  if (rv.error) {
    throw new Error(rv.error);
  }
};

export const removeSwap = (swap_id: string) => {
  const rv: any = NitroBSX.removeSwap(swap_id);
  if (rv.error) {
    throw new Error(rv.error);
  }
};

/**
 * Removes every request the predicate selects, and reports both counts.
 *
 * One request that will not go must not stop the rest: the module refuses a swap
 * that has not ended, and a bulk removal that abandons the whole batch over one
 * of those clears nothing at all.
 */
export const removeRequests = (
  matches: (request: SwapRequestDetails) => boolean
) => {
  let removed = 0;
  let refused = 0;
  for (const summary of listRequests()) {
    const request = getRequest(summary.id);
    if (request === null || !matches(request)) {
      continue;
    }
    try {
      removeRequest(summary.id);
      removed += 1;
    } catch (e: any) {
      console.warn(`Could not remove request ${summary.id}`, e.message);
      refused += 1;
    }
  }
  return { removed, refused };
};

export const describeRemoval = (
  { removed, refused }: { removed: number; refused: number },
  nothing: string
) => {
  if (removed === 0 && refused === 0) {
    return nothing;
  }
  return refused === 0
    ? `Removed ${removed}`
    : `Removed ${removed}, ${refused} still active`;
};
