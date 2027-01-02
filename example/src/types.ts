export type SwapSummary = {
  id: string;
  created_at: string;
  state: string;
  coin_from: string;
  coin_to: string;
  amount_from: string;
  amount_to: string;
};

export type SwapRequestSummary = {
  id: string;
  created_at: string;
  expire_at: string;
  state: string;
  coin_from: string;
  coin_to: string;
  amount_from: string;
  min_amount_to: string;
};

// Integers cross from the module as int64 and arrive as bigint, so these are not
// numbers and cannot be mixed with one.
export type SwapFee = {
  desc: string;
  bps: bigint;
  amount: string;
};

// Absent when the coin has no fee schedule configured. fees_coin names the chain
// they sit on, which follows the role the offer assigns: our initiating chain
// when initiating, the participating one when not.
export type SwapFees = {
  fees?: SwapFee[];
  fees_coin?: string;
  fees_total?: string;
};

export type SwapOffer = {
  id: string;
  kind: "PRIVATE" | "BRIDGED";
  expire_at: string;
  accepted: boolean;
  state: string;
  coin_send: string;
  amount_send: string;
  coin_receive: string;
  amount_receive: string;
  offerer_address?: string;
  offerer_reliability?: number;
};

export type SwapRequestDetails = SwapRequestSummary &
  SwapFees & {
    swapids?: string[];
    offers?: SwapOffer[];
    error?: string;
  };

export type SwapEvent = {
  [key: string]: any;
};

export type SwapDetails = SwapSummary &
  SwapFees & {
    initiating?: boolean;
    participating?: boolean;
    expire_at?: string;
    // Sats per kvB, not an amount in the coin's scale.
    fee_rate_from?: bigint;
    fee_rate_to?: bigint;
    // What that rate costs on each chain, estimated from the vsizes the module
    // knows before the transactions exist.
    chain_fee_from?: string;
    chain_fee_to?: string;
    lock_type?: string;
    lock_time_1?: bigint;
    lock_time_2?: bigint;
    // UTC: not before the first can whoever sent the first lock refund it, and not before the
    // second can the other side take its coins. This side sent it when initiating is true.
    // Blocks reach either time about six blocks late, an hour on Bitcoin.
    refund_opens_at?: string;
    refund_closes_at?: string;
    // UTC, by the clock: when this side stops going on with the swap, unless the other side's lock
    // has confirmed. Only while it holds the first lock, hasn't released it and hasn't stopped
    // already because the other lock doesn't pay the fees.
    gives_up_at?: string;
    events?: SwapEvent[];
    error?: string;
  };

// prices holds only the coins the glue server could price, so a lookup misses as
// a matter of course.
export type CoinPrices = {
  currency: string;
  updated_at: string;
  prices: Record<string, string>;
  error?: string;
};
