"use strict";

Object.defineProperty(exports, "__esModule", {
  value: true
});
exports.formatUpdatedAt = exports.formatPrice = void 0;
// Rendering helpers for values getCoinPrices returns. Here rather than in a host
// app because both of them display the same numbers, and a host should not have
// to know the module's scale to show one.

// Prices arrive at a fixed 8 decimals. Trimmed by string rather than through
// parseFloat, so what is displayed is always a prefix of what arrived.
const formatPrice = value => {
  const [whole = "0", frac = ""] = value.split(".");
  const trimmed = frac.slice(0, whole === "0" ? 8 : 2).replace(/0+$/, "");
  return trimmed ? `${whole}.${trimmed}` : whole;
};
exports.formatPrice = formatPrice;
const formatUpdatedAt = value => value.replace("T", " ");
exports.formatUpdatedAt = formatUpdatedAt;
//# sourceMappingURL=format.js.map