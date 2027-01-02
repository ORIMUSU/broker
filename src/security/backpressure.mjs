// Bounded admission at the Broker socket and the HTTP surface: when too many requests are already in hand,
// a new one is refused before anything is decided, recorded or spent. Rate limits live in the approval cooldown,
// prepare_rate and the cumulative budget.
export const MAX_IN_FLIGHT = 64;

export function createInFlightLimit() {
  const max = MAX_IN_FLIGHT;
  let used = 0;
  return Object.freeze({
    take() { if (used >= max) return false; used += 1; return true; },
    release() { if (used > 0) used -= 1; },
  });
}
