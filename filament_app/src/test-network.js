// test-network.js — which networks are test networks, and how they are named on screen.
// Only `mainnet` is not one. `null` (the node has not said yet) is neither: nothing is claimed then.

function isTestNetwork(network) {
  return !!network && String(network).toLowerCase() !== 'mainnet';
}

/** `testnet1` → `Testnet 1`, `testnet-stress` → `Testnet stress`; any other name as it is, capitalised. */
function networkDisplayName(network) {
  const n = String(network || '').replace(/^testnet[-_ ]?/i, 'Testnet ').trim();
  return n.charAt(0).toUpperCase() + n.slice(1);
}

/** Window title: the word is part of the product name while a test network is connected. */
function appWindowTitle(network) {
  return isTestNetwork(network)
    ? (/^testnet/i.test(network) ? 'Filament Testnet — HCRN' : `Filament (${networkDisplayName(network)}) — HCRN`)
    : 'Filament — HCRN';
}
