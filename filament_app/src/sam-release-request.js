// sam-release-request.js — pure Release body rules for SettingsSamOwnerOps
// (also unit-tested: tests/sam_owner_ops.test.mjs). When Keystone's working
// ledger already supplied the deposit and the field still matches it, omit
// refund_atoms so the Filament HTTP/Tauri path resolves the refund live
// (SAR-10). A typed override is only sent when it differs from the live value
// (or when live lookup failed); the server still refuses a mismatch.

/** @returns {{ slot_id: number, refund_atoms?: number }} */
function buildSamReleaseRequest(slotId, refundAtoms, liveDeposit) {
  const slot_id = Number(slotId);
  const liveOk = typeof liveDeposit === 'number' && Number.isInteger(liveDeposit) && liveDeposit > 0;
  if (liveOk && refundAtoms === liveDeposit) {
    return { slot_id };
  }
  return { slot_id, refund_atoms: refundAtoms };
}
