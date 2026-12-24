// scan-pay-shared.jsx — PD-11 shared scan / parse helpers

/** Atoms as coins with every digit kept (8 decimals): an invoice is paid only by at least its exact amount. */
function atomsToCoinsText(atoms) {
  const digits = String(atoms).padStart(9, '0');
  return `${digits.slice(0, -8)}.${digits.slice(-8)}`.replace(/\.?0+$/, '');
}

/**
 * Parse a scanned or pasted payment payload: `shisha:` invoice URI or raw 64-hex address.
 * Returns `{ to, amount_atoms, shard_id, memo }` or null.
 */
async function parseScannedPaymentText(text) {
  const trimmed = (text || '').trim();
  if (!trimmed) return null;

  if (trimmed.toLowerCase().startsWith('shisha:')) {
    const inv = window.filamentInvoice
      ? await window.filamentInvoice.importInvoiceFromUri(trimmed).catch(() => null)
      : null;
    if (inv) {
      return {
        to:              inv.recipient_hex || '',
        amount_atoms:    inv.amount_atoms || 0,
        shard_id:        inv.shard_id ?? 0,
        memo:            inv.memo || '',
        invoice_id:      inv.invoice_id || '',
        f2f_pubkey_hex:  inv.f2f_pubkey_hex || '',
      };
    }
    // An invoice that could not be read: do not fall back to its address and lose the amount and the shard.
    if (trimmed.includes('?')) return null;
  }

  const clean = trimmed.replace(/^shisha:/i, '').split('?')[0].trim();
  if (clean.length === 64 && /^[0-9a-f]+$/i.test(clean)) {
    return { to: clean.toLowerCase(), amount_atoms: 0, shard_id: 0, memo: '' };
  }

  return null;
}

/** Mobile camera scan button (hidden on desktop — use paste there). */
function QRScanButton({ onScan, large = false }) {
  const [busy, setBusy] = React.useState(false);
  const mobile = window.filamentMobile;

  if (!mobile?.IS_MOBILE) return null;

  async function scan() {
    setBusy(true);
    try {
      const result = await mobile.scanQrCode();
      if (result?.text) onScan(result.text);
    } catch (e) {
      if (e?.message !== 'cancelled') console.warn('scan error:', e);
    }
    setBusy(false);
  }

  return (
    <button
      className={`toolbtn${large ? ' primary' : ''}`}
      onClick={scan}
      disabled={busy}
      title={tr('common.scanQr')}
      style={{
        padding: large ? '12px 20px' : '0 8px',
        flexShrink: 0,
        fontSize: large ? 14 : undefined,
        gap: 6,
      }}
    >
      {busy ? '…' : <>{large ? tr('common.scanQr') : '📷'}</>}
    </button>
  );
}
