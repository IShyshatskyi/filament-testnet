// nfc-ndef.jsx — PD-DEF-2 NFC NDEF delivery (Web NFC + passive Android intents)

/** True when the Web NFC API is available (typically Android Chrome / Tauri WebView). */
function nfcIsSupported() {
  return typeof window !== 'undefined' && 'NDEFReader' in window;
}

/** Decode one NDEF record payload to a string (URI or text). */
function decodeNdefRecord(record) {
  if (!record) return null;
  const decoder = new TextDecoder(record.encoding || 'utf-8');

  if (record.recordType === 'url') {
    const data = new Uint8Array(record.data);
    if (!data.length) return null;
    const prefixCode = data[0];
    const prefixes = [
      '', 'http://www.', 'https://www.', 'http://', 'https://',
      'tel:', 'mailto:', 'ftp://anonymous@', 'ftp://ftp.', 'ftps://',
      'sftp://', 'smb://', 'nfs://', 'ftp://', 'dav://', 'news:',
      'telnet://', 'imap:', 'rtsp://', 'urn:', 'pop:', 'sip:',
      'sips:', 'tftp:', 'btspp://', 'btl2cap://', 'btgoep://',
      'tcpobex://', 'irdaobex://', 'file://', 'urn:epc:id:', 'urn:epc:tag:',
      'urn:epc:pat:', 'urn:epc:raw:', 'urn:epc:', 'urn:nfc:',
    ];
    const prefix = prefixes[prefixCode] ?? '';
    return prefix + decoder.decode(data.slice(1));
  }

  if (record.recordType === 'text') {
    const data = new Uint8Array(record.data);
    if (data.length < 2) return null;
    const langLen = data[0] & 0x3f;
    return decoder.decode(data.slice(1 + langLen));
  }

  if (record.recordType === 'absolute-url' || record.recordType === 'mime') {
    try {
      return decoder.decode(record.data);
    } catch {
      return null;
    }
  }

  return null;
}

/** Pick the first payment-like string from NDEF records. */
function paymentUriFromNdefMessage(message) {
  if (!message?.records) return null;
  for (const record of message.records) {
    const text = decodeNdefRecord(record);
    if (!text) continue;
    const trimmed = text.trim();
    if (trimmed.toLowerCase().startsWith('shisha:')) return trimmed;
    if (trimmed.length === 64 && /^[0-9a-f]+$/i.test(trimmed)) return trimmed;
  }
  return null;
}

/**
 * Active NFC read — hold phone near terminal tag (Web NFC scan).
 * Resolves with a `shisha:` URI or 64-hex address; rejects on cancel/timeout.
 */
function nfcReadPaymentUri(timeoutMs = 60000) {
  if (!nfcIsSupported()) {
    return Promise.reject(new Error('NFC is not supported on this device'));
  }

  return new Promise((resolve, reject) => {
    const reader = new NDEFReader();
    let settled = false;
    const finish = (fn, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn(val);
    };

    const timer = setTimeout(() => {
      finish(reject, new Error('NFC tap timed out — try again'));
    }, timeoutMs);

    reader.addEventListener('reading', ({ message }) => {
      const uri = paymentUriFromNdefMessage(message);
      if (uri) finish(resolve, uri);
      else finish(reject, new Error('Tag has no HCRN payment URI'));
    });

    reader.addEventListener('readingerror', () => {
      finish(reject, new Error('NFC read failed'));
    });

    reader.scan().catch(err => finish(reject, err));
  });
}

/**
 * Write a `shisha:` invoice URI to an NFC tag (terminal / Android POS).
 * Requires user gesture and a writable tag in range.
 */
async function nfcWritePaymentUri(uri) {
  if (!nfcIsSupported()) {
    throw new Error('NFC write is not supported on this device');
  }
  const trimmed = (uri || '').trim();
  if (!trimmed) throw new Error('No URI to write');

  const ndef = new NDEFReader();
  const records = trimmed.toLowerCase().startsWith('shisha:')
    ? [{ recordType: 'url', data: trimmed }]
    : [{ recordType: 'text', data: trimmed }];

  await ndef.write({ records });
}

/** Mobile: read NFC tap button for Scan-to-Pay flows. */
function NfcReadButton({ onRead, large = false, disabled = false }) {
  const [busy, setBusy] = React.useState(false);
  const supported = nfcIsSupported();

  if (!supported && !window.filamentMobile?.IS_MOBILE) return null;

  async function tap() {
    setBusy(true);
    try {
      const text = await nfcReadPaymentUri();
      if (text) onRead(text);
    } catch (e) {
      if (e?.message && !e.message.includes('timed out')) {
        console.warn('NFC read:', e.message);
      }
    }
    setBusy(false);
  }

  return (
    <button
      type="button"
      className={`toolbtn${large ? ' primary' : ''}`}
      onClick={tap}
      disabled={busy || disabled || !supported}
      title={supported ? tr('common.nfcTagHint') : tr('common.nfcMissing')}
      style={{
        padding: large ? '12px 20px' : '0 8px',
        flexShrink: 0,
        fontSize: large ? 14 : undefined,
        gap: 6,
        opacity: supported ? 1 : 0.5,
      }}
    >
      {busy ? tr('common.nfcListening') : <>{large ? tr('common.nfcTag') : 'NFC'}</>}
    </button>
  );
}

/** Terminal: publish invoice URI to a writable NFC tag. */
function NfcPublishPanel({ uri, toast }) {
  const [busy, setBusy] = React.useState(false);
  const [auto, setAuto] = React.useState(false);
  const supported = nfcIsSupported();
  const lastWritten = React.useRef(null);

  const write = React.useCallback(async () => {
    if (!uri || !supported) return;
    setBusy(true);
    try {
      await nfcWritePaymentUri(uri);
      lastWritten.current = uri;
      toast?.(tr('term.nfc.done'), 'ok');
    } catch (e) {
      toast?.(tr('term.nfc.failed', { error: trServer(e.message) }), 'bad');
    }
    setBusy(false);
  }, [uri, supported, toast]);

  React.useEffect(() => {
    if (!auto || !uri || !supported) return;
    if (lastWritten.current === uri) return;
    write();
  }, [auto, uri, supported, write]);

  if (!supported) {
    return (
      <div className="terminal-nfc-hint dim" style={{ fontSize: 11, textAlign: 'center' }}>{tr('term.nfc.none')}</div>
    );
  }

  return (
    <div className="terminal-nfc-panel">
      <button type="button" className="toolbtn" onClick={write} disabled={busy || !uri}>
        {busy ? tr('term.nfc.writing') : tr('term.nfc.publish')}
      </button>
      <label className="terminal-auto-label">
        <input type="checkbox" checked={auto} onChange={e => setAuto(e.target.checked)} />
        {tr('term.nfc.auto')}
      </label>
    </div>
  );
}

window.filamentNfc = {
  nfcIsSupported,
  nfcReadPaymentUri,
  nfcWritePaymentUri,
  paymentUriFromNdefMessage,
};
