// src/view-hardware.jsx — Ledger hardware wallet view
//
// Desktop tabs: Connect (USB HID) · Address · Sign
// Mobile tabs:  Bluetooth · Address · Sign
//
// Transport detection at runtime:
//   navigator.hid       → USB HID (desktop Chrome / Tauri desktop)
//   navigator.bluetooth → BLE (iOS WKWebView 16+, Android Chromium WebView)
//   Tauri desktop       → hidapi (most reliable; no browser permission prompt)

// ── Helpers ───────────────────────────────────────────────────────────────────

const hw = () => window.filamentHardware || {};

const isMobileBle = () =>
  typeof navigator !== 'undefined' &&
  !navigator.hid &&
  navigator.bluetooth &&
  typeof navigator.bluetooth.requestDevice === 'function';

// ── DeviceSelector ────────────────────────────────────────────────────────────

function DeviceSelector({ selected, onSelect, onRefresh, devices, loading, error }) {
  return (
    <div className="hw-stack-sm">
      <div className="hw-scan-head">
        <span className="hw-scan-count" role="status">
          {loading ? tr('hw.scanningUsb') : trn('hw.found', devices.length)}
        </span>
        <button type="button" className="toolbtn hw-scan-btn" onClick={onRefresh} disabled={loading}
          aria-label={tr('hw.scanHint')}>
          <Icon name="sync" size={11}/> {tr('hw.scan')}</button>
      </div>

      {error && (
        <div className="alert-banner bad" role="alert">
          <div className="body" dir="auto">{error}</div>
        </div>
      )}

      {devices.length === 0 && !loading && !error && (
        <div className="hw-empty">
          {tr('hw.none')}<br/>
          <span className="hw-empty-sub">{tr('hw.noneHint')}</span>
        </div>
      )}

      {devices.map(d => (
        <button type="button" key={d.path} onClick={() => onSelect(d)}
          aria-pressed={selected?.path === d.path}
          className={`hw-device${selected?.path === d.path ? ' selected' : ''}`}>
          <LedgerIcon size={28}/>
          <div className="hw-device-meta">
            <div className="hw-device-name">{d.product}</div>
            <div className="hw-device-sub"><span dir="ltr">{d.manufacturer} · PID 0x{d.product_id.toString(16).toUpperCase().padStart(4,'0')}</span></div>
          </div>
          {selected?.path === d.path && <Icon name="check" size={14} style={{ color:'var(--accent)' }}/>}
        </button>
      ))}
    </div>
  );
}

// ── LedgerIcon ────────────────────────────────────────────────────────────────

function LedgerIcon({ size = 32 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <rect width="32" height="32" rx="6" fill="var(--bg-3)" stroke="var(--line-2)"/>
      {/* Ledger-like diamond / hexagon shape */}
      <rect x="8"  y="8"  width="10" height="16" rx="1" fill="var(--fg-4)"/>
      <rect x="14" y="8"  width="10" height="10" rx="1" fill="var(--fg-4)"/>
    </svg>
  );
}

// ── ConnectTab ────────────────────────────────────────────────────────────────

function ConnectTab({ device, setDevice, toast }) {
  const [devices, setDevices]     = React.useState([]);
  const [loading, setLoading]     = React.useState(false);
  const [scanErr, setScanErr]     = React.useState('');
  const [appInfo, setAppInfo]     = React.useState(null);
  const [appErr,  setAppErr]      = React.useState('');
  const [checking, setChecking]   = React.useState(false);

  const scan = async () => {
    setLoading(true); setScanErr(''); setAppInfo(null); setAppErr('');
    try {
      const ds = await hw().hwListDevices();
      setDevices(ds || []);
    } catch (e) {
      setScanErr(trServer(e.message || String(e)));
    } finally {
      setLoading(false);
    }
  };

  React.useEffect(() => { scan(); }, []);

  const checkApp = async (dev) => {
    setDevice(dev);
    setAppInfo(null); setAppErr(''); setChecking(true);
    try {
      const info = await hw().hwGetAppVersion(dev.path);
      setAppInfo(info);
      toast(tr('hw.appDetected', { version: `${info.major}.${info.minor}.${info.patch}` }), 'ok');
    } catch (e) {
      setAppErr(trServer(e.message || String(e)));
    } finally {
      setChecking(false);
    }
  };

  return (
    <div className="hw-stack">
      <InfoBox>
        {trRich('hw.connect.intro', { file: 'github.com/IShyshatskyi/hcrn-ledger-app' },
          { f: c => <span dir="ltr" style={{ color:'var(--accent)', cursor:'default' }}>{c}</span> })}
      </InfoBox>

      <Card title={tr('hw.device')}>
        <DeviceSelector
          devices={devices} selected={device}
          loading={loading} error={scanErr}
          onSelect={checkApp} onRefresh={scan}
        />
      </Card>

      {device && (
        <Card title={tr('hw.appStatus')}>
          {checking && <div className="hw-checking" role="status">{tr('hw.checking')}</div>}
          {appErr && (
            <div className="alert-banner bad" role="alert">
              <div className="body">
                <span dir="auto">{appErr}</span>
                <div className="hw-err-hint">{tr('hw.openApp')}</div>
              </div>
            </div>
          )}
          {appInfo && (
            <div className="hw-stack-sm">
              <div className="hw-ok" role="status">
                <Icon name="check" size={14} style={{ color:'var(--ok)' }}/>
                <span className="hw-ok-label">{tr('hw.appConnected')}</span>
              </div>
              <Row label={tr('hw.appName')}>{appInfo.name}</Row>
              <Row label={tr('hw.version')}><span dir="ltr">v{appInfo.major}.{appInfo.minor}.{appInfo.patch}</span></Row>
              <Row label={tr('hw.device')}>{device.product}</Row>
              <Row label={tr('hw.hidPath')}><span className="mono hw-path">{device.path}</span></Row>
            </div>
          )}
        </Card>
      )}
    </div>
  );
}

// ── AddressTab ────────────────────────────────────────────────────────────────

function AddressTab({ device, toast }) {
  const [derivation, setDerivation] = React.useState("m/44'/20000'/0'/0/0");
  const [confirm,    setConfirm]    = React.useState(true);
  const [result,     setResult]     = React.useState(null);
  const [busy,       setBusy]       = React.useState(false);
  const [err,        setErr]        = React.useState('');

  const derive = async () => {
    if (!device) { setErr(tr('hw.noneSelected')); return; }
    setErr(''); setResult(null); setBusy(true);
    try {
      const r = device.transport === 'ble'
        ? await hw().hwBleGetAddress(device, { confirm, bip32Path: derivation || null })
        : await hw().hwGetAddress(device.path, { confirm });
      setResult(r);
      toast(confirm ? tr('hw.addr.verifiedToast') : tr('hw.addr.derivedToast'), 'ok');
    } catch (e) {
      setErr(trServer(e.message || String(e)));
    } finally {
      setBusy(false);
    }
  };

  const copy = (text) => { navigator.clipboard?.writeText(text).catch(()=>{}); toast(tr('common.copied'), 'ok'); };

  return (
    <div className="hw-stack">
      {!device && (
        <div className="alert-banner warn" role="alert">
          <div className="body">{tr('hw.notConnected')}</div>
        </div>
      )}

      <Card title={tr('hw.addr.derivation')}>
        <div className="field">
          <label>{tr('hw.addr.path')}</label>
          <input type="text" dir="ltr" value={derivation} onChange={e=>setDerivation(e.target.value)}
            placeholder="m/44'/20000'/0'/0/0"
            style={{ fontFamily:'var(--font-mono)', fontSize:12 }}/>
          <div className="hint">{tr('hw.addr.pathHint', { path: "m/44'/20000'/0'/0/index" })}</div>
        </div>

        <div className="hw-confirm-row">
          <input type="checkbox" id="hw-confirm" checked={confirm} onChange={e=>setConfirm(e.target.checked)}
            style={{ accentColor:'var(--accent)', width:14, height:14 }}/>
          <label htmlFor="hw-confirm" className="hw-confirm-label">{tr('hw.addr.verify')}</label>
        </div>

        {err && <div className="hw-derive-err" role="alert" dir="auto">{err}</div>}

        <button type="button" className="toolbtn primary hw-derive-btn" onClick={derive} disabled={!device || busy}>
          {busy ? (confirm ? tr('hw.addr.waiting') : tr('hw.addr.deriving')) : <><Icon name="wallet" size={13}/> {tr('hw.addr.get')}</>}
        </button>
      </Card>

      {result && (
        <Card title={tr('hw.addr.derived')}>
          <div className="hw-stack-sm">
            <Row label={tr('acct.address')}>
              <div className="hw-copy-row">
                <span className="mono hw-addr">{result.address}</span>
                <button type="button" onClick={()=>copy(result.address)} className="toolbtn hw-copy-btn"
                  aria-label={tr('common.copyAddress')}>{tr('common.copy')}</button>
              </div>
            </Row>
            <Row label={tr('hw.addr.pubkey')}>
              <div className="hw-copy-row">
                <span className="mono hw-pubkey">{result.public_key_hex}</span>
                <button type="button" onClick={()=>copy(result.public_key_hex)} className="toolbtn hw-copy-btn"
                  aria-label={tr('hw.addr.copyPubkey')}>{tr('common.copy')}</button>
              </div>
            </Row>
            <Row label={tr('hw.addr.pathRow')}><span dir="ltr">{result.derivation_path}</span></Row>
            {confirm && (
              <div className="hw-verified" role="status">
                <Icon name="check" size={11}/> {tr('hw.addr.verified')}</div>
            )}
          </div>
        </Card>
      )}
    </div>
  );
}

// ── SignTab ───────────────────────────────────────────────────────────────────

const SIGN_ARGS_EXAMPLE = `{
  "chain_id": 1,
  "tx_version": 1,
  "locktime": 0,
  "expiration_height": 0,
  "inputs": [
    {
      "prev_height": 1,
      "prev_output_idx": 0,
      "prevout_value": 1000000,
      "prevout_recipient_hex": "0909090909090909090909090909090909090909090909090909090909090909"
    }
  ],
  "outputs": [
    { "value": 900000, "recipient_hex": "0707070707070707070707070707070707070707070707070707070707070707" }
  ],
  "ext_bytes_hex": ""
}`;

function SignTab({ device, state, toast }) {
  const [argsJson,   setArgsJson]   = React.useState('');
  const [sigResults, setSigResults] = React.useState(null);
  const [assembled,  setAssembled]  = React.useState(null);  // { signed_tx_hex, txid_hex, fee_atoms }
  const [assembleErr, setAssembleErr] = React.useState('');
  const [busy,       setBusy]       = React.useState(false);
  const [stage,      setStage]      = React.useState('idle'); // idle | signing | broadcasting | done
  const [err,        setErr]        = React.useState('');

  let parsedArgs = null;
  let parseErr = '';
  if (argsJson.trim()) {
    try {
      parsedArgs = JSON.parse(argsJson);
      if (!parsedArgs?.inputs?.length || !parsedArgs?.outputs?.length) {
        parseErr = tr('hw.sign.needIo');
        parsedArgs = null;
      }
    } catch (e) {
      parseErr = tr('hw.sign.badJson', { error: e.message });
    }
  }

  const sign = async () => {
    if (!device) { setErr(tr('hw.noneSelected')); return; }
    if (!parsedArgs) { setErr(parseErr || tr('hw.sign.paste')); return; }
    setErr(''); setSigResults(null); setAssembled(null); setAssembleErr(''); setBusy(true); setStage('signing');
    try {
      const r = device.transport === 'ble'
        ? await hw().hwBleSignAllInputs(device, parsedArgs)
        : await hw().hwSignAllInputs(device.path, parsedArgs);
      setSigResults(r);
      setStage('idle');
      toast(trn('hw.sign.signed', r.length), 'ok');
      // FIL-HW-VER-1: nothing is offered for broadcast until every signature verifies against
      // this exact transaction and the output each input spends.
      try { setAssembled(await hw().hwAssembleTransaction(parsedArgs, r)); }
      catch (e) { setAssembleErr(trServer(e.message || String(e))); }
    } catch (e) {
      setErr(trServer(e.message || String(e)));
      setStage('idle');
    } finally {
      setBusy(false);
    }
  };

  const broadcast = async () => {
    if (!assembled?.signed_tx_hex) return;
    // Chain 0 is the beacon, shard n is chain n + 1. The broadcast command takes a shard id.
    if (!(parsedArgs?.chain_id >= 1)) { setErr(tr('hw.sign.shardOnly')); return; }
    setBusy(true); setStage('broadcasting'); setErr('');
    try {
      const result = await window.filamentBroadcast?.broadcastSignedTx(assembled.signed_tx_hex, parsedArgs.chain_id - 1);
      setStage('done');
      toast(result?.txid ? tr('hw.sign.broadcastToast', { txid: result.txid.slice(0,12) }) : tr('hw.sign.done'), 'ok');
    } catch (e) {
      setErr(tr('hw.sign.broadcastFailed', { error: trServer(e?.message || String(e)) }));
      setStage('idle');
    } finally {
      setBusy(false);
    }
  };

  const copy = (t) => { navigator.clipboard?.writeText(t).catch(()=>{}); toast(tr('common.copied'), 'ok'); };

  return (
    <div className="hw-sign-view">
      {!device && (
        <div className="alert-banner warn" role="alert">
          <div className="body">{tr('hw.notConnected')}</div>
        </div>
      )}

      <InfoBox>
        {trRich('hw.sign.intro')}
      </InfoBox>

      <Card title={tr('hw.sign.card')}>
        <div className="field">
          <label htmlFor="hw-sign-args">{tr('hw.sign.request')}</label>
          <textarea
            id="hw-sign-args"
            className="hw-sign-textarea"
            dir="ltr"
            aria-describedby="hw-sign-parse-status"
            aria-invalid={!!parseErr}
            value={argsJson}
            onChange={e=>setArgsJson(e.target.value)}
            placeholder={SIGN_ARGS_EXAMPLE}
            rows={12}
          />
          <div id="hw-sign-parse-status" className="hint hw-sign-parse-status" role="status">
            {parseErr && <span className="hw-sign-parse-bad">{parseErr}</span>}
            {parsedArgs && <span className="hw-sign-parse-ok">{tr('hw.sign.parsed', { inputs: parsedArgs.inputs.length, outputs: parsedArgs.outputs.length })}</span>}
          </div>
        </div>

        {err && (
          <div className="alert-banner bad hw-sign-error" role="alert">
            <div className="body" dir="auto">{err}</div>
          </div>
        )}

        <button type="button" className="toolbtn primary hw-sign-action" onClick={sign}
          aria-busy={busy}
          disabled={!device || !parsedArgs || busy}>
          {stage === 'signing'
            ? <><span className="hw-sign-spinner" aria-hidden="true"><Icon name="sync" size={13}/></span> {tr('hw.sign.waiting')}</>
            : <><Icon name="check" size={13}/> {tr('hw.sign.withLedger')}</>
          }
        </button>
      </Card>

      {sigResults && (
        <Card title={tr('hw.sign.signatures')}>
          <div className="hw-sign-results">
            {sigResults.map((sigResult, i) => (
              <div className="hw-sign-input" key={i}>
                <Row label={tr('hw.sign.input', { n: i })}>
                  <div className="hw-sign-copy-row">
                    <span className="mono hw-sign-hex hw-sign-signature">{sigResult.signature_hex}</span>
                    <button type="button" onClick={()=>copy(sigResult.signature_hex)}
                      className="toolbtn hw-copy-btn hw-sign-copy"
                      aria-label={tr('hw.sign.copySig', { n: i })}>{tr('common.copy')}</button>
                  </div>
                </Row>
              </div>
            ))}
            <Row label={tr('hw.sign.by')}><span dir="ltr">{sigResults[0].address}</span></Row>
            <Row label={tr('hw.addr.pathRow')}><span dir="ltr">{sigResults[0].derivation_path}</span></Row>
          </div>

          {assembleErr && (
            <div className="alert-banner bad hw-sign-error" role="alert">
              <div className="body"><strong>{tr('hw.sign.doNotBroadcast')}</strong> <span dir="auto">{assembleErr}</span></div>
            </div>
          )}
          {assembled && (
            <div className="hw-sign-verification">
              <div className="hw-verified hw-sign-verification-status" role="status">
                <Row label={tr('hw.sign.verifiedRow')}>{tr('hw.sign.verified', { n: sigResults.length })}</Row>
              </div>
              <Row label={tr('hw.sign.txid')}><span className="mono hw-sign-hex">{assembled.txid_hex}</span></Row>
              <Row label={tr('send.feeRow')}>{tr('hw.sign.atoms', { n: assembled.fee_atoms })}</Row>
            </div>
          )}

          {stage === 'done' ? (
            <div className="hw-sign-success" role="status">
              <Icon name="check" size={13}/> {tr('hw.sign.done')}</div>
          ) : (
            <button type="button" className="toolbtn primary hw-sign-action hw-sign-broadcast" onClick={broadcast}
              aria-busy={busy}
              disabled={busy || stage === 'broadcasting' || !assembled}>
              {stage === 'broadcasting'
                ? <><span className="hw-sign-spinner" aria-hidden="true"><Icon name="sync" size={13}/></span> {tr('hw.sign.broadcasting')}</>
                : <><Icon name="send" size={13}/> {tr('hw.sign.broadcast')}</>
              }
            </button>
          )}
        </Card>
      )}
    </div>
  );
}

// ── Small layout atoms ────────────────────────────────────────────────────────

function InfoBox({ children }) {
  return (
    <div className="hw-infobox">
      {children}
    </div>
  );
}

function Row({ label, children }) {
  return (
    <div className="hw-row">
      <span className="hw-row-label">{label}</span>
      <span className="hw-row-value">{children}</span>
    </div>
  );
}

// ── BleConnectTab (PH5-2) ─────────────────────────────────────────────────────

function BleConnectTab({ device, setDevice, toast }) {
  const [scanning,  setScanning]  = React.useState(false);
  const [connecting,setConnecting]= React.useState(false);
  const [scanned,   setScanned]   = React.useState(null); // raw BLE device ref
  const [appInfo,   setAppInfo]   = React.useState(null);
  const [err,       setErr]       = React.useState('');

  const scan = async () => {
    setErr(''); setScanned(null); setAppInfo(null); setScanning(true);
    try {
      const ref = await hw().hwBleScan();
      setScanned(ref);
    } catch (e) {
      setErr(trServer(e.message || String(e)));
    } finally {
      setScanning(false);
    }
  };

  const connect = async () => {
    if (!scanned) return;
    setErr(''); setAppInfo(null); setConnecting(true);
    try {
      const conn = await hw().hwBleConnect(scanned);
      const info = await hw().hwBleGetAppVersion(conn);
      setDevice({ ...conn, transport: 'ble' });
      setAppInfo(info);
      toast(tr('hw.appDetectedBle', { version: `${info.major}.${info.minor}.${info.patch}` }), 'ok');
    } catch (e) {
      setErr(trServer(e.message || String(e)));
    } finally {
      setConnecting(false);
    }
  };

  const disconnect = async () => {
    await hw().hwBleDisconnect?.();
    setDevice(null); setScanned(null); setAppInfo(null);
    toast(tr('hw.disconnected'), 'ok');
  };

  return (
    <div className="hw-stack">
      <InfoBox>
        {trRich('hw.ble.intro')}
      </InfoBox>

      <Card title={tr('hw.scan')}>
        {err && (
          <div className="alert-banner bad hw-ble-err" role="alert">
            <div className="body" dir="auto">{err}</div>
          </div>
        )}
        {!scanned ? (
          <button type="button" className="toolbtn primary hw-ble-scan-btn" onClick={scan} disabled={scanning}>
            <Icon name="peers" size={13}/>
            {scanning ? tr('hw.scanning') : tr('hw.scanLedger')}
          </button>
        ) : (
          <div className="hw-stack-sm">
            <div className="hw-ble-device">
              <LedgerIcon size={28}/>
              <div className="hw-device-meta">
                <div className="hw-device-name">{scanned.name}</div>
                <div className="hw-device-sub"><span dir="ltr">{scanned.id}</span></div>
              </div>
            </div>
            <div className="hw-ble-actions">
              <button type="button" className="toolbtn primary hw-ble-connect-btn" onClick={connect}
                disabled={connecting || !!device}>
                {connecting ? tr('hw.connecting') : device ? tr('hw.connected') : tr('hw.connect')}
              </button>
              <button type="button" className="toolbtn hw-ble-rescan-btn" onClick={scan} disabled={scanning}>{tr('hw.rescan')}</button>
            </div>
          </div>
        )}
      </Card>

      {device && (
        <Card title={tr('hw.appStatus')}>
          <div className="hw-stack-sm">
            <div className="hw-ok" role="status">
              <Icon name="check" size={14}/>
              <span className="hw-ok-label">{tr('hw.appConnectedBle')}</span>
            </div>
            {appInfo && <>
              <Row label={tr('hw.appName')}>{appInfo.name}</Row>
              <Row label={tr('hw.version')}><span dir="ltr">v{appInfo.major}.{appInfo.minor}.{appInfo.patch}</span></Row>
              <Row label={tr('hw.device')}>{device.name}</Row>
              <Row label={tr('hw.transport')}>{'Bluetooth LE'}</Row>
            </>}
            <button type="button" className="toolbtn hw-disconnect-btn" onClick={disconnect}>{tr('hw.disconnect')}</button>
          </div>
        </Card>
      )}
    </div>
  );
}

// ── ViewHardware ──────────────────────────────────────────────────────────────

function ViewHardware({ state, toast }) {
  const useBle = isMobileBle();
  const connectLabel = useBle ? 'Bluetooth' : tr('hw.connect');

  const [tab,    setTab]    = React.useState('connect');
  const [device, setDevice] = React.useState(null);

  const tabs = [
    { id:'connect', label: connectLabel },
    { id:'address', label: tr('acct.address') },
    { id:'sign',    label: tr('hw.sign') },
  ];

  const onTabKeyDown = (e, idx) => {
    let next;
    const [forward, back] = i18nDir() === 'rtl' ? ['ArrowLeft', 'ArrowRight'] : ['ArrowRight', 'ArrowLeft'];
    if (e.key === forward) next = (idx + 1) % tabs.length;
    else if (e.key === back) next = (idx - 1 + tabs.length) % tabs.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = tabs.length - 1;
    else return;
    e.preventDefault();
    setTab(tabs[next].id);
    document.getElementById(`hw-tab-${tabs[next].id}`)?.focus();
  };

  return (
    <div className="hw-view">
      <div className="section-h hw-section-h">
        <span className="title" dir="ltr">{"Ledger USB HID · BIP32 m/44'/20000'/0'/0/0"}</span>
        <span className="rule" />
        <Pill kind={device ? 'ok' : ''}>{device ? tr('hw.ready') : tr('hw.noDevice')}</Pill>
      </div>

      {/* Tab bar */}
      <div className="tabs hw-tabs" role="tablist" aria-label={tr('hw.sections')}>
        {tabs.map((t, i) => (
          <button type="button" key={t.id} id={`hw-tab-${t.id}`}
            className={`tab ${tab === t.id ? 'active' : ''}`}
            role="tab" aria-selected={tab === t.id} aria-controls="hw-tabpanel"
            tabIndex={tab === t.id ? 0 : -1}
            onClick={()=>setTab(t.id)}
            onKeyDown={e=>onTabKeyDown(e, i)}>
            {t.label}
          </button>
        ))}
        {device && (
          <span className="hw-tab-device">
            <Icon name="check" size={11}/> {device.product || device.name}
          </span>
        )}
      </div>

      {/* Tab body */}
      <div className="hw-tab-body" role="tabpanel" id="hw-tabpanel" aria-labelledby={`hw-tab-${tab}`}>
        {tab === 'connect' && !useBle && <ConnectTab    device={device} setDevice={setDevice} toast={toast}/>}
        {tab === 'connect' &&  useBle && <BleConnectTab device={device} setDevice={setDevice} toast={toast}/>}
        {tab === 'address' && <AddressTab device={device} toast={toast}/>}
        {tab === 'sign'    && <SignTab    device={device} state={state} toast={toast}/>}
      </div>
    </div>
  );
}
