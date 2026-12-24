// terminal-lock.jsx — operator PIN lock + idle screensaver for the payment terminal

const TERMINAL_PIN_KEY = 'filament_terminal_pin';
const TERMINAL_IDLE_MS = 2 * 60 * 1000;

function terminalPinIsSet() {
  try { return !!localStorage.getItem(TERMINAL_PIN_KEY); } catch { return false; }
}

function terminalPinSet(pin) {
  const normalized = String(pin || '').replace(/\D/g, '').slice(0, 8);
  if (normalized.length < 4) throw new Error(tr('term.pin.short'));
  localStorage.setItem(TERMINAL_PIN_KEY, normalized);
}

function terminalPinClear() {
  try { localStorage.removeItem(TERMINAL_PIN_KEY); } catch { /* ignore */ }
}

function terminalPinVerify(entry) {
  try {
    const stored = localStorage.getItem(TERMINAL_PIN_KEY);
    if (!stored) return true;
    return stored === String(entry || '').replace(/\D/g, '');
  } catch { return false; }
}

function TerminalLockmark() {
  return (
    <div className="terminal-pin-lockmark" aria-hidden="true">
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor"
           strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
        <rect x="4" y="10" width="16" height="10" rx="2" />
        <path d="M8 10V7a4 4 0 0 1 8 0v3" />
      </svg>
    </div>
  );
}

/** First-run or settings: set / change operator PIN. */
function TerminalPinSetup({ onDone, title }) {
  const [pin, setPin] = React.useState('');
  const [confirm, setConfirm] = React.useState('');
  const [err, setErr] = React.useState('');

  const submit = (e) => {
    e.preventDefault();
    setErr('');
    if (pin !== confirm) {
      setErr(tr('term.pin.differ'));
      return;
    }
    try {
      terminalPinSet(pin);
      onDone?.();
    } catch (ex) {
      setErr(ex.message || tr('term.pin.invalid'));
    }
  };

  return (
    <div className="terminal-overlay">
      <form className="terminal-pin-card" onSubmit={submit}>
        <TerminalLockmark />
        <h3>{title || tr('term.pin.set')}</h3>
        <p className="terminal-pin-sub">{tr('term.pin.why')}</p>
        <div className="field">
          <label>{tr('term.pin.label')}</label>
          <input type="password" inputMode="numeric" pattern="[0-9]*" autoComplete="off"
            value={pin} onChange={e => setPin(e.target.value)} maxLength={8} />
        </div>
        <div className="field">
          <label>{tr('term.pin.confirm')}</label>
          <input type="password" inputMode="numeric" pattern="[0-9]*" autoComplete="off"
            value={confirm} onChange={e => setConfirm(e.target.value)} maxLength={8} />
        </div>
        {err && <div className="terminal-pin-error">{err}</div>}
        <button type="submit" className="btn-primary" style={{ width: '100%' }}>{tr('term.pin.save')}</button>
      </form>
    </div>
  );
}

/** Modal PIN entry before sensitive actions (exit, settings). */
function TerminalPinPrompt({ title, onSuccess, onCancel }) {
  const [pin, setPin] = React.useState('');
  const [err, setErr] = React.useState('');

  const submit = (e) => {
    e.preventDefault();
    if (terminalPinVerify(pin)) {
      onSuccess?.();
    } else {
      setErr(tr('term.pin.wrong'));
      setPin('');
    }
  };

  return (
    <div className="terminal-overlay" onClick={onCancel}>
      <form className="terminal-pin-card" onSubmit={submit} onClick={e => e.stopPropagation()}>
        <TerminalLockmark />
        <h3>{title || tr('term.pin.enter')}</h3>
        <input className="big" type="password" inputMode="numeric" pattern="[0-9]*" autoComplete="off"
          autoFocus value={pin}
          onChange={e => { setPin(e.target.value); if (err) setErr(''); }}
          maxLength={8} placeholder="••••" />
        {err && <div className="terminal-pin-error">{err}</div>}
        <div className="terminal-pin-actions">
          <button type="button" className="toolbtn terminal-pin-btn" onClick={onCancel}>{tr('common.cancel')}</button>
          <button type="submit" className="btn-primary terminal-pin-btn">{tr('acct.unlock')}</button>
        </div>
      </form>
    </div>
  );
}

/** Full-screen merchant branding shown after idle timeout. */
function TerminalIdleScreen({ merchant, onWake }) {
  return (
    <div className="terminal-idle-screen" onClick={onWake} role="button" tabIndex={0}
      onKeyDown={e => (e.key === 'Enter' || e.key === ' ') && onWake?.()}>
      <div className="terminal-idle-inner">
        <div className="terminal-idle-logo">◈</div>
        <div className="terminal-idle-merchant" dir="auto">{merchant || 'HCRN'}</div>
        <div className="terminal-idle-hint">{tr('term.resume')}</div>
      </div>
    </div>
  );
}

/**
 * PT-3 wrapper: idle screensaver + PIN-gated exit/settings.
 */
function useTerminalOperatorLock({ merchant, onExit, enabled = true }) {
  const [idle, setIdle] = React.useState(false);
  const [pinPrompt, setPinPrompt] = React.useState(null); // null | 'exit' | 'settings'
  const [settingsCb, setSettingsCb] = React.useState(null);

  const bumpActivity = React.useCallback(() => {
    if (!enabled) return;
    setIdle(false);
  }, [enabled]);

  React.useEffect(() => {
    if (!enabled) return;
    const events = ['pointerdown', 'keydown', 'touchstart', 'mousemove'];
    const onActivity = () => bumpActivity();
    events.forEach(ev => window.addEventListener(ev, onActivity, { passive: true }));
    return () => events.forEach(ev => window.removeEventListener(ev, onActivity));
  }, [enabled, bumpActivity]);

  React.useEffect(() => {
    if (!enabled) return;
    let timer = null;
    const reset = () => {
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => setIdle(true), TERMINAL_IDLE_MS);
    };
    reset();
    const events = ['pointerdown', 'keydown', 'touchstart'];
    events.forEach(ev => window.addEventListener(ev, reset, { passive: true }));
    return () => {
      if (timer) clearTimeout(timer);
      events.forEach(ev => window.removeEventListener(ev, reset));
    };
  }, [enabled]);

  const requestExit = () => {
    if (!terminalPinIsSet()) {
      onExit?.();
      return;
    }
    setPinPrompt('exit');
  };

  const requestSettings = (openSettings) => {
    if (!terminalPinIsSet()) {
      openSettings?.();
      return;
    }
    setSettingsCb(() => openSettings);
    setPinPrompt('settings');
  };

  const pinOverlay = pinPrompt && (
    <TerminalPinPrompt
      title={pinPrompt === 'exit' ? tr('term.pin.exit') : tr('term.pin.settings')}
      onCancel={() => setPinPrompt(null)}
      onSuccess={() => {
        const action = pinPrompt;
        setPinPrompt(null);
        if (action === 'exit') onExit?.();
        else if (action === 'settings') {
          settingsCb?.();
          setSettingsCb(null);
        }
      }}
    />
  );

  const idleOverlay = idle && !pinPrompt && (
    <TerminalIdleScreen merchant={merchant} onWake={() => setIdle(false)} />
  );

  return { requestExit, requestSettings, pinOverlay, idleOverlay, bumpActivity };
}
