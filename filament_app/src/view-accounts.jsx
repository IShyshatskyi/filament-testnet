// src/view-accounts.jsx — several accounts inside one Filament (FIL-ACCOUNTS-1)
//
// One account = one address + one signing key. 'main' is the account the app started with (its key is
// held by the hot-key store); the others are created here, each with its own password. Without a Filament
// backend `window.filamentAccounts` is an in-memory stand-in, so this screen can be tried in a browser; it holds no
// real keys. Passwords and backups are used only for the call that needs them and are never stored in state.
// Dialogs reuse the Providers overlay (ipp-overlay / ipp-dialog).

// The main account comes from the service with the English name "Main"; the user names the others.
const acctLabel = a => (a.id === 'main' && a.label === 'Main' ? tr('acct.main') : a.label);

function useAccounts(tick) {
  const api = window.filamentAccounts;
  const selected = useSelectedAccount();
  const [items, setItems] = React.useState(null);
  const [error, setError] = React.useState('');
  const [bump, setBump] = React.useState(0);
  React.useEffect(() => {
    const on = () => setBump(b => b + 1);
    window.addEventListener('filament-accounts-changed', on);
    return () => window.removeEventListener('filament-accounts-changed', on);
  }, []);
  React.useEffect(() => {
    let live = true;
    if (!api) { setItems([]); return; }
    api.list().then(l => {
      if (!live) return;
      setItems(visibleAccounts(l)); setError('');
      const use = usableAccountId(l, selected);
      if (use !== selected) api.select(use);
    })
              .catch(e => { if (live) setError(trServer(e.message)); });
    return () => { live = false; };
  }, [tick, bump, selected]);
  return { items, error, selected, refresh: () => setBump(b => b + 1) };
}

function AcctDialog({ title, onClose, busy, children }) {
  const id = React.useId();
  const ref = React.useRef(null);
  React.useEffect(() => {
    ref.current?.focus();
    const on = e => { if (e.key === 'Escape' && !busy) onClose(); };
    window.addEventListener('keydown', on);
    return () => window.removeEventListener('keydown', on);
  }, [busy]);
  return (
    <div className="ipp-overlay acct-overlay" onMouseDown={e => { if (e.target === e.currentTarget && !busy) onClose(); }}>
      <div className="ipp-dialog card acct-dialog" ref={ref} tabIndex={-1} role="dialog" aria-modal="true" aria-labelledby={`${id}-h`}>
        <div className="contact-form-head ipp-dialog-head acct-dialog-head">
          <h3 id={`${id}-h`}>{title}</h3>
          <button type="button" className="toolbtn ghost" onClick={onClose} aria-label={tr('common.close')}><Icon name="close" size={14} /></button>
        </div>
        {children}
      </div>
    </div>
  );
}

const HEX64 = /^[0-9a-fA-F]{64}$/;

function AddAccountDialog({ onClose, onDone, toast }) {
  const [mode, setMode] = React.useState('create');
  const [label, setLabel] = React.useState('');
  const [password, setPassword] = React.useState('');
  const [confirm, setConfirm] = React.useState('');
  const [key, setKey] = React.useState('');
  const [address, setAddress] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState('');

  const needsPassword = mode !== 'watch';
  const pwOk = !needsPassword || (password.length >= 8 && password === confirm);
  const ok = label.trim().length > 0 && pwOk
    && (mode !== 'import' || HEX64.test(key.trim()))
    && (mode !== 'watch' || HEX64.test(address.trim()));

  const submit = async () => {
    setBusy(true); setError('');
    try {
      const a = window.filamentAccounts;
      const acct = mode === 'create' ? await a.create({ label: label.trim(), password })
        : mode === 'import' ? await a.importKey({ label: label.trim(), privateKeyHex: key.trim(), password })
        : await a.watch({ label: label.trim(), address: address.trim().toLowerCase() });
      setKey(''); setPassword(''); setConfirm('');
      toast(tr('acct.add.done', { label: acctLabel(acct) }), 'ok');
      onDone(acct);
    } catch (e) { setError(trServer(e.message)); setBusy(false); }
  };

  return (
    <AcctDialog title={tr('acct.add.title')} onClose={onClose} busy={busy}>
      <div className="acct-modes" role="tablist" aria-label={tr('acct.add.title')}>
        {[['create', tr('acct.add.new')], ['import', tr('acct.add.import')], ['watch', tr('acct.add.watch')]].map(([m, t]) => (
          <button key={m} type="button" role="tab" aria-selected={mode === m} className={`acct-mode${mode === m ? ' on' : ''}`}
                  onClick={() => { setMode(m); setError(''); }}>{t}</button>
        ))}
      </div>
      <div className="ipp-form acct-form">
        <div className="field">
          <label htmlFor="acct-name">{tr('acct.name')}</label>
          <input id="acct-name" autoComplete="username" value={label} maxLength={40} onChange={e => setLabel(e.target.value)} placeholder={tr('acct.namePlaceholder')} autoFocus />
        </div>
        {mode === 'import' && (
          <div className="field">
            <label htmlFor="acct-key">{tr('acct.key')}</label>
            <input id="acct-key" aria-describedby="acct-key-hint" className="mono" type="password" autoComplete="off" value={key} onChange={e => setKey(e.target.value)} placeholder={tr('acct.hexPlaceholder')} />
            <div id="acct-key-hint" className="hint">{tr('acct.keyHint')}</div>
          </div>
        )}
        {mode === 'watch' && (
          <div className="field">
            <label htmlFor="acct-address">{tr('acct.address')}</label>
            <input id="acct-address" aria-describedby="acct-address-hint" className="mono" value={address} onChange={e => setAddress(e.target.value)} placeholder={tr('acct.hexPlaceholder')} />
            <div id="acct-address-hint" className="hint">{tr('acct.watchHint')}</div>
          </div>
        )}
        {needsPassword && (
          <div className="field-grid">
            <div className="field">
              <label htmlFor="acct-new-password">{tr('acct.password')}</label>
              <input id="acct-new-password" type="password" autoComplete="new-password" value={password} onChange={e => setPassword(e.target.value)} placeholder={tr('acct.passwordPlaceholder')} />
            </div>
            <div className="field">
              <label htmlFor="acct-repeat">{tr('acct.repeat')}</label>
              <input id="acct-repeat" type="password" autoComplete="new-password" value={confirm} onChange={e => setConfirm(e.target.value)} />
            </div>
          </div>
        )}
        {needsPassword && password && confirm && password !== confirm && <div className="hint acct-warning">{tr('acct.passwordsDiffer')}</div>}
        {mode === 'create' && <div className="hint">{tr('acct.writeDown')}</div>}
        {error && <div role="alert" className="acct-error">{error}</div>}
        <div className="acct-dialog-actions">
          <button type="button" className="toolbtn" onClick={onClose} disabled={busy}>{tr('common.cancel')}</button>
          <button type="button" className="toolbtn primary" onClick={submit} disabled={!ok || busy}>{busy ? tr('common.working') : tr('acct.add.submit')}</button>
        </div>
      </div>
    </AcctDialog>
  );
}

/** Names the account a password is for. Browsers save passwords by address, and every Filament on this computer has the
 *  same one (127.0.0.1): this field, directly before the password, tells them which account it is. */
function AccountOfPassword({ id, account }) {
  return (
    <div className="field">
      <label htmlFor={id}>{tr('alert.account')}</label>
      <input id={id} type="text" autoComplete="username" readOnly value={acctLabel(account)} />
    </div>
  );
}

function PasswordDialog({ account, action, onClose, onDone, toast }) {
  const [password, setPassword] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState('');
  const [backup, setBackup] = React.useState(null);
  const isBackup = action === 'backup';

  const go = async () => {
    setBusy(true); setError('');
    try {
      const a = window.filamentAccounts;
      if (isBackup) { setBackup(await a.backup(account.id, password)); }
      else { await a.unlock(account.id, password); toast(tr('acct.unlock.done', { label: acctLabel(account) }), 'ok'); onDone(); }
    } catch (e) { setError(trServer(e.message)); }
    setPassword(''); setBusy(false);
  };

  return (
    <AcctDialog title={tr(isBackup ? 'acct.backup.title' : 'acct.unlock.title', { label: acctLabel(account) })} onClose={onClose} busy={busy}>
      {backup == null ? (
        <div className="ipp-form acct-form">
          <AccountOfPassword id="acct-password-account" account={account} />
          <div className="field">
            <label htmlFor="acct-password">{tr('acct.password')}</label>
            <input id="acct-password" aria-describedby={isBackup ? 'acct-backup-hint' : undefined} type="password" autoComplete="current-password" autoFocus value={password}
                   onChange={e => setPassword(e.target.value)} onKeyDown={e => { if (e.key === 'Enter' && password) go(); }} />
            {isBackup && <div id="acct-backup-hint" className="hint">{tr('acct.backup.hint')}</div>}
          </div>
          {error && <div role="alert" className="acct-error">{error}</div>}
          <div className="acct-dialog-actions">
            <button type="button" className="toolbtn" onClick={onClose} disabled={busy}>{tr('common.cancel')}</button>
            <button type="button" className="toolbtn primary" onClick={go} disabled={!password || busy}>{busy ? tr('common.working') : isBackup ? tr('acct.backup.show') : tr('acct.unlock')}</button>
          </div>
        </div>
      ) : (
        <div className="ipp-form acct-form">
          <textarea aria-label={tr('acct.backup.copy')} readOnly className="mono acct-backup" rows={8} value={backup} onFocus={e => e.target.select()} />
          <div className="acct-dialog-actions">
            <CopyButton text={backup} label={tr('acct.backup.copy')} />
            <button type="button" className="toolbtn primary" onClick={() => { setBackup(null); onClose(); }}>{tr('acct.backup.done')}</button>
          </div>
        </div>
      )}
    </AcctDialog>
  );
}

function RenameDialog({ account, onClose, onDone, toast }) {
  const [label, setLabel] = React.useState(account.label);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState('');
  const go = async () => {
    setBusy(true); setError('');
    try { await window.filamentAccounts.rename(account.id, label.trim()); toast(tr('acct.rename.done'), 'ok'); onDone(); }
    catch (e) { setError(trServer(e.message)); setBusy(false); }
  };
  return (
    <AcctDialog title={tr('acct.rename.title')} onClose={onClose} busy={busy}>
      <div className="ipp-form acct-form">
        <div className="field">
          <label htmlFor="acct-name">{tr('acct.name')}</label>
          <input id="acct-name" value={label} maxLength={40} autoFocus onChange={e => setLabel(e.target.value)} onKeyDown={e => { if (e.key === 'Enter' && label.trim()) go(); }} />
        </div>
        {error && <div role="alert" className="acct-error">{error}</div>}
        <div className="acct-dialog-actions">
          <button type="button" className="toolbtn" onClick={onClose} disabled={busy}>{tr('common.cancel')}</button>
          <button type="button" className="toolbtn primary" onClick={go} disabled={!label.trim() || label.trim() === account.label || busy}>{tr('acct.rename.save')}</button>
        </div>
      </div>
    </AcctDialog>
  );
}

function RemoveDialog({ account, onClose, onDone, toast }) {
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState('');
  const go = async () => {
    setBusy(true); setError('');
    try { await window.filamentAccounts.remove(account.id); toast(tr('acct.remove.done', { label: acctLabel(account) }), 'ok'); onDone(); }
    catch (e) { setError(trServer(e.message)); setBusy(false); }
  };
  return (
    <AcctDialog title={tr('acct.remove.title', { label: acctLabel(account) })} onClose={onClose} busy={busy}>
      <div className="ipp-form acct-form">
        <div className="hint acct-removal-note">
          {account.watch_only
            ? tr('acct.remove.watch')
            : tr('acct.remove.key')}
        </div>
        {error && <div role="alert" className="acct-error">{error}</div>}
        <div className="acct-dialog-actions">
          <button type="button" className="toolbtn" onClick={onClose} disabled={busy}>{tr('acct.remove.keep')}</button>
          <button type="button" className="toolbtn danger" onClick={go} disabled={busy}>{busy ? tr('acct.remove.busy') : tr('acct.remove.submit')}</button>
        </div>
      </div>
    </AcctDialog>
  );
}

function AccountCard({ account, selected, tick, onSelect, onAction }) {
  const [bal, setBal] = React.useState(null);
  React.useEffect(() => {
    let live = true;
    window.filamentAccounts.balanceOf(account.id).then(b => { if (live) setBal(b); }).catch(() => { if (live) setBal(null); });
    return () => { live = false; };
  }, [account.id, tick]);
  const [flight, setFlight] = React.useState(null);
  React.useEffect(() => {
    let live = true;
    const api = window.filamentSent;
    if (!api?.utxosOf) return undefined;
    const load = () => Promise.all([api.list(account.id), api.utxosOf(account.id)])
      .then(([s, u]) => { if (live && s.ok && u.ok) setFlight(fundsInFlight(s.body.sent, u.body)); });
    load();
    const timer = setInterval(load, 15000);
    return () => { live = false; clearInterval(timer); };
  }, [account.id, tick]);
  const isMain = account.id === 'main';
  const state = tr(`acct.state.${account.watch_only ? 'watch' : account.unlocked ? 'unlocked' : 'locked'}`);
  return (
    <div className={`card acct-card${selected ? ' sel' : ''}`}>
      <div className="acct-head">
        <div className="acct-name">
          <span>{acctLabel(account)}</span>
          {selected && <Pill kind="ok">{tr('acct.active')}</Pill>}
          <Pill kind={account.watch_only ? '' : account.unlocked ? 'ok' : 'warn'}>{state}</Pill>
        </div>
        <CopyButton text={account.address} label={tr('common.copyAddress')} />
      </div>
      <div className="acct-addr mono" title={account.address}>{account.address}</div>
      <div className="acct-bal">
        <div className="acct-balance"><div className="dim">{tr('acct.shardCoins')}</div><div className="mono">{bal ? fmtCoins(bal.confirmed, 4, 'Shard Coin') : '—'}</div>
          {bal && bal.unconfirmed > 0 && <div className="dim acct-pending">{tr('acct.pending', { amount: fmtCoins(bal.unconfirmed, 4, 'Shard Coin') })}</div>}</div>
        <div className="acct-balance"><div className="dim">{tr('acct.beaconCoins')}</div><div className="mono">{bal ? fmtCoins(bal.beacon_confirmed || 0, 4, 'Beacon Coin') : '—'}</div>
          {bal && bal.beacon_unconfirmed > 0 && <div className="dim acct-pending">{tr('acct.pending', { amount: fmtCoins(bal.beacon_unconfirmed, 4, 'Beacon Coin') })}</div>}</div>
      </div>
      {flight && <InFlightLines flight={flight} />}
      <div className="acct-actions">
        {!selected && <button type="button" className="toolbtn primary" onClick={() => onSelect(account.id)}>{tr('acct.use')}</button>}
        {!account.watch_only && !isMain && (account.unlocked
          ? <button type="button" className="toolbtn" onClick={() => onAction('lock', account)}><Icon name="lock" size={12} /> {tr('acct.lock')}</button>
          : <button type="button" className="toolbtn" onClick={() => onAction('unlock', account)}><Icon name="lock" size={12} /> {tr('acct.unlock')}</button>)}
        {!account.watch_only && !isMain && <button type="button" className="toolbtn" onClick={() => onAction('backup', account)}>{tr('acct.backup')}</button>}
        {!isMain && <button type="button" className="toolbtn" onClick={() => onAction('rename', account)}>{tr('acct.rename')}</button>}
        {!isMain && <button type="button" className="toolbtn ghost acct-remove" onClick={() => onAction('remove', account)}>{tr('acct.remove.submit')}</button>}
      </div>
    </div>
  );
}

// Compact selector for the top bar. Renders nothing when there is only the main account and no backend support.
/** The account the Wallet page shows and spends from: its name, address and a way to change it. */
function WalletAccountBar({ onNavigate, toast }) {
  const { items, selected } = useAccounts();
  if (!window.filamentAccounts || !items) return null;
  const account = items.find(a => a.id === selected);
  const manage = () => onNavigate && onNavigate('accounts');
  if (!account) {
    return (
      <div className="card wallet-account">
        <span className="dim">{tr('acct.none')}</span>
        <button type="button" className="toolbtn primary" onClick={manage}>{tr('acct.add.submit')}</button>
      </div>
    );
  }
  const state = account.watch_only ? 'watch' : account.unlocked ? null : 'locked';
  return (
    <div className="card wallet-account">
      <span className="dim">{tr('acct.activeAccount')}</span>
      <AccountSwitcher onManage={manage} />
      {state && <Pill kind={state === 'locked' ? 'warn' : undefined}>{tr(`acct.state.${state}`)}</Pill>}
      <UnlockButton account={account} toast={toast} />
      <span className="mono dim wallet-account-address" dir="ltr" title={account.address}>{account.address.slice(0, 10)}…{account.address.slice(-8)}</span>
      <button type="button" className="toolbtn" onClick={async () => { await navigator.clipboard.writeText(account.address); toast(tr('common.copied'), 'ok'); }}>{tr('common.copyAddress')}</button>
    </div>
  );
}

/** Unlocks the account in use without leaving the page. */
function UnlockButton({ account, toast }) {
  const [open, setOpen] = React.useState(false);
  if (!needsUnlock(account)) return null;
  const close = () => setOpen(false);
  return (
    <>
      <button type="button" className="toolbtn primary" onClick={() => setOpen(true)}><Icon name="lock" size={12} /> {tr('acct.unlock')}</button>
      {open && <PasswordDialog account={account} action="unlock" onClose={close} onDone={close} toast={toast} />}
    </>
  );
}

function AccountSwitcher({ tick, onManage, mainOnly }) {
  const { items, selected } = useAccounts(tick);
  if (!window.filamentAccounts || !items || items.length === 0) return null;
  // R-48: on the views that use escrow, instant payments or the merchant inbox the desktop app has only the main
  // account, so the switcher is replaced by a plain label there.
  if (mainOnly) {
    return (
      <span className="acct-switch" title={tr('acct.mainOnlyHint')}>
        <Icon name="wallet" size={12} /> {tr('acct.mainAccount')}
      </span>
    );
  }
  return (
    <label className="acct-switch" title={tr('acct.switchHint')}>
      <Icon name="wallet" size={12} />
      <select value={selected} aria-label={tr('acct.activeAccount')}
              onChange={e => { if (e.target.value === '__manage') onManage(); else window.filamentAccounts.select(e.target.value); }}>
        {items.map(a => <option key={a.id} value={a.id}>{a.watch_only ? tr('acct.watchSuffix', { label: a.label }) : acctLabel(a)}</option>)}
        <option value="__manage">{tr('acct.manage')}</option>
      </select>
    </label>
  );
}

function ViewAccounts({ state, toast, tick }) {
  const { items, error, selected, refresh } = useAccounts(tick);
  const [dialog, setDialog] = React.useState(null); // {kind, account?}
  const api = window.filamentAccounts;
  const close = () => setDialog(null);
  const done = () => { close(); refresh(); };

  const onAction = async (kind, account) => {
    if (kind === 'lock') {
      try { await api.lock(account.id); toast(tr('acct.lock.done', { label: acctLabel(account) }), 'ok'); refresh(); }
      catch (e) { toast(trServer(e.message), 'bad'); }
    } else setDialog({ kind, account });
  };
  const onSelect = id => { api.select(id); const a = (items || []).find(x => x.id === id); toast(tr('acct.using', { label: a ? acctLabel(a) : id }), 'ok'); };

  if (!api) return <div className="card acct-unavailable">{tr('acct.unavailable')}</div>;
  return (
    <div className="acct-view">
      {api.mock && (
        <div className="alert-banner" role="note">
          <Icon name="info" size={14} /> {tr('acct.mockNote')}
        </div>
      )}
      <div className="acct-intro">
        <div className="dim acct-intro-text">
          {tr('acct.intro')}
        </div>
        <button type="button" className="toolbtn primary" onClick={() => setDialog({ kind: 'add' })}><Icon name="plus" size={12} /> {tr('acct.add.submit')}</button>
      </div>
      {error && <div role="alert" className="acct-error">{error}</div>}
      {items == null ? <div className="dim" role="status">{tr('common.loading')}</div> : (
        <div className="acct-grid">
          {items.length === 0 && <div className="card dim">{tr('acct.none')}</div>}
          {items.map(a => (
            <AccountCard key={a.id} account={a} selected={a.id === selected} tick={tick} onSelect={onSelect} onAction={onAction} />
          ))}
        </div>
      )}
      {dialog?.kind === 'add' && <AddAccountDialog onClose={close} toast={toast} onDone={a => { done(); api.select(a.id); }} />}
      {dialog?.kind === 'unlock' && <PasswordDialog account={dialog.account} action="unlock" onClose={close} onDone={done} toast={toast} />}
      {dialog?.kind === 'backup' && <PasswordDialog account={dialog.account} action="backup" onClose={close} onDone={done} toast={toast} />}
      {dialog?.kind === 'rename' && <RenameDialog account={dialog.account} onClose={close} onDone={done} toast={toast} />}
      {dialog?.kind === 'remove' && <RemoveDialog account={dialog.account}
        onClose={close} toast={toast}
        onDone={() => { if (dialog.account.id === selected) api.select('main'); done(); }} />}
    </div>
  );
}
