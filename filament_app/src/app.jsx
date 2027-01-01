// src/app.jsx — Filament light client shell

// ── Brand mark ────────────────────────────────────────────────────────────────

const FilamentMark = () => (
  <svg width="24" height="24" viewBox="0 0 24 24" fill="none" className="mark">
    {/* Stylized filament / light thread — vertical thread with MMR peak nodes */}
    <rect x="11" y="2" width="2" height="20" rx="1" fill="var(--accent)" opacity=".25" />
    <circle cx="12" cy="4"  r="2.5" fill="var(--accent)" />
    <circle cx="12" cy="10" r="2.0" fill="var(--accent)" opacity=".8" />
    <circle cx="12" cy="17" r="1.5" fill="var(--accent)" opacity=".55" />
    <circle cx="12" cy="22" r="1.0" fill="var(--accent)" opacity=".35" />
    <path d="M12 4 L6 8 M12 4 L18 8" stroke="var(--accent)" strokeWidth="1.2" strokeOpacity=".5" strokeLinecap="round" />
    <path d="M12 10 L7 13 M12 10 L17 13" stroke="var(--accent)" strokeWidth="1.0" strokeOpacity=".4" strokeLinecap="round" />
  </svg>
);

// ── Nav structure ─────────────────────────────────────────────────────────────

// Names: app.group.<group> and app.nav.<id> in src/locales; a longer page title is app.title.<id>.
const NAV = [
  { group: 'wallet' },
  { id:'dashboard', icon:'dashboard' },
  { id:'wallet',       icon:'wallet'    },
  { id:'accounts',   icon:'peers'     },
  { id:'scanpay',   icon:'send'    },
  { id:'terminal',   icon:'wallet'  },
  { id:'messages',   icon:'bell'      },
  { id:'contacts',   icon:'peers'     },
  { id:'providers', icon:'shield'    },
  { id:'hardware',   icon:'hardware'  },
  { group: 'verification' },
  { id:'chains',     icon:'chains'  },
  { id:'proofs',     icon:'proofs'  },
  { id:'sync',         icon:'sync'    },
  { id:'network',   icon:'info'    },
  { group: 'node' },
  { id:'peers',       icon:'peers'   },
  { id:'alerts',     icon:'bell',   badge:true, badgeCritical:true },
  { id:'logs',         icon:'logs'    },
  { id:'settings', icon:'settings'},
];

const LONG_TITLES = ['terminal', 'providers', 'hardware'];
const viewTitle = id => tr(`${LONG_TITLES.includes(id) ? 'app.title' : 'app.nav'}.${id}`);


// ── Sidebar ───────────────────────────────────────────────────────────────────

function Sidebar({ active, onSelect, state, collapsed, onCollapse }) {
  const criticalCount = state.criticalCount || 0;
  return (
    <div className={`sidebar${collapsed ? ' collapsed' : ''}`}>
      <div className="brand">
        <div className="traffic"><span/><span/><span/></div>
        <FilamentMark />
        <div className="brand-text">
          <div className="wordmark">Filament</div>
          {isTestNetwork(state.network)
            ? <TestNetworkBadge network={state.network} />
            : <div className="wordmark-sub">{tr('app.lightClient')}</div>}
        </div>
      </div>
      <nav className="nav">
        {NAV.map((item, i) => {
          if (item.group) return <div key={i} className="group-label"><span className="group-text">{tr(`app.group.${item.group}`)}</span></div>;
          const cnt = item.badge ? criticalCount : 0;
          const label = tr(`app.nav.${item.id}`);
          return (
            <div key={item.id} className={`item${active===item.id?' active':''}`}
                 title={collapsed ? label : undefined} onClick={()=>onSelect(item.id)}>
              <span className="ico"><Icon name={item.icon} size={14}/></span>
              <span className="item-label">{label}</span>
              {cnt > 0 && <span className={`badge${item.badgeCritical?'-critical badge':''}`}>{cnt}</span>}
            </div>
          );
        })}
      </nav>
      <div className="foot">
        <button className="collapse-btn" onClick={onCollapse}
                aria-label={collapsed ? tr('app.expandSidebar') : tr('app.collapseSidebar')}
                title={collapsed ? tr('app.expandSidebar') : tr('app.collapseSidebar')}>
          <span className="ico"><Icon name="chevron" size={12}/></span>
          {!collapsed && <span>{tr('app.collapse')}</span>}
        </button>
        <div className="foot-meta">
          <div>{state.network || '—'}</div>
          <div style={{ color:'var(--fg-5)' }}>{state.version ? `v${state.version}` : '—'}</div>
          <div style={{ color: state._backendConnected ? 'var(--ok)' : 'var(--fg-5)' }}>
            {state._backendConnected ? `● ${tr('app.live')}` : `○ ${tr(state._backendUrl || state._isTauri ? 'app.noUpdates' : 'app.mock')}`}
          </div>
        </div>
      </div>
    </div>
  );
}

// ── Topbar ────────────────────────────────────────────────────────────────────

function Topbar({ view, state, paused, onPause, onSelect, tick }) {
  const critCount = state.criticalCount || 0;
  const beacon = (state.chains||[]).find(c=>c.is_beacon);
  return (
    <div className="topbar">
      <h1><span className="crumb">Filament /</span>{viewTitle(view)}</h1>
      <span className="spacer" />
      <div className="tools">
        <AccountSwitcher tick={tick} onManage={()=>onSelect('accounts')} mainOnly={IS_TAURI && (view === 'providers' || view === 'scanpay')} />
        {beacon && (
          <span className="dim mono topbar-height" style={{ fontSize:11 }}>
            #{beacon.height?.toLocaleString()}
          </span>
        )}
        {state.sync && <SyncBadge sync={state.sync} />}
        <button className="toolbtn" onClick={onPause} style={{ gap:5 }}>
          <Icon name={paused?'play':'pause'} size={12}/>
          {paused ? tr('app.resume') : tr('app.pause')}
        </button>
        <LanguageSelect id="topbar-language" />
        <ThemeToggle />
        <div className="topbar-bell" onClick={()=>onSelect('alerts')}>
          <Icon name="bell" size={16}/>
          {critCount > 0 && <span className="topbar-bell-badge">{critCount}</span>}
        </div>
      </div>
    </div>
  );
}

// ── Statusbar ─────────────────────────────────────────────────────────────────

function StatusBar({ state }) {
  const { peers, sync, network, _backendConnected } = state;
  const beacon = (state.chains||[]).find(c=>c.is_beacon);
  return (
    <div className="statusbar">
      <div className="stat">
        <span style={{ color: _backendConnected ? 'var(--ok)' : 'var(--fg-5)' }}>●</span>
        <span>{_backendConnected ? tr('app.connected') : tr(state._backendUrl || state._isTauri ? 'app.noUpdates' : 'app.mock')}</span>
      </div>
      <div className="sep"/>
      <div className="stat"><Icon name="peers" size={11}/><span>{trn('app.peers', peers?.length || 0)}</span></div>
      <div className="sep"/>
      {beacon && <><div className="stat"><span>{tr('app.beaconHeight', { height: `#${beacon.height?.toLocaleString()}` })}</span></div><div className="sep"/></>}
      {sync && <div className="stat"><span>{tr('app.confidence', { percent: `${(sync.confidence*100).toFixed(2)}%` })}</span></div>}
      <div className="right">
        <div className="stat dim">{network}</div>
        <div className="sep"/>
        <div className="stat dim">{new Date().toLocaleTimeString()}</div>
      </div>
    </div>
  );
}

// ── TWEAK_DEFAULTS ────────────────────────────────────────────────────────────

const TWEAK_DEFAULTS = {
  scenario:   'synced',
  chainCount: 4,
  density:    'regular',
  network:    'testnet1',
  paused:     false,
};

// ── App ───────────────────────────────────────────────────────────────────────

// ── First-run detection ───────────────────────────────────────────────────────

function isFirstRun() {
  if (FILAMENT_API_URL) return false;   // the node behind this page already runs with its own settings
  try { return !localStorage.getItem('filament_setup_done'); } catch { return false; }
}

// ── App ───────────────────────────────────────────────────────────────────────

function App() {
  useLocale();   // a new language renders everything below again; nothing typed or selected is lost
  const initialView = () => {
    const hash = (window.location.hash || '').replace(/^#/, '');
    if (hash === 'terminal' || hash === 'scanpay') return hash;
    return verifyAddressOf(hash) ? 'proofs' : 'dashboard';
  };
  const [view,    setView]    = React.useState(initialView);
  const [tweaks,  setTweaks]  = React.useState(TWEAK_DEFAULTS);
  const [toasts,  toast]      = useToast();
  const [showSetup, setShowSetup] = React.useState(isFirstRun);
  // The browser extension asks for a check of an address by the part behind the #, also while the app is open.
  const [verifyTo, setVerifyTo] = React.useState(() => ({ address: verifyAddressOf(window.location.hash), n: 0 }));
  React.useEffect(() => {
    const onHash = () => {
      const address = verifyAddressOf(window.location.hash);
      if (address) { setVerifyTo(v => ({ address, n: v.n + 1 })); setView('proofs'); }
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);
  const [terminalLaunch, setTerminalLaunch] = React.useState(null);
  const [mcpAccept, setMcpAccept] = React.useState(null);
  const [navCollapsed, setNavCollapsed] = React.useState(() => {
    try {
      const stored = localStorage.getItem('filament_nav_collapsed');
      if (stored === '1' || stored === '0') return stored === '1';
    } catch {}
    // A phone starts with the menu closed so it does not cover the page.
    return typeof window !== 'undefined' && window.innerWidth <= 600;
  });
  const toggleNavCollapsed = React.useCallback(() => {
    setNavCollapsed(c => {
      const next = !c;
      try { localStorage.setItem('filament_nav_collapsed', next ? '1' : '0'); } catch {}
      return next;
    });
  }, []);

  const mockState = React.useMemo(() => buildState(tweaks), [tweaks]);
  const { state, paused, setPaused, tick } = useBackend(mockState, tweaks);

  React.useEffect(() => {
    const title = appWindowTitle(state.network);
    document.title = title;
    try { window.__TAURI__?.window?.getCurrentWindow?.().setTitle(title)?.catch?.(() => {}); } catch (_) {}
  }, [state.network]);

  const densityClass = tweaks.density === 'compact' ? 'density-compact' : tweaks.density === 'comfy' ? 'density-comfy' : '';

  const handleSetupDone = (cfg) => {
    try { localStorage.setItem('filament_setup_done', '1'); } catch {}
    if (cfg) setTweaks(t => ({ ...t, network: cfg.network || t.network }));
    setShowSetup(false);
    toast(tr('app.setupDone'), 'ok');
  };

  // PT-2: deep link / `--terminal-mode` launch → terminal view.
  React.useEffect(() => {
    const applyTerminalLaunch = (cfg) => {
      if (!cfg) return;
      setTerminalLaunch(cfg);
      setView('terminal');
      setShowSetup(false);
    };

    if (window.__filamentPendingTerminalConfig) {
      applyTerminalLaunch(window.__filamentPendingTerminalConfig);
      delete window.__filamentPendingTerminalConfig;
    }

    if (!window.__TAURI__?.event?.listen) return;
    let unlisten;
    window.__TAURI__.event.listen('filament-terminal-launch', (e) => {
      applyTerminalLaunch(e.payload);
    }).then(fn => { unlisten = fn; });
    return () => { if (unlisten) unlisten(); };
  }, []);

  // A1 M4: MCP reconnect notice + acceptance modal.
  React.useEffect(() => {
    if (!window.__TAURI__?.event?.listen) return;
    const offs = [];
    window.__TAURI__.event.listen('mcp-client-reconnect', (e) => {
      const client = e.payload?.client || 'MCP client';
      toast(tr('app.mcpConnected', { client }), 'ok');
    }).then(fn => offs.push(fn));
    window.__TAURI__.event.listen('mcp-needs-acceptance', (e) => {
      setMcpAccept(e.payload || null);
    }).then(fn => offs.push(fn));
    return () => { offs.forEach(fn => { try { fn(); } catch (_) {} }); };
  }, [toast]);

  // PD-DEF-2: passive NFC / deep-link delivery → Scan to Pay.
  //
  // This (and every hook above it) must stay ahead of the `showSetup` early
  // return below — React requires the same hooks, in the same order, on
  // every render of a given component instance. `showSetup` is state that
  // flips false mid-lifetime (handleSetupDone), not something fixed for the
  // component's whole life, so this hook used to sit *after* the early
  // return: the first render (showSetup=true) never called it, a later
  // render of the same mounted App (showSetup=false, post-setup) did — one
  // more hook on the second render than the first, which is exactly the
  // "Rendered more hooks than during the previous render" crash. The fix is
  // ordering, not conditionally guarding the hook itself: the listener is
  // harmless to register during setup (nothing can produce a
  // filament-nfc-uri event before setup finishes anyway), so it just needs
  // to always run.
  React.useEffect(() => {
    const handleNfcUri = () => {
      const pending = window.__filamentPendingNfcUri;
      if (pending) {
        delete window.__filamentPendingNfcUri;
        setView('scanpay');
        window.__filamentNfcAutoload = pending;
      }
    };
    window.addEventListener('filament-nfc-uri', handleNfcUri);
    handleNfcUri();
    return () => window.removeEventListener('filament-nfc-uri', handleNfcUri);
  }, []);

  if (showSetup) return <ViewSetup onDone={handleSetupDone} />;

  const renderView = () => {
    const p = { state, toast, tweaks, setTweaks };
    switch (view) {
      case 'dashboard': return <ViewDashboard {...p} />;
      case 'wallet':    return <ViewWallet    {...p} onNavigate={setView} />;
      case 'accounts':  return <ViewAccounts  {...p} tick={tick} />;
      case 'scanpay':   return <ViewScanPay   {...p} />;
      case 'terminal':  return <ViewTerminal  {...p} launchConfig={terminalLaunch} />;
      case 'messages':  return <ViewMessages  {...p} />;
      case 'contacts':  return <ViewContacts  {...p} />;
      case 'providers': return <ViewProviders {...p} />;
      case 'hardware':  return <ViewHardware  {...p} />;
      case 'chains':    return <ViewChains    {...p} />;
      case 'proofs':    return <ViewProofs    {...p} key={verifyTo.n} verifyTo={verifyTo.address} />;
      case 'sync':      return <ViewSync      {...p} onNavigate={setView} />;
      case 'network':   return <ViewNetwork   {...p} />;
      case 'peers':     return <ViewPeers     {...p} />;
      case 'alerts':    return <ViewAlerts    {...p} />;
      case 'logs':      return <ViewLogs      {...p} tick={tick} />;
      case 'settings':  return <ViewSettings  {...p} onSetup={()=>setShowSetup(true)} />;
      default:          return <ViewDashboard {...p} />;
    }
  };

  return (
    <div className={`app ${densityClass}`}>
      <Sidebar active={view} onSelect={setView} state={state}
               collapsed={navCollapsed} onCollapse={toggleNavCollapsed} />
      <div className="main">
        <TestNetworkStrip network={state.network} />
        <Topbar view={view} state={state} paused={paused} onPause={()=>setPaused(p=>!p)} onSelect={setView} tick={tick} />
        <div className="content">{renderView()}</div>
        <StatusBar state={state} />
      </div>
      <ToastContainer toasts={toasts} />
      {typeof McpAcceptModal === 'function' && mcpAccept ? (
        <McpAcceptModal
          request={mcpAccept}
          toast={toast}
          onClose={() => setMcpAccept(null)}
        />
      ) : null}
    </div>
  );
}

// A1 M2: hold-to-confirm window uses the same bundle with #agent-confirm.
if (typeof mountAgentConfirmIfNeeded === 'function' && mountAgentConfirmIfNeeded()) {
  // Confirm-only shell; skip main App.
} else {
  i18nApplyToDocument();
  ReactDOM.createRoot(document.getElementById('root')).render(<App />);
}
