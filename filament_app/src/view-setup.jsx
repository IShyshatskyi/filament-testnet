// src/view-setup.jsx — First-run setup wizard
// Four steps; onDone(cfg) receives the result.

// Descriptions: setup.network.<id> in src/locales.
const NETWORKS = [
  { id: 'testnet1', label: 'Testnet 1', flag: 'test' },
  { id: 'testnet2', label: 'Testnet 2', flag: 'test' },
  { id: 'testnet3', label: 'Testnet 3', flag: 'test' },
  { id: 'mainnet',  label: 'Mainnet',   flag: 'live' },
  { id: 'devnet',   label: 'Devnet',    flag: null },
];

const STEPS = ['welcome', 'network', 'peer', 'done'];   // names: setup.name.<step>
const stepEyebrow = i => tr('setup.eyebrow', { n: i + 1, name: tr(`setup.name.${STEPS[i]}`) });

function ViewSetup({ onDone }) {
  const [step,     setStep]     = React.useState(0);   // 0 welcome  1 network  2 peer  3 done
  const [network,  setNetwork]  = React.useState('testnet1');
  const [peer,     setPeer]     = React.useState('');
  const [peerErr,  setPeerErr]  = React.useState('');
  const [spinning, setSpinning] = React.useState(false);

  const goNext = () => {
    if (step === 2 && peer && !peer.startsWith('http')) {
      setPeerErr(tr('setup.endpointError'));
      return;
    }
    setPeerErr('');
    if (step < 3) setStep(s => s + 1);
  };

  const handleFinish = async () => {
    setSpinning(true);
    // The whole config is replaced on save, so change the two answers in the current one. Without a
    // backend (sample data) there is none, and nothing is written.
    const current = await fetchConfig();
    if (current) await postConfig({ ...current, network, keystone_endpoint: peer || current.keystone_endpoint });
    setSpinning(false);
    onDone({ network, peer });
  };

  return (
    <div className="wiz-screen">
      <div className="aura-bg" />

      <div className="wiz-frame">
        {/* Brand + step counter */}
        <div style={{ display:'flex', alignItems:'center', justifyContent:'space-between', gap:12 }}>
          <div style={{ display:'flex', alignItems:'center', gap:10 }}>
            <BrandGlyph />
            <div>
              <div className="wordmark" style={{ fontSize:14 }}>Filament {step > 0 && <TestNetworkBadge network={network} />}</div>
              <div className="wordmark-sub">{tr('setup.lightClient')}</div>
            </div>
          </div>
          <div style={{ display:'flex', alignItems:'center', gap:10, color:'var(--fg-5)', fontFamily:'var(--font-mono)', fontSize:11 }}>
            <span style={{ textTransform:'uppercase' }}>{tr('setup.step', { n: step + 1, total: STEPS.length })}</span>
            <span style={{ color:'var(--fg-3)' }}>· {tr(`setup.name.${STEPS[step]}`)}</span>
            <LanguageSelect />
            <ThemeToggle />
          </div>
        </div>

        {/* Progress segments */}
        <div className="wiz-progress" aria-label={tr('setup.progress')}>
          {STEPS.map((_, i) => (
            <div key={i} className={`seg ${i < step ? 'done' : i === step ? 'active' : ''}`} />
          ))}
        </div>

        {/* Card */}
        <div className="wiz-card">
          {step === 0 && <StepWelcome />}
          {step === 1 && <StepNetwork network={network} onPick={setNetwork} />}
          {step === 2 && <StepPeer peer={peer} onPeer={setPeer} peerErr={peerErr} setPeerErr={setPeerErr} />}
          {step === 3 && <StepDone network={network} peer={peer} />}

          <div className="wiz-foot">
            <button className="wiz-btn link" onClick={()=>setStep(s => Math.max(0, s - 1))} disabled={step === 0}>
              {tr('setup.back')}
            </button>

            {step < 3 ? (
              <button className="wiz-btn primary" onClick={goNext}>
                {step === 0 ? tr('setup.start') : step === 2 ? tr('setup.review') : tr('setup.continue')}
                <Icon name="arrow-right" size={13} />
              </button>
            ) : (
              <button className="wiz-btn primary" onClick={handleFinish} disabled={spinning}>
                {spinning ? tr('setup.starting') : tr('setup.finish')}
                <Icon name="arrow-right" size={13} />
              </button>
            )}
          </div>
        </div>

        <div className="wiz-caption">
          {tr('setup.caption')}
        </div>
      </div>
    </div>
  );
}

function BrandGlyph() {
  return (
    <div className="brand-mark" aria-hidden="true">
      <svg width="14" height="14" viewBox="0 0 16 16" fill="none">
        <path d="M8 1v14M3 5.5l5-3 5 3M3 10.5l5-3 5 3" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    </div>
  );
}

// ── Step 0: Welcome ──────────────────────────────────────────────────────

function StepWelcome() {
  return (
    <div>
      <span className="wiz-eyebrow">{tr('setup.name.welcome')}</span>
      <h1 className="wiz-title">{tr('setup.welcome.title')}</h1>
      <p className="wiz-lede">
        {trRich('setup.welcome.lede', {}, { b: c => <strong style={{ color:'var(--fg-1)', fontWeight:600 }}>{c}</strong> })}
      </p>

      <div className="trust-panel">
        <div className="trust-row">
          <div className="label"><span>{tr('setup.welcome.spv')}</span><span dir="ltr">12 MB</span></div>
          <div className="bar"><span style={{ width:'100%' }} /></div>
        </div>
        <div className="trust-row hi">
          <div className="label"><span>{tr('setup.welcome.mmr')}</span><span dir="ltr">173 KB</span></div>
          <div className="bar"><span style={{ width:'2%' }} /></div>
        </div>
        <p className="trust-caption">
          {trRich('setup.welcome.smaller', {}, { b: c => <strong style={{ color:'var(--accent)' }}>{c}</strong> })}
        </p>
      </div>

      <div style={{ display:'flex', gap:20, marginTop:20, color:'var(--fg-4)', fontSize:11.5, flexWrap:'wrap' }}>
        <span style={{ display:'flex', alignItems:'center', gap:6 }}><Icon name="shield" size={13} /> {tr('setup.welcome.trustless')}</span>
        <span style={{ display:'flex', alignItems:'center', gap:6 }}><Icon name="sync" size={13} /> {tr('setup.welcome.fastSync')}</span>
        <span style={{ display:'flex', alignItems:'center', gap:6 }}><Icon name="lock" size={13} /> {tr('setup.welcome.localFirst')}</span>
      </div>
    </div>
  );
}

// ── Step 1: Network ──────────────────────────────────────────────────────

function StepNetwork({ network, onPick }) {
  return (
    <div>
      <span className="wiz-eyebrow">{stepEyebrow(1)}</span>
      <h1 className="wiz-title">{tr('setup.network.title')}</h1>
      <p className="wiz-lede">
        {tr('setup.network.lede')}
      </p>

      <div className="net-list">
        {NETWORKS.map(n => (
          <div
            key={n.id}
            className={`net-opt ${network === n.id ? 'active' : ''}`}
            onClick={()=>onPick(n.id)}
            role="radio"
            aria-checked={network === n.id}
            tabIndex={0}
            onKeyDown={e => { if (e.key === ' ' || e.key === 'Enter') { e.preventDefault(); onPick(n.id); } }}
          >
            <div className="net-radio" />
            <div className="net-opt-body">
              <div className="net-opt-title">{n.label}</div>
              <div className="net-opt-desc">{tr(`setup.network.${n.id}`)}</div>
            </div>
            {n.flag && <span className={`flag ${n.flag}`}>{tr(`setup.network.${n.flag}`)}</span>}
          </div>
        ))}
      </div>
    </div>
  );
}

// ── Step 2: Peer ─────────────────────────────────────────────────────────

function StepPeer({ peer, onPeer, peerErr, setPeerErr }) {
  return (
    <div>
      <span className="wiz-eyebrow">{stepEyebrow(2)}</span>
      <h1 className="wiz-title">{tr('setup.peer.title')}</h1>
      <p className="wiz-lede">
        {tr('setup.peer.lede')}
      </p>

      <div className="field">
        <label>{tr('setup.peer.label')}</label>
        <input
          type="text"
          value={peer}
          onChange={e => { onPeer(e.target.value); setPeerErr(''); }}
          placeholder="http://127.0.0.1:7379"
          style={peerErr ? { borderColor:'var(--bad)' } : undefined}
        />
        {peerErr ? (
          <div className="hint" style={{ color:'var(--bad)' }}>{peerErr}</div>
        ) : (
          <div className="hint">{tr('setup.peer.hint')}</div>
        )}
      </div>

      <div className="wiz-tip">
        {trRich('setup.peer.tip')}
      </div>
    </div>
  );
}

// ── Step 3: Done ─────────────────────────────────────────────────────────

function StepDone({ network, peer }) {
  return (
    <div style={{ textAlign:'center' }}>
      <div className="done-check">
        <Icon name="check" size={30} />
      </div>
      <h1 className="wiz-title" style={{ textAlign:'center' }}>{tr('setup.done.title')}</h1>
      <p className="wiz-lede" style={{ textAlign:'center', maxWidth:420, margin:'0 auto 24px' }}>
        {trRich('setup.done.lede', { network }, { b: c => <strong style={{ color:'var(--fg-1)' }}>{c}</strong> })}
      </p>

      <div className="summary-list" style={{ textAlign:'start' }}>
        <div className="summary-row"><span className="k">{tr('setup.name.network')}</span><span className="v">{network}</span></div>
        <div className="summary-row"><span className="k">Keystone</span><span className="v mono">{peer || tr('setup.done.noPeer')}</span></div>
        <div className="summary-row"><span className="k">{tr('setup.done.protocol')}</span><span className="v mono">{tr('setup.done.protocolValue', { n: 256 })}</span></div>
        <div className="summary-row"><span className="k">{tr('setup.done.port')}</span><span className="v mono">7380</span></div>
      </div>
    </div>
  );
}
