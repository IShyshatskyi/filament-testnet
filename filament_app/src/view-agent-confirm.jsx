// src/view-agent-confirm.jsx — A1 M2 hold-to-confirm window (label agent-confirm)

// Amounts come from the backend as "1.5 coins (150000000 atoms)" or "5000 atoms"; only the words are translated.
function agentValueText(value) {
  const text = String(value ?? '');
  const coins = text.match(/^([\d.]+) coins \((\d+) atoms\)$/);
  if (coins) return tr('agent.coins', { coins: coins[1], atoms: coins[2] });
  const atoms = text.match(/^(\d+) atoms$/);
  return atoms ? tr('agent.atoms', { atoms: atoms[1] }) : text;
}

function AgentConfirmApp() {
  const [prompt, setPrompt] = React.useState(null);
  const [err, setErr] = React.useState('');
  const [enabledAt, setEnabledAt] = React.useState(0);
  const [holding, setHolding] = React.useState(false);
  const [holdProgress, setHoldProgress] = React.useState(0);
  const holdTimer = React.useRef(null);
  const holdStarted = React.useRef(0);

  const nonce = React.useMemo(() => {
    const m = (location.hash || '').match(/nonce=([^&]+)/);
    return m ? decodeURIComponent(m[1]) : '';
  }, []);

  React.useEffect(() => {
    let unlisten = () => {};
    (async () => {
      try {
        if (window.__TAURI__?.event?.listen) {
          unlisten = await window.__TAURI__.event.listen('agent-confirm-prompt', (ev) => {
            applyPrompt(ev.payload);
          });
        }
        if (nonce && window.__TAURI__?.core?.invoke) {
          const p = await window.__TAURI__.core.invoke('agent_confirm_get_prompt', { nonce });
          applyPrompt(p);
        }
      } catch (e) {
        setErr(String(e));
      }
    })();
    return () => { try { unlisten(); } catch (_) {} };
  }, [nonce]);

  function applyPrompt(p) {
    if (!p) return;
    setPrompt(p);
    setEnabledAt(Date.now() + (p.enable_delay_secs || 5) * 1000);
    setErr('');
  }

  const [, tick] = React.useState(0);
  React.useEffect(() => {
    if (!prompt || Date.now() >= enabledAt) return;
    const id = setInterval(() => tick((n) => n + 1), 200);
    return () => clearInterval(id);
  }, [prompt, enabledAt]);

  const enabled = prompt && Date.now() >= enabledAt;
  const secsLeft = prompt ? Math.max(0, Math.ceil((enabledAt - Date.now()) / 1000)) : 0;
  const holdSecs = (prompt && prompt.hold_secs) || 2;

  async function resolve(confirmed) {
    setErr('');
    try {
      await window.__TAURI__.core.invoke('agent_confirm_resolve', { nonce, confirmed });
    } catch (e) {
      setErr(String(e));
    }
  }

  function onHoldStart(e) {
    e.preventDefault();
    if (!enabled) return;
    setHolding(true);
    holdStarted.current = Date.now();
    setHoldProgress(0);
    holdTimer.current = setInterval(() => {
      const elapsed = (Date.now() - holdStarted.current) / 1000;
      const frac = Math.min(1, elapsed / holdSecs);
      setHoldProgress(frac);
      if (frac >= 1) {
        clearInterval(holdTimer.current);
        holdTimer.current = null;
        resolve(true);
      }
    }, 50);
  }

  function onHoldEnd() {
    if (holdTimer.current) {
      clearInterval(holdTimer.current);
      holdTimer.current = null;
    }
    setHolding(false);
    setHoldProgress(0);
  }

  if (!prompt) {
    return (
      <div className="agent-confirm">
        <p className="muted">{tr('agent.waiting')}</p>
        {err ? <p className="err"><span dir="auto">{trServer(err)}</span></p> : null}
      </div>
    );
  }

  return (
    <div className="agent-confirm">
      <h1>{trServer(prompt.title)}</h1>
      <p className="caller">{trRich('agent.requestedBy', { name: prompt.caller_label, level: prompt.level })}</p>
      {prompt.disclaimer_reminder ? (
        <p className="reminder">{trServer(prompt.disclaimer_reminder)}</p>
      ) : null}
      <dl className="rows">
        {(prompt.rows || []).map((r, i) => (
          <React.Fragment key={i}>
            <dt><span dir="auto">{trServer(r.label)}</span></dt>
            <dd><span dir="auto">{agentValueText(r.value)}</span></dd>
          </React.Fragment>
        ))}
      </dl>
      {err ? <p className="err"><span dir="auto">{trServer(err)}</span></p> : null}
      <div className="actions">
        <button type="button" className="btn ghost" onClick={() => resolve(false)}>{tr('common.cancel')}</button>
        <button
          type="button"
          className={`btn hold${enabled ? '' : ' disabled'}`}
          disabled={!enabled}
          onMouseDown={onHoldStart}
          onMouseUp={onHoldEnd}
          onMouseLeave={onHoldEnd}
          onTouchStart={onHoldStart}
          onTouchEnd={onHoldEnd}
        >
          {!enabled
            ? tr('agent.wait', { n: secsLeft })
            : holding
              ? tr('agent.holding', { percent: Math.round(holdProgress * 100) })
              : tr('agent.hold', { n: holdSecs })}
        </button>
      </div>
    </div>
  );
}

function mountAgentConfirmIfNeeded() {
  if (!(location.hash || '').includes('agent-confirm')) return false;
  i18nApplyToDocument();
  const root = document.getElementById('root') || document.body;
  const host = document.createElement('div');
  host.id = 'agent-confirm-root';
  root.innerHTML = '';
  root.appendChild(host);
  ReactDOM.createRoot(host).render(<AgentConfirmApp />);
  return true;
}
