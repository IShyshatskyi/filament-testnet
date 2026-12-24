// src/view-contacts.jsx — Address book view (AB-3..AB-7, AB-UI-1..5)
// Uses window.filamentContacts.*, the QR sheet and the scan import. The QR sheet is a modal dialog: focus moves to
// Close on open and back to the opener on close. Shards are shown 1-indexed and stored 0-indexed.

const BLANK = { name:'', address_hex:'', shard_id:0, notes:'' };

function ContactForm({ initial, onSave, onCancel, title }) {
  const [form, setForm] = React.useState(initial || BLANK);
  const id = React.useId();
  const set = (k, v) => setForm(f => ({ ...f, [k]: v }));

  const handleSubmit = (e) => { e.preventDefault(); onSave(form); };

  return (
    <form onSubmit={handleSubmit} className="contact-form cnt-form">
      <div className="contact-form-head">
        <h3>{title}</h3>
        {onCancel && (
          <button type="button" className="toolbtn ghost cnt-focus" onClick={onCancel} aria-label={tr('contact.closeForm')}>
            <Icon name="close" size={14} />
          </button>
        )}
      </div>

      <label className="field-label" htmlFor={`${id}-name`}>{tr('acct.name')}</label>
      <input id={`${id}-name`} className="text-input cnt-focus" required maxLength={64}
        value={form.name} onChange={e => set('name', e.target.value)} placeholder={tr('contact.namePlaceholder')} />

      <label className="field-label" htmlFor={`${id}-address`}>{tr('contact.address')}</label>
      <input id={`${id}-address`} className="text-input mono cnt-focus" required pattern="[0-9a-fA-F]{64}"
        autoComplete="off" spellCheck={false} aria-describedby={`${id}-address-hint`}
        value={form.address_hex} onChange={e => set('address_hex', e.target.value)}
        placeholder={tr('send.toPlaceholder')} />
      <div id={`${id}-address-hint`} className="cnt-hint">{tr('acct.hexPlaceholder')}</div>

      <label className="field-label" htmlFor={`${id}-shard`}>{tr('wallet.col.shard')}</label>
      <input id={`${id}-shard`} className="text-input cnt-focus" type="number" min={1}
        value={form.shard_id + 1} onChange={e => set('shard_id', Math.max(0, Number(e.target.value) - 1))} />

      <label className="field-label" htmlFor={`${id}-notes`}>{tr('contact.notes')}</label>
      <input id={`${id}-notes`} className="text-input cnt-focus" maxLength={256}
        value={form.notes} onChange={e => set('notes', e.target.value)} />

      <div className="cnt-form-actions">
        <button type="submit" className="btn-primary cnt-focus">{tr('acct.rename.save')}</button>
        {onCancel && (
          <button type="button" className="toolbtn cnt-focus" onClick={onCancel}>{tr('common.cancel')}</button>
        )}
      </div>
    </form>
  );
}

/** AB-UI-4: modal showing contact address card as QR. */
function ContactQrSheet({ contact, onClose }) {
  const [uri, setUri] = React.useState(null);
  const [copied, setCopied] = React.useState(false);
  const id = React.useId();
  const cardRef = React.useRef(null);
  const closeRef = React.useRef(null);

  React.useEffect(() => {
    if (!contact?.id) return;
    window.filamentContacts.exportContactAsQr(contact.id)
      .then(u => setUri(u || null))
      .catch(() => setUri(null));
  }, [contact?.id]);

  React.useEffect(() => {
    if (!contact) return;
    const opener = document.activeElement;
    closeRef.current?.focus();
    return () => {
      if (opener?.isConnected && typeof opener.focus === 'function') opener.focus();
    };
  }, [contact]);

  const onDialogKeyDown = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      onClose();
      return;
    }
    if (e.key !== 'Tab') return;
    const card = cardRef.current;
    if (!card) return;
    const focusable = Array.from(card.querySelectorAll(
      'button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
    )).filter(el => el.getClientRects().length > 0);
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (!first || !last) {
      e.preventDefault();
      card.focus();
      return;
    }
    if (e.shiftKey && (document.activeElement === first || !focusable.includes(document.activeElement))) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && (document.activeElement === last || !focusable.includes(document.activeElement))) {
      e.preventDefault();
      first.focus();
    }
  };

  const copyUri = () => {
    if (!uri) return;
    copyText(uri);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  if (!contact) return null;

  return (
    <div className="contact-qr-overlay cnt-qr-overlay" onClick={onClose} onKeyDown={onDialogKeyDown}>
      <div className="contact-qr-card cnt-qr-card" ref={cardRef} role="dialog" aria-modal="true"
        aria-labelledby={`${id}-name`} tabIndex={-1} onClick={e => e.stopPropagation()}>
        <h3 id={`${id}-name`} className="cnt-qr-name">{contact.name}</h3>
        {uri ? (
          <>
            <div className="cnt-qr-code"><QRCode text={uri} size={196} /></div>
            <div className="mono dim cnt-qr-uri">{uri}</div>
            <button type="button" className="toolbtn primary cnt-qr-button cnt-focus" onClick={copyUri}>
              {copied ? tr('common.copied') : tr('contact.copyUri')}
            </button>
          </>
        ) : (
          <div className="dim" role="status">{tr('contact.loadingQr')}</div>
        )}
        <span className="cnt-sr-only" role="status">{copied ? tr('common.copied') : ''}</span>
        <button type="button" ref={closeRef} className="toolbtn cnt-qr-button cnt-focus" onClick={onClose}>
          {tr('common.close')}
        </button>
      </div>
    </div>
  );
}

async function scanAndImportContact(toast, load) {
  let uri;
  try {
    if (window.filamentMobile?.IS_MOBILE && window.filamentMobile?.scanQrCode) {
      const result = await window.filamentMobile.scanQrCode();
      uri = result?.text;
    } else {
      uri = window.prompt(tr('contact.pastePrompt', { example: 'shisha:?addr=…&name=…' }));
    }
  } catch (e) {
    const msg = e?.message || String(e);
    if (msg !== 'cancelled') toast(tr('contact.scanFailed', { error: trServer(msg) }), 'error');
    return;
  }
  if (!uri || !String(uri).trim()) return;
  try {
    await window.filamentContacts.importContactFromQr(String(uri).trim());
    toast(tr('contact.imported'), 'ok');
    load();
  } catch (e) {
    toast(tr('contact.importFailed', { error: trServer(e.message) }), 'error');
  }
}

function ViewContacts({ state, toast }) {
  const [contacts,  setContacts]  = React.useState([]);
  const [loading,   setLoading]   = React.useState(true);
  const [showAdd,   setShowAdd]   = React.useState(false);
  const [editId,    setEditId]    = React.useState(null);
  const [search,    setSearch]    = React.useState('');
  const [qrContact, setQrContact] = React.useState(null);
  const [scanBusy,  setScanBusy]  = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const cs = await window.filamentContacts.listContacts();
      setContacts(cs || []);
    } catch (e) {
      toast(tr('contact.loadFailed', { error: trServer(e.message) }), 'error');
    } finally {
      setLoading(false);
    }
  }, [toast]);

  React.useEffect(() => { load(); }, [load]);

  const handleAdd = async (form) => {
    try {
      await window.filamentContacts.addContact(form);
      toast(tr('contact.added'), 'ok');
      setShowAdd(false);
      load();
    } catch (e) {
      toast(tr('contact.addFailed', { error: trServer(e.message) }), 'error');
    }
  };

  const handleUpdate = async (form) => {
    try {
      await window.filamentContacts.updateContact({ id: editId, ...form });
      toast(tr('contact.updated'), 'ok');
      setEditId(null);
      load();
    } catch (e) {
      toast(tr('contact.updateFailed', { error: trServer(e.message) }), 'error');
    }
  };

  const handleDelete = async (id, name) => {
    if (!confirm(tr('contact.confirmDelete', { name }))) return;
    try {
      await window.filamentContacts.deleteContact(id);
      toast(tr('contact.deleted'), 'ok');
      load();
    } catch (e) {
      toast(tr('contact.deleteFailed', { error: trServer(e.message) }), 'error');
    }
  };

  const handleScanImport = async () => {
    setScanBusy(true);
    await scanAndImportContact(toast, load);
    setScanBusy(false);
  };

  const filtered = contacts.filter(c =>
    !search ||
    c.name.toLowerCase().includes(search.toLowerCase()) ||
    c.address_hex.toLowerCase().includes(search.toLowerCase())
  );

  const editing = editId ? contacts.find(c => c.id === editId) : null;
  const formOpen = showAdd || !!editId;

  return (
    <div className="stack cnt-view">
      {qrContact && (
        <ContactQrSheet contact={qrContact} onClose={() => setQrContact(null)} />
      )}

      {showAdd && (
        <ContactForm title={tr('contact.new')} onSave={handleAdd} onCancel={() => setShowAdd(false)} />
      )}

      {editing && (
        <ContactForm title={tr('contact.edit')} initial={editing}
          onSave={handleUpdate} onCancel={() => setEditId(null)} />
      )}

      <Card
        title={tr('contact.title')}
        right={
          <>
            <Pill kind="acc">{tr('contact.saved', { n: contacts.length })}</Pill>
            {!formOpen && (
              <>
                <button type="button" className="toolbtn cnt-focus" onClick={handleScanImport} disabled={scanBusy}>
                  {scanBusy ? tr('contact.scanning') : tr('common.scanQr')}
                </button>
                <button type="button" className="btn-primary cnt-focus" onClick={() => { setEditId(null); setShowAdd(true); }}>
                  <Icon name="plus" size={12} />
                  {tr('contact.add')}
                </button>
              </>
            )}
          </>
        }
      >
        <div className="cnt-list-stack">
          <div className="search-field cnt-search">
            <span aria-hidden="true" className="cnt-search-icon"><Icon name="search" size={12} /></span>
            <input type="search" aria-label={tr('contact.searchLabel')} className="cnt-focus"
              placeholder={tr('contact.search')}
              value={search}
              onChange={e => setSearch(e.target.value)}
            />
          </div>
          <span className="cnt-sr-only" role="status" aria-live="polite" aria-atomic="true">
            {!loading && trn('contact.found', filtered.length)}
          </span>

          {loading ? (
            <div className="empty-state cnt-loading" role="status">{tr('common.loading')}</div>
          ) : filtered.length === 0 ? (
            <div className="empty-state" role="status">
              {contacts.length === 0 ? tr('contact.none') : tr('contact.noMatch')}
            </div>
          ) : (
            <div className="cnt-rows">
              {filtered.map(c => (
                <div key={c.id} className="contact-row cnt-row">
                  <div className="row-head cnt-row-head">
                    <div className="cnt-row-identity">
                      <strong className="cnt-row-name" dir="auto">{c.name}</strong>
                      <Pill>{shardLabel(c.shard_id ?? 0)}</Pill>
                    </div>
                    <div className="cnt-row-actions">
                      <button type="button" className="toolbtn cnt-focus" aria-label={tr('contact.showQr', { name: c.name })} onClick={() => setQrContact(c)}>{tr('contact.qr')}</button>
                      <button type="button" className="toolbtn cnt-focus" aria-label={tr('contact.editName', { name: c.name })}
                              onClick={() => { setShowAdd(false); setEditId(c.id); }}>{tr('contact.editShort')}</button>
                      <button type="button" className="toolbtn danger cnt-focus"
                              onClick={() => handleDelete(c.id, c.name)}
                              aria-label={tr('contact.deleteName', { name: c.name })}>
                        <Icon name="close" size={12} />
                      </button>
                    </div>
                  </div>
                  <div className="addr cnt-address">{c.address_hex}</div>
                  {c.notes && <div className="notes cnt-notes" dir="auto">{c.notes}</div>}
                </div>
              ))}
            </div>
          )}
        </div>
      </Card>
    </div>
  );
}
