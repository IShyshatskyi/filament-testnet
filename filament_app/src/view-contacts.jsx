// src/view-contacts.jsx — Address book view (AB-3..AB-7, AB-UI-1..5)
// Uses window.filamentContacts.*, the QR sheet and the scan import. The QR sheet is a modal dialog: focus moves to
// Close on open and back to the opener on close. An address works on every shard, so no shard is asked for or shown.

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

function contactPreview(text) {
  const raw = String(text || '').trim();
  if (!/^(hcrn|shisha):/i.test(raw)) return null;
  const q = raw.includes('?') ? raw.slice(raw.indexOf('?') + 1) : '';
  const params = new URLSearchParams(q);
  const addr = String(params.get('addr') || '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(addr)) return null;
  return { name: params.get('name') || '', address: addr, uri: raw };
}

async function readQrText(source) {
  if (typeof BarcodeDetector !== 'function') {
    throw new Error(tr('contact.noReader'));
  }
  const detector = new BarcodeDetector({ formats: ['qr_code'] });
  const codes = await detector.detect(source);
  const text = codes && codes[0] && codes[0].rawValue;
  if (!text) throw new Error(tr('contact.noCode'));
  return text;
}

function ContactImportDialog({ onClose, toast, load }) {
  const [text, setText] = React.useState('');
  const [preview, setPreview] = React.useState(null);
  const [busy, setBusy] = React.useState(false);
  const [note, setNote] = React.useState('');
  const videoRef = React.useRef(null);
  const streamRef = React.useRef(null);

  const stopCamera = () => {
    if (streamRef.current) {
      streamRef.current.getTracks().forEach(t => t.stop());
      streamRef.current = null;
    }
  };
  React.useEffect(() => () => stopCamera(), []);

  const show = (raw) => {
    setText(raw);
    const p = contactPreview(raw);
    setPreview(p);
    setNote(p ? '' : tr('contact.badCard'));
  };

  const useCamera = async () => {
    setNote('');
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
      streamRef.current = stream;
      if (videoRef.current) {
        videoRef.current.srcObject = stream;
        await videoRef.current.play();
      }
      const tick = async () => {
        if (!streamRef.current || !videoRef.current) return;
        try {
          const raw = await readQrText(videoRef.current);
          stopCamera();
          show(raw);
          return;
        } catch (e) {
          if (String(e.message) === tr('contact.noReader')) {
            stopCamera();
            setNote(tr('contact.noReader'));
            return;
          }
        }
        requestAnimationFrame(() => { tick(); });
      };
      tick();
    } catch (e) {
      setNote(tr('contact.scanFailed', { error: trServer(e.message || String(e)) }));
    }
  };

  const usePicture = async (file) => {
    if (!file) return;
    setNote('');
    try {
      const bmp = await createImageBitmap(file);
      show(await readQrText(bmp));
    } catch (e) {
      setNote(tr('contact.scanFailed', { error: trServer(e.message || String(e)) }));
    }
  };

  const save = async () => {
    if (!preview) return;
    setBusy(true);
    try {
      await window.filamentContacts.importContactFromQr(preview.uri);
      toast(tr('contact.imported'), 'ok');
      load();
      onClose();
    } catch (e) {
      toast(tr('contact.importFailed', { error: trServer(e.message) }), 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="qr-sheet" role="dialog" aria-modal="true" aria-label={tr('contact.importTitle')}>
      <div className="qr-sheet-card">
        <h3>{tr('contact.importTitle')}</h3>
        <p className="cnt-hint">{tr('contact.importHelp')} {tr('contact.pastePrompt', { example: tr('contact.cardExample') })}</p>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
          <button type="button" className="toolbtn cnt-focus" onClick={useCamera}>{busy ? tr('contact.scanning') : tr('contact.useCamera')}</button>
          <label className="toolbtn cnt-focus">
            {tr('contact.usePicture')}
            <input type="file" accept="image/*" hidden onChange={e => usePicture(e.target.files && e.target.files[0])} />
          </label>
        </div>
        <video ref={videoRef} muted playsInline style={{ width: '100%', maxHeight: 180, background: '#000', display: streamRef.current ? 'block' : 'none' }} />
        <label className="field-label">{tr('contact.pasteLabel')}</label>
        <textarea className="text-input mono cnt-focus" rows={3} value={text}
          placeholder={tr('contact.cardExample')}
          onChange={e => show(e.target.value)} />
        {note && <div className="cnt-hint" role="status">{note}</div>}
        {preview && (
          <div style={{ marginTop: 10 }}>
            <div className="k-label">{tr('contact.name')}</div>
            <div>{preview.name || '—'}</div>
            <div className="k-label" style={{ marginTop: 6 }}>{tr('contact.address')}</div>
            <div className="mono" style={{ wordBreak: 'break-all' }}>{preview.address}</div>
          </div>
        )}
        <div className="cnt-form-actions">
          <button type="button" className="btn-primary cnt-focus" disabled={!preview || busy} onClick={save}>{tr('contact.saveCard')}</button>
          <button type="button" className="toolbtn cnt-focus" onClick={() => { stopCamera(); onClose(); }}>{tr('common.cancel')}</button>
        </div>
      </div>
    </div>
  );
}

function ViewContacts({ state, toast }) {
  const [contacts,  setContacts]  = React.useState([]);
  const [loading,   setLoading]   = React.useState(true);
  const [showAdd,   setShowAdd]   = React.useState(false);
  const [editId,    setEditId]    = React.useState(null);
  const [search,    setSearch]    = React.useState('');
  const [qrContact, setQrContact] = React.useState(null);
  const [scanOpen,  setScanOpen]  = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const cs = await window.filamentContacts.listContacts();
      setContacts(cs || []);
      window.dispatchEvent(new Event('filament-contacts'));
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
    if (window.filamentMobile?.IS_MOBILE && window.filamentMobile?.scanQrCode) {
      try {
        const result = await window.filamentMobile.scanQrCode();
        const raw = result?.text;
        if (!raw) return;
        const preview = contactPreview(raw);
        if (!preview) {
          toast(tr('contact.badCard'), 'error');
          return;
        }
        await window.filamentContacts.importContactFromQr(preview.uri);
        toast(tr('contact.imported'), 'ok');
        load();
      } catch (e) {
        const msg = e?.message || String(e);
        if (msg !== 'cancelled') toast(tr('contact.scanFailed', { error: trServer(msg) }), 'error');
      }
      return;
    }
    setScanOpen(true);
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
      {scanOpen && (
        <ContactImportDialog onClose={() => setScanOpen(false)} toast={toast} load={load} />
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
                <button type="button" className="toolbtn cnt-focus" onClick={handleScanImport}>
                  {tr('common.scanQr')}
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
