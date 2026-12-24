// sent-tx-logic.js — pure rules for the sent-transaction list and the "stuck transaction" drawer
// (also unit-tested: tests/sent_tx_logic.test.mjs). The node decides what is stuck, what may be
// done and what a replacement changes; nothing here signs or builds a transaction.

// Texts: sent.stage.*, sent.reason.* and sent.error.* in src/locales (tr / trn from i18n.js).
const SENT_STAGE_KIND = {
  included: 'ok', pending: 'acc', stuck: 'warn', replaced: '', conflicted: 'bad', dropped: 'bad', unknown: '', unchecked: '',
};
function sentStage(stage) {
  const known = Object.hasOwn(SENT_STAGE_KIND, stage) ? stage : 'unknown';
  return { label: tr(`sent.stage.${known}`), kind: SENT_STAGE_KIND[known] };
}

function sentAge(secs) {
  if (secs === undefined || secs === null || !Number.isFinite(secs)) return tr('common.notAvailable');
  const s = Math.max(0, Math.floor(secs));
  if (s < 60) return trn('sent.age.seconds', s);
  if (s < 3600) return trn('sent.age.minutes', Math.floor(s / 60));
  if (s < 86400) return trn('sent.age.hours', Math.floor(s / 3600));
  return trn('sent.age.days', Math.floor(s / 86400));
}

function sentReasonText(reason, ageSecs) {
  if (reason === 'pending_too_long') return tr('sent.reason.pending_too_long', { age: sentAge(ageSecs) });
  if (['indexer_says_dropped', 'indexer_says_unknown_after_accept', 'at_risk', 'no_accepting_keystone'].includes(reason)) return tr(`sent.reason.${reason}`);
  return String(reason);
}

// `serverText` is what the node said; used for codes this screen has no sentence for.
function sentErrorText(code, serverText, minFee) {
  if (code === 'fee_too_low') return minFee != null ? tr('sent.error.fee_min', { min: minFee }) : tr('sent.error.fee_too_low');
  if (code === 'replaced') return tr('sent.error.already_replaced');
  if (code === 'all_failed') return tr('sent.reason.no_accepting_keystone');
  if (['change_too_small', 'already_included', 'conflicted', 'already_replaced', 'shard_tip_unverified', 'keystone_url_invalid'].includes(code)) return tr(`sent.error.${code}`);
  return serverText || tr('sent.error.failed');
}

// `http(s)://host[:port]`, lower-case host, no path or trailing slash; null when it is not that.
function normalizeNodeUrl(raw) {
  const m = String(raw || '').trim().match(/^(https?):\/\/([^/?#\s@]+)\/*$/i);
  return m ? `${m[1].toLowerCase()}://${m[2].toLowerCase()}` : null;
}

// Same bytes again: every node may be asked.
function defaultRebroadcastNodes(nodes) { return (nodes || []).map(n => n.url); }

// A node that accepted the original keeps its first spend and refuses a replacement, so those start
// unchecked; once the original was dropped, any node will take it.
function defaultReplaceNodes(nodes, reasons) {
  const dropped = (reasons || []).includes('indexer_says_dropped');
  return (nodes || []).filter(n => dropped || !(n.submitted && n.ok)).map(n => n.url);
}

// A replacement is only offered after the node previewed this exact fee and confirmed the payees.
function canReplaceNow({ preview, fee, selected }) {
  return !!preview && preview.new_fee_atoms === fee && preview.payees_unchanged === true && selected.length > 0;
}
