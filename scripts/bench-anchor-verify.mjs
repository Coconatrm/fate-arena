#!/usr/bin/env node
// scripts/bench-anchor-verify.mjs - check a prospective-benchmark day file against its on-chain anchor
// (docs/332). Written for an OUTSIDER: it needs only the public release file (or the private day file),
// the publisher's anchor key, and any public Solana RPC URL. Node builtins only - no `npm install`.
//
// Usage:
//   node scripts/bench-anchor-verify.mjs <day-file> --rpc <url> --signer <publisher pubkey>
//        [--sig <signature>[,<signature>...]] [--sigs-file anchors.txt] [--day YYYY-MM-DD]
//        [--window-days 8] [--max-delay-hours 48]
//   node scripts/bench-anchor-verify.mjs --models [<model stream day file> ...] [--dir <online dir>] --day YYYY-MM-DD
//        --rpc <url> --signer <publisher pubkey>     (scripts/lib/model-stream-anchor-verify.mjs)
//
// 🔴 THE TRUST BASE IS THE SIGNER, NOT THE LIST (review B2, 2026-10-09). A list of signatures is
// whatever the publisher chose to hand over; judging "the earliest anchor" among it would let an
// undisclosed earlier anchor of honest content be hidden while a later anchor of edited content is
// listed. So with --signer the verifier ENUMERATES the signer's own transactions over the day's window
// (getSignaturesForAddress, paginated) - from the day's start (an anchor before the day ended is
// itself a defect and must be seen) to day end + --window-days - collects EVERY memo of ours (current
// prefix risk-agent-bench or the LEGACY solynx-bench, scripts/lib/bench-anchor-core.mjs MEMO_PREFIXES) for
// that day signed by that key, and judges by the EARLIEST one on chain, whatever the list says. A listed
// signature that is not signed by the key is a MISMATCH. Without --signer there is no trust base: the
// listed anchors are checked and the verdict is "PARTIAL" (exit 2), never MATCH.
//
// TWO KINDS, ONE RULE (docs/338 §7 A0, owner decisions 2026-10-11 Q1 and 2026-11-03 R2). A day can
// carry a RUN anchor (`risk-agent-bench-run`, sent minutes after the logger run, while the day is still
// open) and a DAY anchor (sent after the day closed). Both commit the same digests of the same day
// file, so both are collected as commitments for the day and the EARLIEST decides, exactly as before;
// each output line names its kind. The one rule that differs: a DAY anchor before the day ended is a
// defect (it cannot commit the whole day), a RUN anchor is before the day ended by design - for it
// the defect is an anchor before the day BEGAN. On MATCH the verifier also says, per horizon (24 h,
// 7 d), how many decisions the earliest commitment precedes the outcome of (core
// anchorPrecedesOutcome: strictly before decided_at + horizon; a decided_at later than the
// commitment is "not established", never "precedes").
//
// What is compared: the digest of the file recomputed with the SAME rules the anchor used
// (scripts/lib/bench-anchor-core.mjs).
//   pub - always checked: the public projection of the rows, order- and serialisation-free.
//   raw - checked only when the file is the PRIVATE day file; a public release cannot reproduce it.
//
// --sigs-file: the docs/332 index format, one `YYYY-MM-DD <signature>` per line (a bare `<signature>`
// line is accepted too); `#` starts a comment; dated lines of OTHER days are ignored.
//
// Exit: 0 MATCH · 1 MISMATCH · 2 cannot verify / partial (no signer, no anchor, missing block time,
// transaction missing, bad input).
//
// Base-port: yes - benchmark anchoring is chain-agnostic in method (memo per chain).

import fs from 'fs'
import path from 'path'
import { fileURLToPath } from 'url'
import {
  // MEMO_PREFIXES (the day prefixes) is imported for tests/locks/bench-anchor-verify.mutations.json,
  // whose "collects only the legacy prefix" mutation names it in namesDay; the code itself reads MEMO_PREFIXES_ALL.
  MEMO_PROGRAM_ID, MEMO_PROGRAM_ID_V1, ANCHOR_VERSION, MEMO_PREFIXES, MEMO_PREFIXES_ALL, OUTCOME_HORIZONS_MS,
  digestDay, parseMemo, hasOurPrefix, base58Decode, dayFromFileName, dayEndMs, isValidDay, precedenceSummary,
} from './lib/bench-anchor-core.mjs'
import { readJsonlBuffer } from '../jsonl-fs.mjs'

export const DEFAULT_WINDOW_DAYS = 8
const PAGE_LIMIT = 1000
const MAX_PAGES = 200

function _parseArgs(argv) {
  const a = { file: null, rpc: null, sigs: [], sigsFile: null, day: null, signer: null, maxDelayH: 48, windowDays: DEFAULT_WINDOW_DAYS }
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i]
    if (k === '--rpc') a.rpc = argv[++i]
    else if (k === '--sig') { for (const s of String(argv[++i] || '').split(',').map(x => x.trim()).filter(Boolean)) a.sigs.push(s) }
    else if (k === '--sigs-file') a.sigsFile = argv[++i]
    else if (k === '--day') a.day = argv[++i]
    else if (k === '--signer') a.signer = argv[++i]
    else if (k === '--max-delay-hours') a.maxDelayH = Number(argv[++i])
    else if (k === '--window-days') a.windowDays = Number(argv[++i])
    else if (k.startsWith('--')) throw new Error('unknown argument: ' + k)
    else if (!a.file) a.file = k
    else throw new Error('one file per run: ' + k)
  }
  if (!Number.isFinite(a.maxDelayH) || a.maxDelayH < 0) throw new Error('--max-delay-hours must be a non-negative number')
  if (!Number.isFinite(a.windowDays) || a.windowDays <= 0) throw new Error('--window-days must be a positive number')
  return a
}

/**
 * Signatures for `day` from an index file in the docs/332 format: `YYYY-MM-DD <signature>` lines (only
 * the ones of `day` are taken) or bare `<signature>` lines; `#` comments and blank lines skipped.
 */
export function parseSigsFile(text, day) {
  const out = []
  for (const rawLine of String(text).split(/\r?\n/)) {
    const line = rawLine.replace(/#.*/, '').trim()
    if (!line) continue
    const t = line.split(/\s+/)
    if (t.length === 1) { out.push(t[0]); continue }
    if (t.length === 2 && /^\d{4}-\d{2}-\d{2}$/.test(t[0])) { if (t[0] === day) out.push(t[1]); continue }
    throw new Error('unreadable index line: ' + line.slice(0, 80))
  }
  return out
}

/**
 * Does a memo CLAIM to be our commitment for `day` (whether or not it parses)? Every prefix in
 * MEMO_PREFIXES counts - the current one and the LEGACY one of the anchors sent before 2026-10-11 - so
 * a day anchored under both is collected under both. A current-prefix memo with a wrong `id=` claims
 * the day but does not parse: it is surfaced as an unparseable commitment, never dropped.
 */
export function namesDay(text, day) {
  const t = String(text || '').trim().split(/\s+/)
  return hasOurPrefix(text) && t.includes(day)
}

/** Memo strings of a getTransaction(`json` encoding) result, with the transaction's signers. */
export function memosOfTransaction(tx) {
  const msg = tx && tx.transaction && tx.transaction.message
  if (!msg) return { memos: [], signers: [] }
  const keys = [...(msg.accountKeys || [])]
  const la = tx.meta && tx.meta.loadedAddresses
  if (la) { for (const k of (la.writable || [])) keys.push(k); for (const k of (la.readonly || [])) keys.push(k) }
  const nSig = (msg.header && msg.header.numRequiredSignatures) || 0
  const signers = keys.slice(0, nSig)
  const memos = []
  for (const ix of (msg.instructions || [])) {
    const pid = keys[ix.programIdIndex]
    if (pid !== MEMO_PROGRAM_ID && pid !== MEMO_PROGRAM_ID_V1) continue
    try { memos.push(base58Decode(ix.data || '').toString('utf8')) } catch (_) {}
  }
  return { memos, signers }
}

async function _rpc(fetchImpl, rpc, method, params) {
  const r = await fetchImpl(rpc, { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) })
  if (!r.ok) throw new Error(method + ': HTTP ' + r.status)
  const j = await r.json()
  if (j.error) throw new Error(method + ': ' + (j.error.message || JSON.stringify(j.error)))
  return j.result
}
const _getTransaction = (f, rpc, sig) => _rpc(f, rpc, 'getTransaction', [sig, { encoding: 'json', commitment: 'finalized', maxSupportedTransactionVersion: 1 }])

/**
 * Every signature of `address` with blockTime inside [fromSec, toSec], newest first, paginated with
 * `before`. Stops at the first entry older than the window. Throws when the history is deeper than
 * MAX_PAGES pages, or an entry has no block time - an incomplete enumeration is never a verdict.
 */
export async function signaturesInWindow(fetchImpl, rpc, address, fromSec, toSec, { maxPages = MAX_PAGES } = {}) {
  const out = []
  let before
  for (let page = 0; page < maxPages; page++) {
    const opts = { limit: PAGE_LIMIT, commitment: 'finalized' }
    if (before) opts.before = before
    const res = await _rpc(fetchImpl, rpc, 'getSignaturesForAddress', [address, opts])
    if (!Array.isArray(res) || !res.length) return out
    for (const e of res) {
      if (e.blockTime == null) throw new Error('signature ' + e.signature + ' of the signer has no block time - the window cannot be bounded')
      if (e.blockTime < fromSec) return out
      if (e.blockTime <= toSec) out.push(e)
    }
    if (res.length < PAGE_LIMIT) return out
    before = res[res.length - 1].signature
  }
  throw new Error('signer history deeper than ' + maxPages + ' pages - enumeration incomplete')
}

/** Compare one anchor memo against the file digest. Returns the list of mismatch reasons (empty = match). */
export function compareAnchor({ memo, dg, day, isPrivate, blockTime, txErr }) {
  const reasons = []
  if (txErr) reasons.push('the anchor transaction FAILED on chain (' + JSON.stringify(txErr) + ') - it anchors nothing')
  if (memo.day !== day) reasons.push('memo day ' + memo.day + ' != file day ' + day)
  if (memo.pub_sha256 !== dg.pub_sha256) reasons.push('pub digest differs: anchored ' + memo.pub_sha256 + ', file ' + dg.pub_sha256)
  if (memo.rows !== dg.rows) reasons.push('row count differs: anchored n=' + memo.rows + ', file ' + dg.rows)
  if (isPrivate && memo.raw_sha256 !== dg.raw_sha256) {
    reasons.push('raw digest differs: anchored ' + memo.raw_sha256 + ', file ' + dg.raw_sha256
      + (memo.pub_sha256 === dg.pub_sha256 ? ' (the decisions match - bytes changed by re-serialisation, line endings or a dropped fragment, not by an edit of a decision)' : ''))
  }
  if (memo.kind === 'run') {
    // A run anchor commits the day file as it stood after one run - before the day ended by design.
    if (blockTime != null && blockTime * 1000 < dayEndMs(day) - 86400000) reasons.push('run anchor at ' + new Date(blockTime * 1000).toISOString() + ', BEFORE the day began - it cannot commit decisions of that day')
  } else if (blockTime != null && blockTime * 1000 < dayEndMs(day)) reasons.push('anchored at ' + new Date(blockTime * 1000).toISOString() + ', BEFORE the day ended - it cannot commit the whole day')
  return reasons
}

/** How an output line names a commitment's kind. */
export function kindLabel(memo) { return memo && memo.kind === 'run' ? '[run ' + memo.run + ']' : '[day]' }

export async function run(argv, deps = {}) {
  const log = deps.log || ((s) => console.log(s))
  const err = deps.err || ((s) => console.error(s))
  const fetchImpl = deps.fetch || ((...x) => globalThis.fetch(...x))
  // --models: the risk-model shadow day files against their `risk-agent-models` anchor (owner decision 2026-11-26),
  // judged by the same signer-enumeration and earliest-commitment rules, with this file's chain helpers injected.
  // LAZY on purpose: this file is also shipped in the public benchmark release as a self-contained verifier
  // (scripts/bench-public-build.mjs), which does not carry the model modules - Zeus is sealed, the model check stays
  // out of the public bundle, and a static import would break the copy that runs outside the repository.
  if (argv.includes('--models')) {
    const { runModels } = await import('./lib/model-stream-anchor-verify.mjs')
    return runModels(argv.filter(x => x !== '--models'), { log, err, fetch: fetchImpl },
      { signaturesInWindow, memosOfTransaction, getTransaction: _getTransaction, parseSigsFile, defaultWindowDays: DEFAULT_WINDOW_DAYS })
  }
  let a
  try { a = _parseArgs(argv) } catch (e) { err('[verify] ' + e.message); return 2 }
  if (!a.file || !a.rpc) { err('[verify] usage: bench-anchor-verify.mjs <day-file> --rpc <url> --signer <pubkey> [--sig s[,...]] [--sigs-file f] [--day D] [--window-days N]'); return 2 }
  const day = a.day || dayFromFileName(a.file)
  if (!isValidDay(day)) { err('[verify] invalid day ' + JSON.stringify(day) + ' - pass --day YYYY-MM-DD (a real calendar day)'); return 2 }
  if (a.sigsFile) {
    try { for (const s of parseSigsFile(fs.readFileSync(a.sigsFile, 'utf8'), day)) a.sigs.push(s) } catch (e) { err('[verify] --sigs-file: ' + e.message); return 2 }
  }
  if (!a.signer && !a.sigs.length) { err('[verify] nothing to check: give --signer (the trust base) and/or --sig / --sigs-file'); return 2 }

  const dg = digestDay(readJsonlBuffer(a.file, { exact: true }))
  const isPrivate = dg.has_private_fields
  log('[verify] file ' + path.basename(a.file) + ' day=' + day + ' (' + (isPrivate ? 'private day file: pub + raw checked' : 'public release: pub checked, raw not reproducible from it') + ')')
  log('[verify] recomputed pub=sha256:' + dg.pub_sha256 + ' n=' + dg.rows + (isPrivate ? ' raw=sha256:' + dg.raw_sha256 : '') + (dg.bad ? ' (unparseable lines skipped: ' + dg.bad + ')' : ''))

  // 1. The candidate signatures: the signer's own on-chain history over the window, plus the list.
  const listed = [...new Set(a.sigs)]
  let enumerated = []
  if (a.signer) {
    const fromSec = Math.floor((dayEndMs(day) - 86400000) / 1000)
    const toSec = Math.floor(dayEndMs(day) / 1000 + a.windowDays * 86400)
    try { enumerated = await signaturesInWindow(fetchImpl, a.rpc, a.signer, fromSec, toSec) }
    catch (e) { err('[verify] CANNOT VERIFY: enumerating the signer\'s transactions failed - ' + (e && e.message)); return 2 }
    log('[verify] signer ' + a.signer + ': ' + enumerated.length + ' transaction(s) between ' + new Date(fromSec * 1000).toISOString() + ' and ' + new Date(toSec * 1000).toISOString())
  }
  const candidates = [...new Set([...enumerated.filter(e => !e.err).map(e => e.signature), ...listed])]
  const inWindow = new Set(enumerated.map(e => e.signature))

  // 2. Fetch, keep our memos for this day.
  const anchors = []
  const unparseable = []
  const foreignListed = []
  for (const sig of candidates) {
    let tx
    try { tx = await _getTransaction(fetchImpl, a.rpc, sig) } catch (e) { err('[verify] CANNOT VERIFY: ' + sig + ': fetch failed - ' + (e && e.message)); return 2 }
    if (!tx) { err('[verify] CANNOT VERIFY: ' + sig + ': transaction not found (or not finalized) at this RPC'); return 2 }
    const { memos, signers } = memosOfTransaction(tx)
    // A memo that claims to be ours for day D but does not parse into a full commitment is NOT dropped
    // (re-review W1): dropped silently it would let a second version of the day sit on chain unseen.
    const ours = [], broken = []
    for (const text of memos) {
      if (!namesDay(text, day)) continue
      const pm = parseMemo(text)
      if (pm && pm.day === day && pm.pub_sha256 && pm.raw_sha256 && pm.rows != null) ours.push(pm)
      else broken.push(text)
    }
    if (!ours.length && !broken.length) continue
    // THE signer check (the only one): with --signer, nothing not signed by it ever becomes an anchor.
    if (a.signer && !signers.includes(a.signer)) {
      if (listed.includes(sig)) foreignListed.push({ sig, signers })
      continue   // a foreign signer's memo is not an anchor of this publisher
    }
    if (tx.blockTime == null) { err('[verify] CANNOT VERIFY: ' + sig + ' has no block time - anchors cannot be ordered and the delay cannot be measured'); return 2 }
    ours.forEach((pm, pos) => anchors.push({ sig, pos, memo: pm, blockTime: tx.blockTime, txErr: (tx.meta && tx.meta.err) || null, signers,
      listed: listed.includes(sig), inWindow: inWindow.has(sig) }))
    for (const text of broken) unparseable.push({ sig, blockTime: tx.blockTime, text: text.slice(0, 120) })
  }
  for (const f of foreignListed) log('MISMATCH ' + f.sig + ': a listed anchor NOT signed by ' + a.signer + ' (signers: ' + f.signers.join(', ') + ')')
  if (!anchors.length) {
    if (unparseable.length) {
      for (const u of unparseable) log('MISMATCH ' + u.sig + ': unparseable commitment for the day: ' + JSON.stringify(u.text))
      log('VERDICT: MISMATCH'); return 1
    }
    if (foreignListed.length) { log('VERDICT: MISMATCH'); return 1 }
    err('[verify] CANNOT VERIFY: no ' + MEMO_PREFIXES_ALL.join(' / ') + ' memo for ' + day + (a.signer ? ' signed by ' + a.signer + ' in the window' : ' among the listed signatures'))
    return 2
  }

  // 3. Judge by the EARLIEST commitment on chain.
  // 🔴 TIE RULE (re-review 2026-10-09): block time has one-second resolution, and one transaction can
  // carry several memos. Every day-D memo at the earliest block time - all memos of that transaction and
  // of every other transaction in that second - is the earliest commitment TOGETHER. If they disagree,
  // the publisher committed two digests and could pick one later: that is a MISMATCH, never "the first
  // of the tie". The order below is total (time, signature, memo position) and only orders the output.
  anchors.sort((x, y) => (x.blockTime - y.blockTime) || (x.sig < y.sig ? -1 : x.sig > y.sig ? 1 : 0) || (x.pos - y.pos))
  const earliestTime = anchors[0].blockTime
  const tied = anchors.filter(an => an.blockTime === earliestTime)
  for (const an of tied) {
    if (an.memo.version !== ANCHOR_VERSION) {
      err('[verify] CANNOT VERIFY: ' + an.sig + ': earliest memo version ' + an.memo.version + ' is not ' + ANCHOR_VERSION + ' - this verifier cannot judge it')
      return 2
    }
  }
  const verdictReasons = []
  const commitments = new Set(tied.map(an => an.memo.pub_sha256 + '|' + an.memo.raw_sha256 + '|' + an.memo.rows))
  // An unparseable memo for the day at or before the earliest parsed one is part of the earliest
  // commitment that cannot be read: the day is ambiguous. Later ones are reported, not judged.
  for (const u of unparseable) {
    if (u.blockTime <= earliestTime) verdictReasons.push('unparseable commitment for the day at ' + new Date(u.blockTime * 1000).toISOString() + ' (' + u.sig + '): ' + JSON.stringify(u.text))
    else log('  ⚠ unparseable later memo for the day (' + u.sig + ' at ' + new Date(u.blockTime * 1000).toISOString() + '): ' + JSON.stringify(u.text))
  }
  if (commitments.size > 1) {
    verdictReasons.push('ambiguous earliest commitment: ' + tied.length + ' memo(s) for ' + day + ' at ' + new Date(earliestTime * 1000).toISOString()
      + ' carry ' + commitments.size + ' different digests - the publisher committed more than one version of the day')
  }
  for (const an of anchors) {
    const isEarliest = tied.includes(an)
    const reasons = (an.memo.version === ANCHOR_VERSION) ? compareAnchor({ memo: an.memo, dg, day, isPrivate, blockTime: an.blockTime, txErr: an.txErr }) : ['memo version ' + an.memo.version + ' not judged']
    const delayH = (an.blockTime * 1000 - dayEndMs(day)) / 3600000
    const when = delayH >= 0 ? delayH.toFixed(1) + ' h after the day ended' : (-delayH).toFixed(1) + ' h before the day ended'
    log((reasons.length ? 'MISMATCH ' : 'MATCH ') + an.sig + '#' + an.pos + ' ' + kindLabel(an.memo) + ' at ' + new Date(an.blockTime * 1000).toISOString() + ' (' + when + ')'
      + ' signers=' + an.signers.join(',') + (isEarliest ? ' [earliest]' : ' [later re-anchor]') + (a.signer && !an.inWindow ? ' [listed only, NOT found in the signer window]' : '') + (a.signer && !an.listed ? ' [found on chain, NOT in the list]' : ''))
    for (const r of reasons) log('  - ' + r)
    if (delayH > a.maxDelayH) log('  ⚠ anchored ' + delayH.toFixed(1) + ' h after the day ended: the anchor proves nothing about edits made before it')
    if (isEarliest) for (const r of reasons) if (!verdictReasons.includes(r)) verdictReasons.push(r)
  }
  if (verdictReasons.length || foreignListed.length) {
    for (const r of verdictReasons.filter(r => r.startsWith('ambiguous') || r.startsWith('unparseable'))) log('  - ' + r)
    if (verdictReasons.length && anchors.some(an => an.blockTime !== earliestTime && an.memo.pub_sha256 === dg.pub_sha256)) log('  - a LATER anchor matches while the earliest does not: the content changed after it was first committed')
    log('VERDICT: MISMATCH')
    return 1
  }
  // With a signer, MATCH needs an anchor the on-chain enumeration itself found: a match that rests only
  // on listed signatures outside the window cannot exclude an earlier unseen anchor.
  if (a.signer && !anchors.some(an => an.inWindow)) {
    log('LIST-ONLY match (no on-chain anchor in window) - the listed anchor matches, but the signer enumeration over the window found none, so an earlier anchor cannot be excluded. Not a full MATCH; widen --window-days.')
    return 2
  }
  if (!a.signer) {
    log('PARTIAL: only listed anchors checked - no --signer, so an earlier unlisted anchor cannot be excluded. Not a MATCH.')
    return 2
  }
  // What the earliest commitment proves about time (docs/338 §4.3): counts only, from the file itself.
  const ps = precedenceSummary(dg.public_text, earliestTime * 1000)
  log('[verify] earliest commitment ' + kindLabel(tied[0].memo) + ' at ' + new Date(earliestTime * 1000).toISOString() + ' precedes the outcome of: '
    + Object.keys(OUTCOME_HORIZONS_MS).map(h => h + ' ' + ps.horizons[h].precedes + '/' + ps.rows).join(', ') + ' rows (decisions, controls and failures alike)')
  if (ps.decided_after_anchor) log('  ⚠ ' + ps.decided_after_anchor + ' row(s) carry a decided_at LATER than the commitment that holds them - the chain contradicts their time stamp; precedence not established')
  if (ps.undated) log('  ⚠ ' + ps.undated + ' row(s) without a readable decided_at (epoch ms or ISO with a zone) - precedence not established')
  log('VERDICT: MATCH - the file holds exactly the decisions committed on chain at the earliest anchor')
  return 0
}

let _isMain = false
try { _isMain = process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1]) } catch (_) {}
if (_isMain) {
  run(process.argv.slice(2)).then((c) => process.exit(c), (e) => { console.error('[verify] FATAL', e && e.message || e); process.exit(2) })
}
