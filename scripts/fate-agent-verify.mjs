#!/usr/bin/env node
// scripts/fate-agent-verify.mjs - an outsider's check of one revealed market day of sealed Fate calls (fate_seal_call_v1).
//
// Needs the revealed directory (scripts/fate-agent-reveal.mjs), four files of this repository (this one,
// scripts/lib/fate-agent-core.mjs, scripts/bench-anchor-verify.mjs and what it imports) and any Solana RPC. Node builtins
// only: no `npm install`.
//
// THE TRUST BASE IS THE SIGNER, not the index (review 2026-11-25, ZCode B1): a forger can write any index and seal it with
// their own key, so a verdict needs --signer, the publisher's key, given from outside. Without --rpc and --signer the
// digests and counts are checked and the answer is exit 2, "timing not verified" - never a pass.
//
// For every batch in index.json:
//   1. sha256 of the revealed file's bytes equals the digest in the index AND the digest inside the memo;
//   2. the file is canonical and every row valid (scripts/lib/fate-agent-core.mjs parseBatch / validateRow), all of the day;
//   3. the memo's counts (n rows, m markets) are recomputed from the rows;
//   4. on chain: the signature's transaction succeeded, carries exactly that memo, was signed by --signer, and landed no
//      later than sealDeadlineOf (the earliest call deadline of the batch plus MAX_SEAL_LAG_MS, review B3) - so the calls
//      were committed while their markets were still at their opening, long before any 24 h outcome.
// Across the day (review W7): no commit slot (market, participant) in two batches, and every fate-seal memo of this day
// that --signer sent in the window is in the index - an omitted batch is a mismatch.
// The rule in the index must be a rule the registry pins (fate-agent-core RULES: its id known and its text hashing to that
// id's pin), and every row of the day must carry that one rule. Since 2026-12-03 there are two pinned rules (v1, and v2 with
// the AI's calibration map): a day sealed under v1 verifies exactly as before, a day mixing rules is a mismatch, and a rule
// id the registry does not pin is refused, never guessed.
//
// Exit 0: every batch verified on chain. 1: a mismatch (a digest, a count, a memo, a late seal, an omitted or duplicated
// batch). 2: cannot verify (bad input, no --signer / --rpc, an unsealed batch, a transaction the RPC does not return).
//
// Usage: node scripts/fate-agent-verify.mjs <revealed day dir> --rpc <url> --signer <base58>
//
// Base-port: pending - see scripts/fate-agent-calls.mjs.

import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  isPinnedRule, REVEAL_SCHEMA, AI_ID, MEMO_PREFIX, MAX_SEAL_LAG_MS, canonicalJson, sha256Hex, parseBatch, parseMemo,
  summarize, memoCounts, sealDeadlineOf, slotKey, dayEndMs, DAY_MS,
} from './lib/fate-agent-core.mjs'
import { memosOfTransaction, signaturesInWindow } from './bench-anchor-verify.mjs'

function parseArgs (argv) {
  const a = { dir: null, rpc: null, signer: null }
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i]
    if (k === '--rpc') a.rpc = argv[++i]
    else if (k === '--signer') a.signer = argv[++i]
    else if (!a.dir && !k.startsWith('--')) a.dir = k
    else throw new Error('unknown argument: ' + k)
  }
  return a
}

async function getTransaction (fetchImpl, rpc, sig) {
  const r = await fetchImpl(rpc, { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getTransaction', params: [sig, { encoding: 'json', commitment: 'finalized', maxSupportedTransactionVersion: 1 }] }) })
  if (!r.ok) throw new Error('getTransaction: HTTP ' + r.status)
  const j = await r.json()
  if (j.error) throw new Error('getTransaction: ' + (j.error.message || JSON.stringify(j.error)))
  return j.result
}

/** Offline checks of one batch: returns a list of problems (empty = ok) and its rows. */
export function checkBatch (dir, entry, day, ruleId) {
  const problems = []
  let bytes
  try { bytes = fs.readFileSync(path.join(dir, path.basename(entry.file))) } catch (_) { return { problems: ['file missing: ' + entry.file], rows: [] } }
  const sha = sha256Hex(bytes)
  if (sha !== entry.sha256) problems.push('digest of the file ' + sha + ' != index ' + entry.sha256)
  const memo = parseMemo(entry.memo)
  if (!memo) return { problems: problems.concat('memo is not a ' + MEMO_PREFIX + ' v1 memo'), rows: [] }
  if (memo.sha256 !== sha) problems.push('digest in the memo != digest of the file')
  if (memo.market_day !== day) problems.push('memo day ' + memo.market_day + ' != ' + day)
  if (memo.batch_id !== entry.batch_id) problems.push('memo batch ' + memo.batch_id + ' != ' + entry.batch_id)
  let rows = []
  try { rows = parseBatch(bytes.toString('utf8')) } catch (e) { return { problems: problems.concat('not canonical or not valid: ' + e.message), rows: [] } }
  for (const r of rows) {
    if (r.market_day !== day) { problems.push('a row of another day: ' + r.market_day); break }
    if (r.rule_id !== ruleId) { problems.push('a row of another rule: ' + r.rule_id); break }
  }
  const want = memoCounts(summarize(rows))
  for (const k of Object.keys(want)) if (memo[k] !== want[k]) problems.push('memo ' + k + '=' + memo[k] + ' but the rows give ' + want[k])
  return { problems, rows, memo }
}

export async function run (argv, deps = {}) {
  const log = deps.log || ((s) => console.log(s))
  const err = deps.err || ((s) => console.error(s))
  const fetchImpl = deps.fetch || ((...x) => globalThis.fetch(...x))
  let a
  try { a = parseArgs(argv) } catch (e) { err('[fate-verify] ' + e.message); return 2 }
  if (!a.dir) { err('[fate-verify] usage: fate-agent-verify.mjs <revealed day dir> --rpc <url> --signer <base58>'); return 2 }
  let index
  try { index = JSON.parse(fs.readFileSync(path.join(a.dir, 'index.json'), 'utf8')) } catch (e) { err('[fate-verify] CANNOT VERIFY: index.json unreadable - ' + e.message); return 2 }
  if (!index || index.schema !== REVEAL_SCHEMA || !Array.isArray(index.batches)) { err('[fate-verify] CANNOT VERIFY: not a ' + REVEAL_SCHEMA + ' index'); return 2 }
  if (!index.rule || !isPinnedRule(index.rule)) {
    err('[fate-verify] MISMATCH: the revealed rule ' + String(index.rule && index.rule.rule_id) + ' is not a pinned rule, or does not hash to its pin'); return 1
  }
  const day = index.market_day
  const onChain = Boolean(a.rpc && a.signer)
  let mismatch = 0, unverifiable = 0
  const all = []
  const slots = new Set()
  for (const entry of index.batches) {
    const { problems, rows } = checkBatch(a.dir, entry, day, index.rule.rule_id)
    for (const r of rows) {
      const k = slotKey(r.market_id, r.participant_id)
      if (slots.has(k)) problems.push('slot ' + k + ' is in two batches')
      slots.add(k); all.push(r)
    }
    if (problems.length) { mismatch++; err('[fate-verify] MISMATCH ' + entry.batch_id + ': ' + problems.join('; ')); continue }
    if (!entry.sealed || !entry.signature) { unverifiable++; err('[fate-verify] UNSEALED ' + entry.batch_id + ': the batch was never committed on chain - its calls prove nothing about timing'); continue }
    if (!onChain) { log('[fate-verify] digests ok ' + entry.batch_id + ' rows=' + rows.length + ' - timing NOT verified (needs --rpc and --signer)'); continue }
    let tx
    try { tx = await getTransaction(fetchImpl, a.rpc, entry.signature) } catch (e) { unverifiable++; err('[fate-verify] CANNOT VERIFY ' + entry.batch_id + ': ' + (e && e.message)); continue }
    if (!tx) { unverifiable++; err('[fate-verify] CANNOT VERIFY ' + entry.batch_id + ': the RPC does not return ' + entry.signature); continue }
    const { memos, signers } = memosOfTransaction(tx)
    const sealBy = sealDeadlineOf(rows)
    const bt = tx.blockTime
    const p = []
    if (tx.meta && tx.meta.err) p.push('the transaction failed')
    if (!memos.includes(entry.memo)) p.push('the transaction does not carry this memo')
    if (!signers.includes(a.signer)) p.push('the publisher key ' + a.signer + ' did not sign it')
    if (bt == null) { unverifiable++; err('[fate-verify] CANNOT VERIFY ' + entry.batch_id + ': no block time'); continue }
    if (!(bt * 1000 <= sealBy)) p.push('sealed at ' + new Date(bt * 1000).toISOString() + ', later than ' + (MAX_SEAL_LAG_MS / 3600e3) + ' h after the earliest deadline (' + new Date(sealBy).toISOString() + ')')
    if (p.length) { mismatch++; err('[fate-verify] MISMATCH ' + entry.batch_id + ': ' + p.join('; ')); continue }
    log('[fate-verify] OK ' + entry.batch_id + ' rows=' + rows.length + ' sealed ' + ((sealBy - bt * 1000) / 60e3).toFixed(0) + ' min inside its seal window, slot ' + tx.slot)
  }
  // every memo of this day the publisher sent must be in the index (an omitted batch hides its calls)
  if (onChain) {
    try {
      const from = Math.floor((dayEndMs(day) - DAY_MS) / 1000), to = Math.floor((dayEndMs(day) + DAY_MS + MAX_SEAL_LAG_MS) / 1000)
      const listed = new Set(index.batches.map((b) => b.memo))
      for (const e of await signaturesInWindow(fetchImpl, a.rpc, a.signer, from, to)) {
        if (e.err) continue
        const tx = await getTransaction(fetchImpl, a.rpc, e.signature)
        for (const memo of (tx ? memosOfTransaction(tx).memos : [])) {
          const pm = parseMemo(memo)
          if (pm && pm.market_day === day && !listed.has(memo)) { mismatch++; err('[fate-verify] MISMATCH: the publisher sealed batch ' + pm.batch_id + ' of ' + day + ' (' + e.signature + ') and the reveal omits it') }
        }
      }
    } catch (e) { unverifiable++; err('[fate-verify] CANNOT VERIFY completeness: enumerating the publisher\'s transactions failed - ' + (e && e.message)) }
  }
  const s = summarize(all)
  log('[fate-verify] ' + day + ': batches=' + index.batches.length + ' rows=' + s.rows + ' markets=' + s.markets + ' participants=' + JSON.stringify(s.participants) + ' (AI = ' + AI_ID + ')')
  if (mismatch) return 1
  if (unverifiable || !onChain) { if (!onChain) err('[fate-verify] NOT VERIFIED: timing and the publisher key need --rpc and --signer'); return 2 }
  return 0
}

let _isMain = false
try { _isMain = process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1]) } catch (_) {}
if (_isMain) run(process.argv.slice(2)).then((c) => process.exit(c), (e) => { console.error('[fate-verify] FATAL', e && e.message || e); process.exit(2) })
