#!/usr/bin/env node
// scripts/fate-verify.mjs - verify ONE closed Fate Arena market from public proofs (TZ v0.7 section 3.5). Written for an
// OUTSIDER: it needs the proof (fate_proof_v1), any Solana RPC that keeps the market's transactions, and - for the lottery and
// the commit time - the published day seed and the journal. No keys, no `npm install`, Node 20+ builtins only.
//
//   node fate-verify.mjs --proof <file|url> [--rpc <url>]... [--seeds <dir|url>] [--journal <file|url>] [--deep] [--json]
//
//   --proof    the proof document (a file or an http(s) URL)
//   --rpc      a Solana JSON-RPC URL; repeat it to cross-check: items that two RPCs answer differently are UNVERIFIABLE.
//              Default https://api.mainnet-beta.solana.com - not guaranteed to be archival; the report says "single source".
//   --seeds    where the day seed documents are published: <dir>/<YYYY-MM-DD>.json or <url>/<YYYY-MM-DD>.json
//   --journal  the market stream (JSONL) or a URL serving it; its market_open row of this market is the seed commit
//   --deep     STATE is proven, not only consistent: the newest successful signature of each vault at the read's slot is
//              the one the proof names (without it STATE is at best CONSISTENT_NOT_PROVEN, TZ 3.5)
//   --json     the report as JSON instead of lines
//
// Exit: 0 MATCH · 1 MISMATCH · 2 UNVERIFIABLE (a refusal by name included: no proof, a proof that is not fate_proof_v1) ·
//       3 CONSISTENT_NOT_PROVEN · 64 bad arguments. Every RPC error, rate limit or missing transaction is UNVERIFIABLE, never
//       MISMATCH. A MISMATCH found by walking signatures says "index completeness not proven - repeat with another RPC".
//
// Before ANCHOR (after the hackathon submission) the best verdict is CONSISTENT_NOT_PROVEN: the seed commit time is our
// journal's word (COMMIT). Everything else - the outcome from the reads, the reads against the chain, the seed against its
// commit, the lottery and its entropy slot - is checked here and can be MATCH.
//
// STANDALONE: this file and the files in STANDALONE_FILES, copied with their relative paths, are the whole verifier; it
// imports nothing else (tests/test-fate-verify.mjs runs it from such a copy outside the repository against a local RPC).
//
// Base-port: no - pump.fun specific settlement.

import fs from 'node:fs'
import path from 'node:path'
import { pathToFileURL } from 'node:url'
import { verifyProof, formatReport, EXIT, UNVERIFIABLE } from './lib/fate-verify-core.mjs'

export const STANDALONE_FILES = Object.freeze([
  'scripts/fate-verify.mjs',
  'scripts/lib/fate-verify-core.mjs',
  'scripts/lib/fate-core.mjs',
  'scripts/lib/fate-core/num.mjs',
  'scripts/lib/fate-core/rule.mjs',
  'scripts/lib/fate-core/creation.mjs',
  'scripts/lib/fate-core/settle.mjs',
  'scripts/lib/fate-core/select.mjs',
  'scripts/lib/fate-core/score.mjs',
  'scripts/lib/fate-core/proof.mjs',
  'scripts/lib/fate-core/pda.mjs',
  'scripts/lib/fate-agent-core.mjs',
])
export const DEFAULT_RPC = 'https://api.mainnet-beta.solana.com'
const RPC_TRIES = 4
const RPC_TIMEOUT_MS = 30000

export function parseArgs (argv) {
  const a = { proof: null, rpcs: [], seeds: null, journal: null, deep: false, json: false }
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i]
    const val = () => { const v = argv[++i]; if (!v || v.startsWith('--')) throw new Error(k + ' needs a value'); return v }
    if (k === '--proof') a.proof = val()
    else if (k === '--rpc') a.rpcs.push(val())
    else if (k === '--seeds') a.seeds = val()
    else if (k === '--journal') a.journal = val()
    else if (k === '--deep') a.deep = true
    else if (k === '--json') a.json = true
    else throw new Error('unknown argument: ' + k)
  }
  if (!a.proof) throw new Error('--proof is required')
  if (!a.rpcs.length) a.rpcs.push(DEFAULT_RPC)
  return a
}

const isUrl = (s) => /^https?:\/\//i.test(s)
async function readText (src) {
  if (isUrl(src)) {
    const r = await fetch(src, { signal: AbortSignal.timeout(RPC_TIMEOUT_MS) })
    if (r.status === 404) return null
    if (!r.ok) throw new Error('HTTP ' + r.status + ' from ' + src)
    return r.text()
  }
  try { return fs.readFileSync(src, 'utf8') } catch (e) { if (e.code === 'ENOENT') return null; throw e }
}

const sleep = (ms) => new Promise((res) => setTimeout(res, ms))
/** A JSON-RPC chain over fetch: retries a transport error or a 429/5xx; a JSON-RPC error is an answer (ok: false). */
// After this many calls in a row that got no answer at all (every try a transport error or a 429/5xx), the RPC is taken as
// down for the rest of the run: each later call answers its error at once (UNVERIFIABLE) instead of waiting through retries.
const DOWN_AFTER_CALLS = 3
export function httpChain (url, { tries = RPC_TRIES, pauseMs = 1500 } = {}) {
  let id = 0
  let dead = 0
  // the report names the RPC by its host only: a provider URL can carry a key in its path or query, and reports are published
  let name = 'rpc'
  try { name = new URL(url).host } catch { name = 'rpc' }
  return {
    name,
    async rpc (method, params) {
      let last = 'rpc_error'
      if (dead >= DOWN_AFTER_CALLS) return { ok: false, error: 'rpc_down' }
      for (let t = 0; t < tries; t++) {
        if (t) await sleep(pauseMs * t)
        try {
          const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }), signal: AbortSignal.timeout(RPC_TIMEOUT_MS) })
          if (r.status === 429 || r.status >= 500) { last = 'HTTP ' + r.status; continue }
          const j = await r.json()
          dead = 0
          if (j && Object.prototype.hasOwnProperty.call(j, 'result')) return { ok: true, result: j.result }
          return { ok: false, error: (j && j.error && j.error.message) || 'no result' }
        } catch (e) { last = String(e && e.message) }
      }
      dead++
      return { ok: false, error: last }
    },
  }
}

/** The day seed source: a directory or a base URL holding <day>.json. Only a document with its seed revealed is returned. */
export function seedSource (src) {
  if (!src) return null
  return async (day) => {
    const text = await readText(isUrl(src) ? src.replace(/\/$/, '') + '/' + day + '.json' : path.join(src, day + '.json'))
    if (text == null) return null
    const doc = JSON.parse(text)
    return doc && typeof doc.seed === 'string' ? doc : null
  }
}

/** The journal: the market_open row of a market in a JSONL stream (a file or a URL). */
export function journalSource (src) {
  if (!src) return null
  let rows = null
  return async (marketId) => {
    if (!rows) {
      const text = await readText(src)
      if (text == null) return { error: 'journal_missing' }
      const parsed = []
      for (const l of text.split('\n')) {
        if (!l) continue
        // a torn or unparseable line could be this market's commit: the journal is unreadable, never "commit missing"
        try { parsed.push(JSON.parse(l)) } catch { return { error: 'journal_unparseable' } }
      }
      rows = parsed
    }
    return rows.find((r) => r && r.kind === 'market_open' && r.market_id === marketId) || null
  }
}

export async function main (argv = process.argv.slice(2), out = console.log, err = console.error) {
  let a
  try { a = parseArgs(argv) } catch (e) { err('fate-verify: ' + e.message); return EXIT.args }
  let proof
  try {
    const text = await readText(a.proof)
    if (text == null) { err('fate-verify: REFUSED proof_missing: ' + a.proof); return EXIT[UNVERIFIABLE] }
    proof = JSON.parse(text)
  } catch (e) { err('fate-verify: REFUSED proof_unreadable: ' + e.message); return EXIT[UNVERIFIABLE] }
  const rep = await verifyProof(proof, { chains: a.rpcs.map((u) => httpChain(u)), seedDocOf: seedSource(a.seeds), journal: journalSource(a.journal), deep: a.deep })
  out(a.json ? JSON.stringify(rep, null, 1) : formatReport(rep))
  return rep.exit
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().then((code) => process.exit(code), (e) => { console.error('fate-verify: crashed: ' + (e && e.stack)); process.exit(EXIT[UNVERIFIABLE]) })
}
