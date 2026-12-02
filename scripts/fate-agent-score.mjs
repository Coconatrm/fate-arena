#!/usr/bin/env node
// scripts/fate-agent-score.mjs - an outsider recomputes one Fate agent's score from public files only (owner 2026-11-27 "yes",
// PR-4 of the hackathon slice plan): the revealed day directories of the sealed calls (scripts/fate-agent-reveal.mjs) and the
// published proofs of the closed markets (fate_proof_v1). It runs the SAME scorer as the API's score route
// (scripts/lib/fate-agent-score.mjs), so its output equals GET /api/fate/agents/<pubkey>/score byte for byte in `calls` and
// `totals`.
//
// What it does NOT check, and what does: the seal of each batch on chain is scripts/fate-agent-verify.mjs (run it on every
// revealed day first); the outcome of each market is fate-verify (TZ 3.5). This checker recomputes each proof's own hashes, the
// agent's signature on every one of its rows, and the score.
//
// Usage: node scripts/fate-agent-score.mjs --agent <base58 pubkey> --proofs <dir> <revealed day dir> [<revealed day dir> ...]
// Exit 0 = printed; 2 = bad input (unreadable index, a revealed file that does not match its digest) or no row of the
// agent in the days given (an empty score is never printed as if it were one).
//
// Node builtins only. Base-port: pending - see scripts/lib/fate-agent-score.mjs.

import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseBatch, sha256Hex, REVEAL_SCHEMA } from './lib/fate-agent-core.mjs'
import { canonicalB58, PARTICIPANT_PREFIX } from './lib/fate-agent-api-core.mjs'
import { outcomesOf, scoreParticipant } from './lib/fate-agent-score.mjs'

// The whole checker, copied with these relative paths (plus fate-core's own submodules, read from its export lines), runs
// outside this repository: tests/test-fate-agents-api.mjs runs it from such a copy.
export const STANDALONE_FILES = Object.freeze([
  'scripts/fate-agent-score.mjs', 'scripts/lib/fate-agent-score.mjs', 'scripts/lib/fate-agent-api-core.mjs', 'scripts/lib/fate-agent-core.mjs',
  'scripts/lib/fate-core.mjs',
])
export function standaloneFiles (root) {
  const core = fs.readFileSync(path.join(root, 'scripts/lib/fate-core.mjs'), 'utf8')
  const subs = [...core.matchAll(/export \* from '\.\/(fate-core\/[a-z0-9-]+\.mjs)'/g)].map((m) => 'scripts/lib/' + m[1])
  return [...STANDALONE_FILES, ...subs]
}

function parseArgs (argv) {
  const a = { agent: null, proofs: null, days: [] }
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i]
    if (k === '--agent') a.agent = argv[++i]
    else if (k === '--proofs') a.proofs = argv[++i]
    else if (k.startsWith('--')) throw new Error('unknown argument: ' + k)
    else a.days.push(k)
  }
  if (!canonicalB58(a.agent, 32)) throw new Error('--agent must be a base58 ed25519 public key')
  if (!a.proofs) throw new Error('--proofs <dir> is required')
  if (!a.days.length) throw new Error('at least one revealed day directory is required')
  return a
}

/** Every row of the revealed day directories, each with `sealed` from its batch's index entry. */
export function revealedRows (dirs) {
  const rows = []
  for (const dir of dirs) {
    const index = JSON.parse(fs.readFileSync(path.join(dir, 'index.json'), 'utf8'))
    if (!index || index.schema !== REVEAL_SCHEMA || !Array.isArray(index.batches)) throw new Error(dir + ': not a revealed day (' + REVEAL_SCHEMA + ')')
    for (const b of index.batches) {
      const bytes = fs.readFileSync(path.join(dir, b.file))
      if (sha256Hex(bytes) !== b.sha256) throw new Error(dir + '/' + b.file + ' does not match its digest')
      for (const r of parseBatch(bytes.toString('utf8'))) rows.push({ ...r, sealed: b.sealed === true })
    }
  }
  return rows
}

export function readProofs (dir) {
  const out = []
  for (const n of fs.readdirSync(dir).sort()) {
    if (!n.endsWith('.json') || n.startsWith('manifest-')) continue
    try { out.push(JSON.parse(fs.readFileSync(path.join(dir, n), 'utf8'))) } catch { /* not a proof: outcomesOf ignores what it cannot read */ }
  }
  return out
}

export function run (argv, { log = (s) => console.log(s), err = (s) => console.error(s) } = {}) {
  let a
  try { a = parseArgs(argv) } catch (e) { err('[fate-agent-score] ' + e.message); return 2 }
  let rows, proofs
  try { rows = revealedRows(a.days); proofs = readProofs(a.proofs) } catch (e) { err('[fate-agent-score] REFUSED: ' + String(e.message).slice(0, 300)); return 2 }
  const pid = PARTICIPANT_PREFIX + a.agent
  // an empty answer is a refusal, not a zero: no row of this participant in the days given means nothing was checked
  if (!rows.some((r) => r.participant_id === pid)) { err('[fate-agent-score] REFUSED: no row of ' + pid + ' in ' + a.days.length + ' revealed day(s) (' + rows.length + ' rows read) - wrong agent or wrong days'); return 2 }
  log(JSON.stringify(scoreParticipant(pid, rows, outcomesOf(proofs)), null, 2))
  return 0
}

let _isMain = false
try { _isMain = process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1]) } catch (_) {}
if (_isMain) process.exit(run(process.argv.slice(2)))
