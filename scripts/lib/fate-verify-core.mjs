// scripts/lib/fate-verify-core.mjs - fate-verify (TZ v0.7 section 3.5, PR-3 of the hackathon slice plan
// C:\GT\Report\fate-hackathon-slice-plan-2026-11-26.md): re-derive the outcome of ONE closed Fate market from public proofs
// only, and say MATCH / MISMATCH / UNVERIFIABLE / CONSISTENT_NOT_PROVEN per item.
//
// 🔴 The stored outcome is never trusted. The verifier recomputes the close targets from the revealed seed, re-assigns the
// reads, takes the medoid and applies the integer rule (fate-core, the same pure functions the tick runs), and only then
// compares with what the proof claims. Every value the recomputation uses that came from the chain is checked against the
// chain: the block time of each read's slot, the vault balances after the named last signature, the Pyth print against the
// transaction that posted it, the pool-creation transaction, the lottery entropy slot S_D and its blockhash.
//
// Inputs are injected so the same code runs standalone (scripts/fate-verify.mjs: fetch to any RPC) and inside the tick
// (scripts/lib/fate-tick-verify.mjs: our rpcCall under the tick's budget):
//   chains:    [{ name, rpc(method, params, { history }) -> { ok, result } | { ok: false, error } }] - every chain item runs
//              against each; two chains that disagree make the item UNVERIFIABLE (rpc_disagree), never MATCH.
//   seedDocOf: async (day) -> the PUBLISHED day seed document (fate_day_seed_v1 with `seed`) | null (not revealed) | { error }
//   journal:   async (marketId) -> the public market_open row | null (no such row) | { error }; absent = UNVERIFIABLE
//   deep:      STATE is MATCH only with deep (the newest successful vault signature at the read's slot IS vault_last_sig)
//
// Items (TZ 3.5; COMMIT is the time half of WINDOW, split out because it is CONSISTENT_NOT_PROVEN until ANCHOR by design):
//   PROOF     schema and proof_hash
//   RULE      rule_hash recomputed and one of the PUBLISHED rule hashes
//   OUTCOME   targets from the seed, reads assigned, medoid, the integer rule -> the claimed verdict (or the VOID reason)
//   OPEN      the open gates: open_min valid open reads, sol_open, the graduation floor, the deviation, late_open
//   WINDOW    seed 32 bytes against its commit, jitter and targets recomputed, an attempt row per target, retries <= 2
//   COMMIT    the seed commit is in the journal with the same hash and time, before the close window (pre-ANCHOR: CNP)
//   SLOTS     getBlockTime(slot) of every read the recomputation looks at equals its block_time
//   ORIGIN    the pool-creation transaction: pump.fun migration + CreatePool of THIS canonical pool, b_mig/q_mig, slot, time
//   STATE     each read's b/q equal the vault balances after vault_last_sig (deep: and no later successful signature)
//   PYTH      each read whose validity or verdict depends on Pyth: the newest Pyth post at or before the slot carries its print
//   LOTTERY   day seed against its commit, lottery_hash, selected; S_D the first slot of the day, its blockhash
//   EXCLUSIONS, SCORE, SEAL   NOT_APPLICABLE in shadow (no calls are taken); ANCHOR after the submission
//
// Imports: ./fate-core.mjs only (which imports ./fate-core/*.mjs and ./fate-agent-core.mjs, Node builtins only). The full
// standalone file list is STANDALONE_FILES in scripts/fate-verify.mjs, and tests/test-fate-verify.mjs runs it from a copy.
//
// Base-port: no - pump.fun specific settlement.

import {
  ruleHash, proofHash, closeTargets, closeSeedCommit, assignCloseReads, medoidOf, ruleVerdict, pythProblem, openReadsOf,
  passesGradFloor, passesOpenDeviation, openMedoid, openTargets, inWindow, lotteryHash, lotterySelected, daySeedCommit, dayStartS, utcDayOfS, marketIdOf,
  creationOf, instructionTree, getTransactionRequest, canonicalPoolPda, hexBytes, u64, fixed, CREATE_POOL_DISC,
  PUMP_FUN_PROGRAM, PUMPSWAP_PROGRAM, PYTH_SOL_USD_ACCOUNT,
} from './fate-core.mjs'

// v2 (2026-11-28): a VOID for a late seed reveal is CONSISTENT_NOT_PROVEN, not MISMATCH. A new version re-opens every
// ledger record written by an older one (fate-tick-verify.mjs isFinal): a verdict is only as final as the verifier that gave it.
// v3 (2026-11-30): two successful signatures in one slot are ordered by the block's own signature list (getBlock, execution
// order) when the signature list carries no transactionIndex; before, such a read was UNVERIFIABLE same_slot_order_unknown.
// v4 (2026-12-03): the Pyth walk opens up to 200 successful transactions of the account (was 60). Measured on prod by
// walking a few markets past the old cap: the post that set the print sat just past it, behind transactions that only READ
// the account, and it carried the claimed print. A print can be up to the feed's heartbeat old, so 60 was too tight.
// v5 (2026-12-03): the Pyth walk reads the account's successful transactions a page at a time (getTransactionsForAddress, up
// to TX_PAGE_LIMIT full transactions per call) where the chain offers it, instead of listing signatures and opening each one.
// The bytes are the same (measured on prod: meta and transaction equal getTransaction's) and the walk, the decoder and every
// verdict are v4's; a page that is not plainly the account's history at or before the read (an item without slot or
// transactionIndex, a slot above the read, a repeated signature, out of order, an empty or last page before the post) is not
// used, and the v4 walk runs instead. The cap counts successful transactions only, without v4's limit of 4 listed signature
// pages, so a read v4 stopped at the cap can be reached now: fate-tick-verify.mjs VERIFY_CARRIES reopens those.
// v6 (2026-12-06): the signature walk (the one every RPC serves, so the one an outside run takes) no longer stops at 4 listed
// pages. It counts successful transactions up to PYTH_TX_CAP, as the pages walk does, under a ceiling of PYTH_SIG_PAGE_MAX
// listed pages. Failed transactions of the account sit between the successful ones in the signature list, and 4 pages of
// SIG_LIST_LIMIT often held fewer than PYTH_TX_CAP successful ones, so a judge on a public RPC got pyth_post_beyond_cap
// where the tick's pages walk reached the post. Both walks now stop at the same successful transaction unless more than
// PYTH_SIG_PAGE_MAX pages of signatures are listed before it (then only the signature walk stops, at its ceiling). The
// decoder, the order and every verdict rule are v5's: VERIFY_CARRIES reopens only records a walk bound decided.
// v7 (2026-12-14, security audit of 2026-12-12, V-1): a usable read (open status ok, close status in READ_STATUSES) whose
// slot is not an integer is no longer dropped from the chain items. It still counts in the recomputation, as before, so its
// block time, balances and Pyth print must be checked; they cannot be (there is no slot to ask about), and SLOTS, STATE and
// PYTH (the last two when the read is in its window, PYTH when it is needed) say UNVERIFIABLE read_without_slot. Before v7
// such a read made those items MATCH by absence: a proof whose close reads were rewritten to flip the outcome, with the
// slots replaced by strings or null, came out CONSISTENT_NOT_PROVEN, the code of an honest proof. Also: checkOriginOffline
// runs under the same guard as the other offline items, so a malformed graduation (slot null) is UNVERIFIABLE not_computable
// instead of an exception (V-5). Every other check, bound and order is v6's.
export const VERIFY_VERSION = 'fate_verify_v7'
export const MATCH = 'MATCH'
export const MISMATCH = 'MISMATCH'
export const UNVERIFIABLE = 'UNVERIFIABLE'
export const CNP = 'CONSISTENT_NOT_PROVEN'
export const NA = 'NOT_APPLICABLE'
const RANK = { [MATCH]: 0, [NA]: 0, [CNP]: 1, [UNVERIFIABLE]: 2, [MISMATCH]: 3 }
/** The exit codes of TZ 3.5 (ZCode W8): 0 only MATCH, 1 MISMATCH, 2 UNVERIFIABLE, 3 CONSISTENT_NOT_PROVEN, 64 arguments. */
export const EXIT = Object.freeze({ [MATCH]: 0, [MISMATCH]: 1, [UNVERIFIABLE]: 2, [CNP]: 3, args: 64 })
export const ITEMS = Object.freeze(['PROOF', 'RULE', 'OUTCOME', 'OPEN', 'WINDOW', 'COMMIT', 'SLOTS', 'ORIGIN', 'STATE', 'PYTH', 'LOTTERY',
  'EXCLUSIONS', 'SCORE', 'SEAL', 'ANCHOR'])
const CHAIN_ITEMS = Object.freeze(['SLOTS', 'ORIGIN', 'STATE', 'PYTH', 'LOTTERY'])

// The rule hashes that were PUBLISHED: fate_rule_v1 with the owner values of 2026-11-26 (scripts/lib/fate-tick-config.mjs
// FATE_RULE_HASH; tests/test-fate-verify.mjs pins the two equal). A proof under any other rule is a MISMATCH: a rule edited
// after the fact hashes to itself, so the hash proves nothing unless it is one somebody saw before the market.
export const PUBLISHED_RULE_HASHES = Object.freeze(['sha256:f57141d5d13a32ed10a04b3f7b48bc4f17ae0fe1e98e00fed9e67572e3e79629'])

// The tick's own bounds this verifier states (they are the tick's, scripts/lib/fate-tick-config.mjs, not the rule's):
//   READ_ATTEMPTS_MAX - one read and up to 2 retries (TZ 3.3: "retries <= 2");
//   COMMIT_LAG_MAX_S  - the seed commit is written with market_open after the open reads, inside the opening tick (its
//                       window is at most 6 min), so seed_committed_at - t_open is between 0 and this. TZ 3.5 writes
//                       "seed_committed_at = t_open"; this is the tolerance PR-2 named for PR-3 (fate-tick-open.mjs header).
export const READ_ATTEMPTS_MAX = 3
export const COMMIT_LAG_MAX_S = 600
// Pyth: the program that posts the sponsored price updates and the receiver that OWNS the account. Only the owner can write
// an account, so a post is an instruction of the receiver naming it, whoever called it (a real mainnet post is the fixture
// tests/fixtures/fate-tick/pyth-post-sol.json: the push oracle calls the receiver, both carry the big-endian message).
export const PYTH_PUSH_ORACLE = 'pythWSnswVUd12oZpeFP8e9CVaEqJg25g1Vtc2biRsT'
export const PYTH_RECEIVER = 'rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ'
export const PYTH_PROGRAMS = Object.freeze([PYTH_PUSH_ORACLE, PYTH_RECEIVER])
export const PYTH_SOL_FEED_ID = 'ef0d8b6fda2ceba41da15d4095d1da392a0d2f8ed0c6c7bc0f4cfac8c280b56d'
// How many successful transactions of the Pyth account the verifier opens walking back from a read's slot to the post that
// set the print (readers of the account are most of the list). Past it: UNVERIFIABLE, never a guess. 200 since v4.
export const PYTH_TX_CAP = 200
export const SIG_LIST_LIMIT = 100
// v6: the most signature pages the walk lists before PYTH_TX_CAP successful transactions are opened. It bounds the list calls
// when nearly every listed transaction failed; at 20 pages of SIG_LIST_LIMIT the cap is reached unless more than 90% of the
// account's transactions failed. A walk stopped here is UNVERIFIABLE pyth_post_beyond_cap, a bound of this version like the cap.
export const PYTH_SIG_PAGE_MAX = 20
// full transactions per getTransactionsForAddress page (v5): two pages hold PYTH_TX_CAP
export const TX_PAGE_LIMIT = 100
export const PREV_SLOT_LOOKBACK = 1000
export const DEEP_CAVEAT = 'index completeness not proven - repeat with another RPC'

const isObj = (v) => v != null && typeof v === 'object' && !Array.isArray(v)
const READ_STATUSES = new Set(['ok', 'pyth_stale_but_decisive', 'stale_pyth'])

function itemOf (name, findings) {
  if (!findings.length) return { item: name, verdict: MATCH, reason: null, findings: [] }
  let worst = findings[0]
  for (const f of findings) if (RANK[f.v] > RANK[worst.v]) worst = f
  return { item: name, verdict: worst.v, reason: worst.reason, findings }
}
const F = (v, reason, extra = {}) => ({ v, reason, ...extra })
export const worstOf = (verdicts) => verdicts.reduce((w, v) => (RANK[v] > RANK[w] ? v : w), MATCH)

// ── reading the proof ─────────────────────────────────────────────────────────────────────────────────────────────
const sideReads = (proof, side) => (proof && proof.reads && Array.isArray(proof.reads[side]) ? proof.reads[side] : [])
const baseOf = (proof) => ({ b_mig: proof.graduation.b_mig, q_mig: proof.graduation.q_mig })

/** The decimal string the tick writes for sol_open (fate-tick-open.mjs decimalOf). */
function decimalOf ({ num, den }) {
  const places = den.toString().length - 1
  return 10n ** BigInt(places) === den ? fixed(num, places) : null
}

/** Is a read decisive without the liquidity floor (Pyth cannot change its validity or its verdict)? */
function decisiveWithoutPyth (read, base, rule) {
  const b = u64(read.b), q = u64(read.q)
  if (b == null || q == null) return false
  try { const v = ruleVerdict({ bMig: base.b_mig, qMig: base.q_mig, b24: b, q24: q, sol: null }, rule); return q === 0n || v.death_return_90 || v.liquidity_delta } catch { return false }
}

/**
 * The reads whose chain values the recomputation depends on: every open or close read with a slot and a usable status
 * ([{ side, index, read, inWindow, needsPyth }]). A read with another status (rpc_error, late, no_tick) carries no chain
 * value. SLOTS checks the block time of every one of them; STATE and PYTH only those inside their own window (by the block
 * time SLOTS checks): a read outside it is rejected by the rule whatever its balances, and the tick names no vault_last_sig
 * for it. Pyth is needed by every open read the gates use, every close read whose validity depends on it, and the medoid
 * (its liquidity_floor flag is part of the verdict even when the outcome is decided without it).
 */
export function readsToCheck (proof, rule = proof.rule) {
  const out = []
  const base = baseOf(proof)
  let openT = null, closeT = null, medoid = null
  try { openT = openTargets(proof.t_open, rule) } catch { openT = null }
  try { const r = recomputeOutcome(proof, rule); if (!r.error) { closeT = r.targets; medoid = Number.isInteger(r.medoid) ? r.medoid : null } } catch { closeT = null }
  sideReads(proof, 'open').forEach((r, i) => {
    if (!r || r.status !== 'ok') return
    const ti = openT ? rule.open_offsets_s.indexOf(r.offset) : -1
    const win = !openT || (ti >= 0 && inWindow(r.block_time, openT[ti], rule))
    out.push({ side: 'open', index: i, read: r, inWindow: win, needsPyth: win, slotless: !Number.isInteger(r.slot) })
  })
  sideReads(proof, 'close').forEach((r, i) => {
    if (!r || !READ_STATUSES.has(r.status)) return
    const win = !closeT || (Number.isInteger(r.target_index) && inWindow(r.block_time, closeT[r.target_index], rule))
    // the medoid's floor flag uses its Pyth; a status that SAYS something about Pyth (stale_pyth, pyth_stale_but_decisive) is a
    // claim about the print and is checked too, decisive or not (relabelling one read changes which reads count)
    const usedSol = medoid === i && r.status === 'ok'
    const pythClaim = r.status !== 'ok'
    out.push({ side: 'close', index: i, read: r, inWindow: win, needsPyth: win && (usedSol || pythClaim || !decisiveWithoutPyth(r, base, rule)), slotless: !Number.isInteger(r.slot) })
  })
  return out
}
const at = (x) => x.side + '[' + x.index + ']'

// ── offline items ─────────────────────────────────────────────────────────────────────────────────────────────────
function checkProof (proof) {
  const f = []
  if (!isObj(proof) || proof.schema !== 'fate_proof_v1') return [F(UNVERIFIABLE, 'not_a_fate_proof_v1')]
  for (const k of ['market_id', 'mint', 'pool', 'base_vault', 'quote_vault', 'graduation', 'schedule', 'selection', 'rule', 'rule_hash', 'reads', 'verdict', 't_open', 'proof_hash']) {
    if (proof[k] == null) f.push(F(UNVERIFIABLE, 'missing:' + k))
  }
  if (f.length) return f
  let h = null
  try { h = proofHash(proof) } catch (e) { return [F(MISMATCH, 'proof_not_hashable')] }
  if (h !== proof.proof_hash) f.push(F(MISMATCH, 'proof_hash_differs'))
  return f
}

function checkRule (proof, published) {
  let h
  try { h = ruleHash(proof.rule) } catch { return [F(MISMATCH, 'rule_not_hashable')] }
  if (h !== proof.rule_hash) return [F(MISMATCH, 'rule_hash_differs')]
  if (!published.includes(h)) return [F(MISMATCH, 'rule_not_published')]
  return []
}

/** The outcome from the reads and the revealed seed. -> { outcome, void_reason?, medoid?, verdict?, targets, jitter } | { error } */
export function recomputeOutcome (proof, rule = proof.rule) {
  const seed = proof.schedule && proof.schedule.close_seed
  if (typeof seed !== 'string' || !hexBytes(seed, 32) || closeSeedCommit(seed) !== proof.schedule.close_seed_sha256) return { error: 'seed_unusable' }
  const t = closeTargets(proof.graduation.block_time, seed, rule)
  const a = assignCloseReads(sideReads(proof, 'close'), t.targets, baseOf(proof), rule)
  if (a.valid.length < rule.close_min) return { outcome: 'VOID', void_reason: 'reads_insufficient', targets: t.targets, jitter: t.jitter, valid: a.valid }
  const m = medoidOf(a.valid)
  return { outcome: m.classified.verdict.outcome, medoid: m.index, verdict: m.classified.verdict, targets: t.targets, jitter: t.jitter, valid: a.valid }
}

function checkOutcome (proof) {
  const v = proof.verdict
  if (!isObj(v) || typeof v.outcome !== 'string') return [F(UNVERIFIABLE, 'missing:verdict.outcome')]
  const r = recomputeOutcome(proof)
  if (r.error) {
    // no usable seed: a market VOID for a lost seed cannot show the seed it lost; anything else must show it
    if (v.outcome === 'VOID' && (v.void_reason === 'close_seed_lost' || v.void_reason === 'seed_not_revealed') && proof.schedule.close_seed == null) return [F(CNP, 'void_' + v.void_reason + '_unprovable')]
    return [F(UNVERIFIABLE, 'seed_not_revealed')]
  }
  // VOID seed_not_revealed with the seed in the proof: the rule VOIDs a market whose seed was revealed after void_after_s,
  // and the reveal time is not in the proof (it is the journal's word, TZ 3.3). The reads would have given r.outcome; the
  // VOID is consistent with a late reveal and cannot be proven from public data. Seen on the first prod close, 2026-11-27.
  // Only when the reads would have SETTLED it: the rule names reads_insufficient before seed_not_revealed at the VOID moment,
  // so a claimed seed_not_revealed over reads that recompute VOID keeps its MISMATCH (void_reason_differs) below.
  if (v.outcome === 'VOID' && v.void_reason === 'seed_not_revealed' && r.outcome !== 'VOID') return [F(CNP, 'void_reveal_time_unproven', { recomputed_if_on_time: r.outcome })]
  if (r.outcome !== v.outcome) return [F(MISMATCH, 'outcome_differs', { claimed: v.outcome, recomputed: r.outcome })]
  if (r.outcome === 'VOID') return v.void_reason === r.void_reason ? [] : [F(MISMATCH, 'void_reason_differs', { claimed: v.void_reason, recomputed: r.void_reason })]
  const f = []
  if (v.close_medoid !== r.medoid) f.push(F(MISMATCH, 'medoid_differs', { claimed: v.close_medoid, recomputed: r.medoid }))
  for (const k of ['death_return_90', 'liquidity_delta', 'liquidity_floor']) if (v[k] !== r.verdict[k]) f.push(F(MISMATCH, k + '_differs'))
  return f
}

function checkOpen (proof, rule) {
  const f = []
  const g = proof.graduation
  if (!Number.isInteger(proof.t_open) || !Number.isInteger(g.block_time)) return [F(UNVERIFIABLE, 'missing:t_open')]
  if (proof.t_open > g.block_time + rule.late_open_after_s) f.push(F(MISMATCH, 'late_open'))
  const op = openReadsOf(sideReads(proof, 'open'), proof.t_open, rule)
  if (op.valid.length < rule.open_min || !op.sol_open) return [...f, F(MISMATCH, 'open_reads_insufficient')]
  if (decimalOf(op.sol_open) !== g.sol_open) f.push(F(MISMATCH, 'sol_open_differs'))
  if (u64(g.q_mig) == null || u64(g.b_mig) == null || u64(g.b_mig) === 0n) return [...f, F(UNVERIFIABLE, 'missing:graduation.b_mig/q_mig')]
  if (!passesGradFloor(g.q_mig, op.sol_open, rule)) f.push(F(MISMATCH, 'below_floor'))
  const pm = openMedoid(op.valid)
  if (!passesOpenDeviation({ bMig: g.b_mig, qMig: g.q_mig, bOpen: pm.b, qOpen: pm.q }, rule)) f.push(F(MISMATCH, 'open_deviation'))
  return f
}

function checkWindow (proof, rule) {
  const s = proof.schedule
  const v = proof.verdict || {}
  if (s.close_seed == null) {
    return v.outcome === 'VOID' && (v.void_reason === 'close_seed_lost' || v.void_reason === 'seed_not_revealed') ? [F(CNP, 'void_without_seed')] : [F(UNVERIFIABLE, 'seed_not_revealed')]
  }
  if (typeof s.close_seed !== 'string' || !hexBytes(s.close_seed, 32)) return [F(MISMATCH, 'seed_not_32_bytes')]
  if (closeSeedCommit(s.close_seed) !== s.close_seed_sha256) return [F(MISMATCH, 'seed_commit_differs')]
  let t
  try { t = closeTargets(proof.graduation.block_time, s.close_seed, rule) } catch (e) { return [F(UNVERIFIABLE, 'targets_not_computable')] }
  const f = []
  const same = (a, b) => Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((x, i) => x === b[i])
  if (!same(s.close_jitter_applied_s, t.jitter)) f.push(F(MISMATCH, 'jitter_differs'))
  if (!same(s.close_targets, t.targets)) f.push(F(MISMATCH, 'targets_differ'))
  if (t.targets.length !== 5 || t.targets.some((x, i) => i && x <= t.targets[i - 1])) f.push(F(MISMATCH, 'targets_not_ordered'))
  const reads = sideReads(proof, 'close')
  for (let i = 0; i < t.targets.length; i++) if (!reads.some((r) => r && r.target_index === i)) f.push(F(MISMATCH, 'target_without_attempt', { target_index: i }))
  const perTarget = new Map()
  reads.forEach((r, i) => {
    if (!r || !Number.isInteger(r.target_index) || r.target_index < 0 || r.target_index >= t.targets.length) { f.push(F(MISMATCH, 'read_without_target', { at: 'close[' + i + ']' })); return }
    if (r.status === 'no_tick') return
    if (!perTarget.has(r.target_index)) perTarget.set(r.target_index, [])
    perTarget.get(r.target_index).push(r.attempt)
  })
  // the attempts of a target are exactly 1..n, each once, n <= 3
  for (const [ti, atts] of perTarget) {
    const ok = atts.length <= READ_ATTEMPTS_MAX && atts.slice().sort((a, b) => a - b).every((a, k) => a === k + 1)
    if (!ok) f.push(F(MISMATCH, 'too_many_attempts', { target_index: ti }))
  }
  return f
}

async function checkCommit (proof, journal, rule) {
  if (!journal) return [F(UNVERIFIABLE, 'journal_missing')]
  let row
  try { row = await journal(proof.market_id) } catch (e) { return [F(UNVERIFIABLE, 'journal_unreadable')] }
  if (row && row.error) return [F(UNVERIFIABLE, 'journal_unreadable')]
  if (!row) return [F(MISMATCH, 'commit_not_in_journal')]
  const s = proof.schedule
  const f = []
  if (row.close_seed_sha256 !== s.close_seed_sha256) f.push(F(MISMATCH, 'journal_commit_differs'))
  if (row.seed_committed_at !== s.seed_committed_at) f.push(F(MISMATCH, 'journal_commit_time_differs'))
  if (row.t_open !== proof.t_open) f.push(F(MISMATCH, 'journal_t_open_differs'))
  // the lottery was committed in the same line while the day seed was still secret: a re-drawn selection shows here
  const js = row.selection || {}, ps = proof.selection || {}
  for (const k of ['day', 'day_seed_sha256', 'entropy_slot', 'entropy_blockhash', 'q', 'lottery_hash', 'selected']) if (js[k] !== ps[k]) { f.push(F(MISMATCH, 'journal_selection_differs', { field: k })); break }
  for (const k of ['pool_create_signature', 'slot', 'block_time', 'b_mig', 'q_mig', 'sol_open']) if ((row.graduation || {})[k] !== proof.graduation[k]) { f.push(F(MISMATCH, 'journal_graduation_differs', { field: k })); break }
  const lag = s.seed_committed_at - proof.t_open
  if (!Number.isInteger(lag) || lag < 0 || lag > COMMIT_LAG_MAX_S) f.push(F(MISMATCH, 'commit_lag'))
  if (Array.isArray(s.close_targets) && Number.isInteger(s.close_targets[0]) && !(s.seed_committed_at < s.close_targets[0] + rule.valid_window_s[0])) f.push(F(MISMATCH, 'commit_after_close_window'))
  // before ANCHOR the journal is our own word: consistent, not proven (TZ 3.5)
  return f.length ? f : [F(CNP, 'pre_anchor_journal_only')]
}

async function checkLotteryOffline (proof, seedDocOf) {
  const sel = proof.selection
  if (!isObj(sel)) return [F(UNVERIFIABLE, 'missing:selection')]
  const f = []
  if (sel.day !== utcDayOfS(proof.graduation.block_time)) f.push(F(MISMATCH, 'lottery_day_differs'))
  if (typeof sel.day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(sel.day)) return [...f, F(MISMATCH, 'lottery_day_malformed')]
  if (!seedDocOf) return [...f, F(UNVERIFIABLE, 'day_seed_source_missing')]
  let doc
  try { doc = await seedDocOf(sel.day) } catch { return [...f, F(UNVERIFIABLE, 'day_seed_unreadable')] }
  if (doc && doc.error) return [...f, F(UNVERIFIABLE, 'day_seed_unreadable')]
  if (!doc || typeof doc.seed !== 'string') return [...f, F(UNVERIFIABLE, 'day_seed_not_revealed')]
  if (!hexBytes(doc.seed, 32) || daySeedCommit(doc.seed) !== sel.day_seed_sha256) return [...f, F(MISMATCH, 'day_seed_commit_differs')]
  if (doc.q !== sel.q) f.push(F(MISMATCH, 'lottery_q_differs'))
  let h
  try { h = lotteryHash({ daySeed: doc.seed, entropyBlockhash: sel.entropy_blockhash, mint: proof.mint, signature: proof.graduation.pool_create_signature }) } catch { return [...f, F(UNVERIFIABLE, 'lottery_inputs_malformed')] }
  if (h !== sel.lottery_hash) f.push(F(MISMATCH, 'lottery_hash_differs'))
  let selected
  try { selected = lotterySelected(h, sel.q) } catch { return [...f, F(UNVERIFIABLE, 'lottery_q_malformed')] }
  if (selected !== sel.selected) f.push(F(MISMATCH, 'lottery_selected_differs'))
  else if (!selected) f.push(F(MISMATCH, 'market_not_selected'))
  return f
}

function checkOriginOffline (proof) {
  const f = []
  if (canonicalPoolPda(proof.mint) !== proof.pool) f.push(F(MISMATCH, 'pool_not_canonical'))
  if (proof.market_id !== marketIdOf(proof.mint, proof.graduation.slot)) f.push(F(MISMATCH, 'market_id_differs'))
  const first = sideReads(proof, 'open').filter((r) => r && r.status === 'ok' && Number.isInteger(r.block_time)).map((r) => r.block_time).sort((a, b) => a - b)[0]
  if (first != null && !(proof.graduation.block_time < first)) f.push(F(MISMATCH, 'graduation_after_open_read'))
  return f
}

// ── chain access ──────────────────────────────────────────────────────────────────────────────────────────────────
/** A per-chain reader with caches. Every method resolves to { ok, result } and never throws. */
export function chainReader (chain) {
  const cache = new Map()
  const once = (key, f) => { if (!cache.has(key)) cache.set(key, f()); return cache.get(key) }
  const send = async (method, params, history = false, pages = false) => {
    try { const r = await chain.rpc(method, params, pages ? { history, pages } : { history }); return r && r.ok ? r : { ok: false, error: (r && r.error) || 'rpc_error' } } catch (e) { return { ok: false, error: String(e && e.message) } }
  }
  return {
    name: chain.name || 'rpc',
    // block times of day-old slots: pool endpoints keep shorter ledgers and answer them unavailable (seen on prod
    // 2026-11-27), so they come from the full-history endpoint like the signature lists
    blockTime: (slot) => once('bt:' + slot, () => send('getBlockTime', [slot], true)),
    // a day-old transaction needs a provider that keeps history: a history call (the tick's verify lane sends it to our keyed
    // full-history pool first, the public endpoint only as fallback; the CLI to whatever RPC the user gave)
    tx: (sig) => once('tx:' + sig, () => { const rq = getTransactionRequest(sig); return send(rq.method, rq.params, true) }),
    // v5: the successful full transactions of `address` at or before `lteSlot`, newest first, a page at a time - only on a chain
    // that declares it serves getTransactionsForAddress (chain.pages); null elsewhere, and the walk lists signatures instead
    txPage: chain.pages ? (address, lteSlot, token = null) => once('tfa:' + address + ':' + lteSlot + ':' + (token || ''), () => send('getTransactionsForAddress', [address, {
      transactionDetails: 'full', sortOrder: 'desc', limit: TX_PAGE_LIMIT, encoding: 'json', maxSupportedTransactionVersion: 1, commitment: 'finalized',
      filters: { slot: { lte: lteSlot }, status: 'succeeded' }, ...(token ? { paginationToken: token } : {}) }], true, true)) : null,
    /** A signature of the first produced block after `slot`: the `before` cursor that lists an address at or before slot. */
    cursorAfter: (slot) => once('cur:' + slot, async () => {
      let from = slot + 1
      for (let k = 0; k < 3; k++) {
        const b = await send('getBlocksWithLimit', [from, 1, { commitment: 'finalized' }], true)
        if (!b.ok || !Array.isArray(b.result) || !b.result.length) return { ok: false, error: 'no_block_after_slot' }
        const s = b.result[0]
        const blk = await send('getBlock', [s, { encoding: 'json', transactionDetails: 'signatures', rewards: false, maxSupportedTransactionVersion: 1, commitment: 'finalized' }], true)
        if (!blk.ok || !blk.result) return { ok: false, error: blk.error || 'block_unavailable' }
        if (Array.isArray(blk.result.signatures) && blk.result.signatures.length) return { ok: true, result: { slot: s, signature: blk.result.signatures[0] } }
        from = s + 1
      }
      return { ok: false, error: 'no_signature_after_slot' }
    }),
    /** Signatures of `address` strictly before `cursor` (so at or before the cursor's slot minus one), newest first. */
    sigsBefore: (address, cursor, limit = SIG_LIST_LIMIT) => once('sig:' + address + ':' + cursor + ':' + limit,
      () => send('getSignaturesForAddress', [address, { before: cursor, limit, commitment: 'finalized' }], true)),
    blocks: (from, to) => once('blk:' + from + ':' + to, () => send('getBlocks', [from, to, { commitment: 'finalized' }], true)),
    /** The block's signatures in execution order (the first signature of every transaction, failed ones included). */
    blockSignatures: (slot) => once('bsig:' + slot, () => send('getBlock', [slot, { encoding: 'json', transactionDetails: 'signatures', rewards: false, maxSupportedTransactionVersion: 1, commitment: 'finalized' }], true)),
    blockhash: (slot) => once('bh:' + slot, () => send('getBlock', [slot, { encoding: 'json', transactionDetails: 'none', rewards: false, maxSupportedTransactionVersion: 1, commitment: 'finalized' }], true)),
  }
}

/**
 * Signatures newest first with the order inside a slot made explicit: by transactionIndex, highest first, when every entry
 * of a slot shared by two or more carries it; else by the slot's block order (`blockOrder`: Map slot -> the block's
 * signatures in execution order), later first, when every entry of the group is in it. -> { list } | { ambiguous: slot,
 * partial } (two successful entries of one slot and nothing to order them: `partial` is the list before that slot).
 */
export function orderedSignatures (list, blockOrder = null) {
  const bySlot = new Map()
  for (const s of list) { if (!bySlot.has(s.slot)) bySlot.set(s.slot, []); bySlot.get(s.slot).push(s) }
  const out = []
  for (const slot of [...bySlot.keys()].sort((a, b) => b - a)) {
    const g = bySlot.get(slot)
    if (g.length > 1) {
      let byBlock = null
      if (g.every((s) => Number.isInteger(s.transactionIndex))) g.sort((a, b) => b.transactionIndex - a.transactionIndex)
      else if ((byBlock = blockSorted(g, blockOrder && blockOrder.get(slot)))) g.splice(0, g.length, ...byBlock)
      else if (g.filter((s) => s.err == null).length > 1) return { ambiguous: slot, partial: out }
    }
    for (const s of g) out.push(s)
  }
  return { list: out }
}

/**
 * A same-slot group ordered by its block, later first, or null. Refused (null): no block list, a list with a repeated
 * signature, a group member the list does not hold, or a transactionIndex some members do carry that disagrees with the
 * block position (a buggy answer is not trusted over the other one).
 */
function blockSorted (g, order) {
  if (!Array.isArray(order)) return null
  const pos = new Map(order.map((sig, i) => [sig, i]))
  if (pos.size !== order.length || !g.every((s) => pos.has(s.signature))) return null
  const sorted = g.slice().sort((a, b) => pos.get(b.signature) - pos.get(a.signature))
  const ix = sorted.filter((s) => Number.isInteger(s.transactionIndex)).map((s) => s.transactionIndex)
  return ix.every((v, k) => k === 0 || v < ix[k - 1]) ? sorted : null
}

/** How many ambiguous slots of one signature list are looked up in their block before the order stays unknown. */
const BLOCK_ORDER_CAP = 3
/**
 * Order the next ambiguous slot of `ord` by its block (one getBlock with signatures, cached by the reader), only when the
 * caller still needs it: the lookup is lazy so a read decided above the ambiguous slot costs no extra call. -> the new
 * ordering, or null when the block is unavailable, does not list every signature of the slot, or the cap is reached
 * (the slot then stays ambiguous: UNVERIFIABLE same_slot_order_unknown, as before).
 */
async function orderNextSlot (cr, list, blockOrder, ord) {
  if (ord.ambiguous == null || blockOrder.size >= BLOCK_ORDER_CAP || typeof cr.blockSignatures !== 'function') return null
  const slot = ord.ambiguous
  const b = await cr.blockSignatures(slot)
  if (!b || !b.ok || !b.result || !Array.isArray(b.result.signatures)) return null
  blockOrder.set(slot, b.result.signatures)
  const next = orderedSignatures(list, blockOrder)
  return next.ambiguous === slot ? null : next
}

const keyStr = (k) => (typeof k === 'string' ? k : k && typeof k.pubkey === 'string' ? k.pubkey : null)
function accountKeys (tx) {
  const msg = tx && tx.transaction && tx.transaction.message
  if (!msg || !Array.isArray(msg.accountKeys)) return null
  const la = (tx.meta && tx.meta.loadedAddresses) || {}
  return [...msg.accountKeys.map(keyStr), ...(la.writable || []).map(keyStr), ...(la.readonly || []).map(keyStr)]
}
/** The token amount of `account` after `tx` (postTokenBalances), as a decimal string, or null. */
export function postAmountOf (tx, account) {
  const keys = accountKeys(tx)
  if (!keys || !tx.meta || !Array.isArray(tx.meta.postTokenBalances)) return null
  const e = tx.meta.postTokenBalances.find((b) => b && keys[b.accountIndex] === account)
  const a = e && e.uiTokenAmount && e.uiTokenAmount.amount
  return typeof a === 'string' && /^\d+$/.test(a) ? a : null
}

/**
 * The Pyth price message a transaction posted to the account, decoded from the instruction data (big-endian
 * PriceFeedMessage: type 0, feed id, price i64, conf u64, exponent i32, publish_time i64). -> { price, conf, expo,
 * publish_time } | null when the transaction is not a post of this feed to this account.
 */
export function pythPostOf (tx, account = PYTH_SOL_USD_ACCOUNT) {
  const r = pythPostRead(tx, account)
  return r && r.post ? r.post : null
}
/**
 * -> null (not a post to this account: failed, or no receiver instruction names it) | { post } | { undecodable: reason }.
 * A push-oracle instruction naming the account while the RPC returned no inner instructions cannot be judged: undecodable.
 */
export function pythPostRead (tx, account = PYTH_SOL_USD_ACCOUNT) {
  if (!tx || !tx.meta || tx.meta.err != null) return null
  const tree = instructionTree(tx)
  if (!tree) return { undecodable: 'pyth_tx_unreadable' }
  const needle = Buffer.concat([Buffer.from([0]), Buffer.from(PYTH_SOL_FEED_ID, 'hex')])
  const decode = (d) => {
    const k = d ? d.indexOf(needle) : -1
    if (k < 0 || d.length < k + 61) return null
    return { price: d.readBigInt64BE(k + 33).toString(), conf: d.readBigUInt64BE(k + 41).toString(), expo: d.readInt32BE(k + 49), publish_time: Number(d.readBigInt64BE(k + 53)) }
  }
  const byId = new Map(tree.map((n) => [n.id, n]))
  const writers = tree.filter((n) => n.program === PYTH_RECEIVER && n.accounts.includes(account))
  if (!writers.length) {
    const viaOracle = tree.some((n) => n.program === PYTH_PUSH_ORACLE && n.accounts.includes(account))
    return viaOracle && !Array.isArray(tx.meta.innerInstructions) ? { undecodable: 'pyth_inner_instructions_missing' } : null
  }
  for (const w of writers) {
    const post = decode(w.data) || w.path.map((a) => byId.get(a)).filter(Boolean).reverse().map((a) => decode(a.data)).find(Boolean)
    if (post) return { post }
  }
  return { undecodable: 'pyth_post_undecodable' }
}

/** What the rule makes of the reads: the valid open reads, the valid close reads, the outcome and the medoid. */
function assignmentOf (proof) {
  const rule = proof.rule
  const open = sideReads(proof, 'open')
  let openValid = []
  try { openValid = openReadsOf(open, proof.t_open, rule).valid.map((r) => open.indexOf(r)) } catch { openValid = null }
  let close = null
  try { const r = recomputeOutcome(proof, rule); close = r.error ? r.error : [r.outcome, r.void_reason || null, r.medoid ?? null, r.valid.map((v) => v.index).join(',')].join('|') } catch { close = null }
  return JSON.stringify([openValid, close])
}

/**
 * SLOTS: the chain's block time of every read's slot against the one the proof states. The chain's time is the truth the
 * recomputation must stand on, so a difference is judged by what it changes: the proof is re-assigned with the chain's
 * times, and if any read changes validity (or the outcome or the medoid changes), it is MISMATCH block_time_differs_decisive.
 * A difference that changes nothing is named in the item (block_time_differs_not_decisive) but is not a MISMATCH: measured on
 * prod 2026-11-27, a pool provider can answer getBlockTime of a just-produced slot slightly off the rooted value, and the
 * outcome re-derived from the chain's own times is then the same.
 */
async function checkSlots (cr, proof) {
  const f = []
  const truth = new Map()
  for (const x of readsToCheck(proof)) {
    if (x.slotless) { f.push(F(UNVERIFIABLE, 'read_without_slot', { at: at(x) })); continue }
    const r = await cr.blockTime(x.read.slot)
    if (!r.ok || !Number.isInteger(r.result)) f.push(F(UNVERIFIABLE, 'block_time_unavailable', { at: at(x) }))
    else if (r.result !== x.read.block_time) truth.set(x.side + ':' + x.index, r.result)
  }
  if (!truth.size) return f
  const fixed = { ...proof, reads: { ...proof.reads } }
  for (const side of ['open', 'close']) fixed.reads[side] = sideReads(proof, side).map((r, i) => (truth.has(side + ':' + i) ? { ...r, block_time: truth.get(side + ':' + i) } : r))
  const decisive = assignmentOf(fixed) !== assignmentOf(proof)
  for (const k of truth.keys()) f.push(F(decisive ? MISMATCH : MATCH, decisive ? 'block_time_differs_decisive' : 'block_time_differs_not_decisive', { at: k.replace(':', '[') + ']' }))
  return f
}

async function checkOriginChain (cr, proof) {
  const g = proof.graduation
  const r = await cr.tx(g.pool_create_signature)
  if (!r.ok) return [F(UNVERIFIABLE, 'creation_tx_unavailable')]
  if (r.result == null) return [F(UNVERIFIABLE, 'creation_tx_not_found')]
  const tx = r.result
  const c = creationOf(tx, { pool: proof.pool, mint: proof.mint })
  if (!c.ok) return [F(c.reason === 'unreadable' ? UNVERIFIABLE : MISMATCH, 'creation_' + c.reason)]
  const f = []
  const cr0 = c.creation
  if (cr0.pool_create_signature !== g.pool_create_signature) f.push(F(MISMATCH, 'creation_signature_differs'))
  if (cr0.base_vault !== proof.base_vault || cr0.quote_vault !== proof.quote_vault) f.push(F(MISMATCH, 'vaults_differ'))
  if (cr0.b_mig !== g.b_mig || cr0.q_mig !== g.q_mig) f.push(F(MISMATCH, 'baseline_differs'))
  if (cr0.slot !== g.slot || cr0.block_time !== g.block_time) f.push(F(MISMATCH, 'graduation_time_differs'))
  if (cr0.vault_moves.length) f.push(F(MISMATCH, 'baseline_traded'))
  // CreatePool must be called by pump.fun's migration (an ancestor instruction of the pump.fun program)
  const tree = instructionTree(tx) || []
  const byId = new Map(tree.map((n) => [n.id, n]))
  const migrated = tree.some((n) => n.program === PUMPSWAP_PROGRAM && n.data && n.data.length >= 8 && n.data.subarray(0, 8).toString('hex') === CREATE_POOL_DISC &&
    n.accounts.includes(proof.pool) && n.path.some((a) => byId.get(a) && byId.get(a).program === PUMP_FUN_PROGRAM))
  if (!migrated) f.push(F(MISMATCH, 'not_pump_migration'))
  if (proof.capture && typeof proof.capture.signature === 'string' && proof.capture.signature !== g.pool_create_signature) {
    const cap = await cr.tx(proof.capture.signature)
    if (!cap.ok || cap.result == null) f.push(F(UNVERIFIABLE, 'capture_tx_unavailable'))
    else if (!(cap.result.slot >= g.slot)) f.push(F(MISMATCH, 'capture_before_creation'))
  }
  return f
}

/** STATE of one read: both vaults after vault_last_sig; with deep, the newest successful vault signature at the slot. */
async function stateOfRead (cr, proof, x, deep) {
  const f = []
  const r = x.read
  const sides = [['base', proof.base_vault, r.b], ['quote', proof.quote_vault, r.q]]
  for (const [side, vault, claimed] of sides) {
    const where = at(x) + '.' + side
    const ls = r.vault_last_sig && r.vault_last_sig[side]
    const sig = ls && typeof ls === 'object' ? ls.signature : ls
    const why = ls && ['rpc_error', 'not_found_within_pages'].includes(ls.reason) ? ':' + ls.reason : ''
    if (typeof sig !== 'string' || !sig) { f.push(F(UNVERIFIABLE, 'vault_last_sig_missing' + why, { at: where })); continue }
    const t = await cr.tx(sig)
    if (!t.ok) { f.push(F(UNVERIFIABLE, 'vault_tx_unavailable', { at: where })); continue }
    if (t.result == null) { f.push(F(UNVERIFIABLE, 'vault_tx_not_found', { at: where })); continue }
    if (t.result.meta && t.result.meta.err != null) { f.push(F(MISMATCH, 'vault_last_sig_failed', { at: where })); continue }
    if (!(t.result.slot <= r.slot)) { f.push(F(MISMATCH, 'vault_last_sig_after_read', { at: where })); continue }
    const amt = postAmountOf(t.result, vault)
    if (amt == null) { f.push(F(UNVERIFIABLE, 'vault_balance_absent', { at: where })); continue }
    if (!deep) { f.push(amt === claimed ? F(CNP, 'not_deep', { at: where }) : F(UNVERIFIABLE, 'balance_differs_without_deep', { at: where })); continue }
    if (amt !== claimed) { f.push(F(MISMATCH, 'balance_differs', { at: where, caveat: DEEP_CAVEAT })); continue }
    const cur = await cr.cursorAfter(r.slot)
    if (!cur.ok) { f.push(F(UNVERIFIABLE, 'cursor_unavailable', { at: where })); continue }
    const list = await cr.sigsBefore(vault, cur.result.signature)
    if (!list.ok || !Array.isArray(list.result)) { f.push(F(UNVERIFIABLE, 'vault_signatures_unavailable', { at: where })); continue }
    if (list.result.some((s) => !s || !(s.slot <= r.slot))) { f.push(F(UNVERIFIABLE, 'cursor_not_honoured', { at: where })); continue }
    const blockOrder = new Map()
    let ord = orderedSignatures(list.result)
    let newest = (ord.list || ord.partial).find((s) => s.err == null)
    while (!newest && ord.ambiguous != null) {
      const next = await orderNextSlot(cr, list.result, blockOrder, ord)
      if (!next) break
      ord = next
      newest = (ord.list || ord.partial).find((s) => s.err == null)
    }
    if (!newest && ord.ambiguous != null) { f.push(F(UNVERIFIABLE, 'same_slot_order_unknown', { at: where })); continue }
    if (!newest) { f.push(F(UNVERIFIABLE, 'no_successful_signature_listed', { at: where })); continue }
    if (newest.signature !== sig) f.push(F(MISMATCH, 'later_signature_before_read', { at: where, caveat: DEEP_CAVEAT }))
  }
  return f
}

/**
 * One transaction of the Pyth walk against the claimed print: [] (the post that set it), a finding, or null (not a post of a
 * print at least as new as the claimed one: walk on). The same rule for both ways of walking.
 */
function pythStep (t, account, p, x) {
  const pr = pythPostRead(t, account)
  if (!pr) return null
  if (pr.undecodable) return [F(UNVERIFIABLE, pr.undecodable, { at: at(x) })]
  const post = pr.post
  // a successful post of an OLDER print may leave the account unchanged (the program keeps the newest publish time):
  // walk past it; a NEWER print posted at or before the slot means the account could not hold the claimed one
  if (post.publish_time < p.publish_time) return null
  if (post.publish_time > p.publish_time) return [F(MISMATCH, 'newer_pyth_post_before_read', { at: at(x), caveat: DEEP_CAVEAT })]
  const same = post.price === p.price && post.conf === p.conf && post.expo === p.expo
  return same ? [] : [F(MISMATCH, 'pyth_print_differs', { at: at(x), caveat: DEEP_CAVEAT })]
}

/**
 * v5: the walk over full-transaction pages. -> the findings, or null when the pages cannot be used as the account's history at
 * or before the read (then the signature walk runs; it never changes what the walk would answer, only what it costs).
 */
export async function pythByPages (cr, x, account) {
  const r = x.read
  const p = r.pyth
  const seen = new Set()
  let token = null, opened = 0, last = null
  for (;;) {
    const res = await cr.txPage(account, r.slot, token)
    if (!res.ok || !res.result || !Array.isArray(res.result.data) || !res.result.data.length) return null
    for (const t of res.result.data) {
      const sig = t && t.transaction && Array.isArray(t.transaction.signatures) ? t.transaction.signatures[0] : null
      if (!t || !t.meta || !Number.isInteger(t.slot) || !Number.isInteger(t.transactionIndex) || typeof sig !== 'string' || !(t.slot <= r.slot) || seen.has(sig)) return null
      if (last && !(t.slot < last.slot || (t.slot === last.slot && t.transactionIndex < last.index))) return null
      seen.add(sig)
      last = { slot: t.slot, index: t.transactionIndex }
    }
    for (const t of res.result.data) {
      if (t.meta.err != null) continue
      if (++opened > PYTH_TX_CAP) return [F(UNVERIFIABLE, 'pyth_post_beyond_cap', { at: at(x) })]
      const step = pythStep(t, account, p, x)
      if (step) return step
    }
    token = res.result.paginationToken
    if (typeof token !== 'string' || !token) return null
  }
}

/** PYTH of one read: walk the Pyth account's successful transactions back from the read's slot to the newest post. */
export async function pythOfRead (cr, x, account) {
  const r = x.read
  const p = r.pyth
  if (!p || typeof p.price !== 'string' || typeof p.conf !== 'string' || !Number.isInteger(p.expo) || !Number.isInteger(p.publish_time)) return [F(UNVERIFIABLE, 'pyth_print_missing', { at: at(x) })]
  if (cr.txPage) { const byPages = await pythByPages(cr, x, account); if (byPages) return byPages }
  const cur = await cr.cursorAfter(r.slot)
  if (!cur.ok) return [F(UNVERIFIABLE, 'cursor_unavailable', { at: at(x) })]
  let cursor = cur.result.signature
  let opened = 0
  for (let page = 0; page < PYTH_SIG_PAGE_MAX; page++) {
    const list = await cr.sigsBefore(account, cursor)
    if (!list.ok || !Array.isArray(list.result)) return [F(UNVERIFIABLE, 'pyth_signatures_unavailable', { at: at(x) })]
    if (!list.result.length) return [F(UNVERIFIABLE, 'pyth_post_not_found', { at: at(x) })]
    if (list.result.some((s) => !s || !(s.slot <= r.slot))) return [F(UNVERIFIABLE, 'cursor_not_honoured', { at: at(x) })]
    const blockOrder = new Map()
    let ord = orderedSignatures(list.result)
    for (let i = 0; ; ord = await orderNextSlot(cr, list.result, blockOrder, ord)) {
      if (!ord) return [F(UNVERIFIABLE, 'same_slot_order_unknown', { at: at(x) })]
      // the prefix before an ambiguous slot is the same in every ordering, so the walk resumes where it stopped
      const seq = ord.list || ord.partial
      for (; i < seq.length; i++) {
        const s = seq[i]
        if (s.err != null) continue
        if (++opened > PYTH_TX_CAP) return [F(UNVERIFIABLE, 'pyth_post_beyond_cap', { at: at(x) })]
        const t = await cr.tx(s.signature)
        if (!t.ok || t.result == null) return [F(UNVERIFIABLE, 'pyth_tx_unavailable', { at: at(x) })]
        const step = pythStep(t.result, account, p, x)
        if (step) return step
      }
      if (ord.ambiguous == null) break
    }
    cursor = list.result[list.result.length - 1].signature
  }
  return [F(UNVERIFIABLE, 'pyth_post_beyond_cap', { at: at(x), bound: 'pages' })]
}

async function checkLotteryChain (cr, proof) {
  const sel = proof.selection
  if (!isObj(sel) || !Number.isInteger(sel.entropy_slot) || typeof sel.entropy_blockhash !== 'string') return [F(UNVERIFIABLE, 'missing:selection.entropy')]
  const start = dayStartS(sel.day)
  const S = sel.entropy_slot
  const t = await cr.blockTime(S)
  if (!t.ok || !Number.isInteger(t.result)) return [F(UNVERIFIABLE, 'entropy_block_time_unavailable')]
  const f = []
  if (!(t.result >= start)) f.push(F(MISMATCH, 'entropy_slot_before_day'))
  const prev = await cr.blocks(Math.max(0, S - PREV_SLOT_LOOKBACK), S - 1)
  if (!prev.ok || !Array.isArray(prev.result)) f.push(F(UNVERIFIABLE, 'entropy_prev_unavailable'))
  else if (!prev.result.length) f.push(F(UNVERIFIABLE, 'entropy_prev_beyond_lookback'))
  else {
    const pt = await cr.blockTime(prev.result[prev.result.length - 1])
    if (!pt.ok || !Number.isInteger(pt.result)) f.push(F(UNVERIFIABLE, 'entropy_prev_block_time_unavailable'))
    else if (!(pt.result < start)) f.push(F(MISMATCH, 'entropy_slot_not_first_of_day'))
  }
  const bh = await cr.blockhash(S)
  if (!bh.ok || !bh.result || typeof bh.result.blockhash !== 'string') f.push(F(UNVERIFIABLE, 'entropy_block_unavailable'))
  else if (bh.result.blockhash !== sel.entropy_blockhash) f.push(F(MISMATCH, 'entropy_blockhash_differs'))
  return f
}

async function chainFindings (chain, proof, deep) {
  const cr = chainReader(chain)
  const out = { SLOTS: await checkSlots(cr, proof), ORIGIN: await checkOriginChain(cr, proof), STATE: [], PYTH: [], LOTTERY: await checkLotteryChain(cr, proof) }
  const account = (proof.rule && proof.rule.pyth_sol_usd_account) || PYTH_SOL_USD_ACCOUNT
  for (const x of readsToCheck(proof)) {
    if (!x.inWindow) continue
    // v7: a read the recomputation uses but whose slot is not an integer cannot be looked up on the chain; it is named, never
    // skipped (v6 and before dropped it here and in SLOTS, so a forged slot-less read left every chain item MATCH)
    if (x.slotless) {
      out.STATE.push(F(UNVERIFIABLE, 'read_without_slot', { at: at(x) }))
      if (x.needsPyth) out.PYTH.push(F(UNVERIFIABLE, 'read_without_slot', { at: at(x) }))
      continue
    }
    for (const f of await stateOfRead(cr, proof, x, deep)) out.STATE.push(f)
    if (x.needsPyth) for (const f of await pythOfRead(cr, x, account)) out.PYTH.push(f)
  }
  return out
}

/** Several chains: an item is what they all say; chains that disagree make it UNVERIFIABLE. */
function mergeChains (perChain, names) {
  const out = {}
  for (const item of CHAIN_ITEMS) {
    const views = perChain.map((c) => itemOf(item, c[item]))
    const v0 = views[0]
    out[item] = views.every((v) => v.verdict === v0.verdict && v.reason === v0.reason)
      ? perChain[0][item]
      : [F(UNVERIFIABLE, 'rpc_disagree', { views: views.map((v, i) => names[i] + ':' + v.verdict + (v.reason ? '(' + v.reason + ')' : '')) })]
  }
  return out
}

/**
 * Verify one proof. -> { version, market_id, verdict, exit, outcome: { claimed, recomputed }, deep, rpcs, items: [...] }
 * The verdict is the worst required item (MISMATCH > UNVERIFIABLE > CONSISTENT_NOT_PROVEN > MATCH); NOT_APPLICABLE items
 * do not count. Never throws on a malformed proof: it answers UNVERIFIABLE with the missing field named.
 */
export async function verifyProof (proof, { chains = [], seedDocOf = null, journal = null, deep = false, published = PUBLISHED_RULE_HASHES } = {}) {
  const findings = {}
  findings.PROOF = checkProof(proof)
  const usable = !findings.PROOF.some((f) => f.v === UNVERIFIABLE)
  if (!usable) {
    const items = [itemOf('PROOF', findings.PROOF)]
    return { version: VERIFY_VERSION, market_id: proof && proof.market_id, verdict: UNVERIFIABLE, exit: EXIT[UNVERIFIABLE], outcome: null, deep, rpcs: chains.map((c) => c.name), items }
  }
  const rule = proof.rule
  findings.RULE = checkRule(proof, published)
  const ruleOk = !findings.RULE.length
  const guard = (fn) => { try { return fn() } catch (e) { return [F(UNVERIFIABLE, 'not_computable', { detail: String(e && e.message).slice(0, 120) })] } }
  findings.OUTCOME = ruleOk ? guard(() => checkOutcome(proof)) : [F(UNVERIFIABLE, 'rule_not_trusted')]
  findings.OPEN = ruleOk ? guard(() => checkOpen(proof, rule)) : [F(UNVERIFIABLE, 'rule_not_trusted')]
  findings.WINDOW = ruleOk ? guard(() => checkWindow(proof, rule)) : [F(UNVERIFIABLE, 'rule_not_trusted')]
  findings.COMMIT = await checkCommit(proof, journal, rule)
  const lotteryOff = await checkLotteryOffline(proof, seedDocOf)
  const originOff = guard(() => checkOriginOffline(proof))
  let chainF
  if (!chains.length) chainF = Object.fromEntries(CHAIN_ITEMS.map((k) => [k, [F(UNVERIFIABLE, 'no_rpc')]]))
  else {
    const per = []
    for (const c of chains) {
      try { per.push(await chainFindings(c, proof, deep)) } catch (e) { per.push(Object.fromEntries(CHAIN_ITEMS.map((k) => [k, [F(UNVERIFIABLE, 'not_computable', { detail: String(e && e.message).slice(0, 120) })]]))) }
    }
    chainF = per.length === 1 ? per[0] : mergeChains(per, chains.map((c) => c.name))
  }
  findings.SLOTS = chainF.SLOTS
  findings.ORIGIN = [...originOff, ...chainF.ORIGIN]
  findings.STATE = chainF.STATE
  findings.PYTH = chainF.PYTH
  findings.LOTTERY = [...lotteryOff, ...chainF.LOTTERY]
  // shadow carries no calls: the scoring items have nothing to check, and saying so is not a pass
  for (const k of ['EXCLUSIONS', 'SCORE', 'SEAL']) {
    const v = k === 'SCORE' || k === 'SEAL' ? proof.scoring : proof.exclusions
    findings[k] = v == null ? [F(NA, 'shadow_no_calls')] : [F(UNVERIFIABLE, 'not_checked_by_' + VERIFY_VERSION)]
  }
  findings.ANCHOR = [F(NA, 'anchor_after_submission')]
  const items = ITEMS.map((k) => itemOf(k, findings[k] || []))
  const verdict = worstOf(items.map((i) => i.verdict))
  let recomputed = null
  try { const r = recomputeOutcome(proof); recomputed = r.error ? null : r.outcome } catch { recomputed = null }
  return {
    version: VERIFY_VERSION, market_id: proof.market_id, proof_hash: proof.proof_hash, verdict, exit: EXIT[verdict],
    outcome: { claimed: proof.verdict && proof.verdict.outcome, recomputed }, deep, rpcs: chains.map((c) => c.name), items,
  }
}

/** One line per item, for a terminal. */
export function formatReport (rep) {
  const lines = []
  lines.push('fate-verify ' + VERIFY_VERSION + '  ' + (rep.market_id || '?') + (rep.deep ? '  --deep' : ''))
  lines.push('  rpc: ' + (rep.rpcs.length ? rep.rpcs.join(', ') + (rep.rpcs.length === 1 ? '  (single source)' : '') : 'none'))
  for (const it of rep.items) {
    const extra = it.findings.filter((f) => f.v === it.verdict && f.at).map((f) => f.at)
    const cav = it.findings.find((f) => f.caveat)
    lines.push('  ' + it.item.padEnd(10) + ' ' + it.verdict + (it.reason ? '  ' + it.reason : '') + (extra.length ? '  [' + extra.slice(0, 6).join(', ') + (extra.length > 6 ? ', ...' : '') + ']' : '') + (cav && it.verdict === MISMATCH ? '  (' + cav.caveat + ')' : ''))
  }
  if (rep.outcome) lines.push('  outcome: claimed ' + rep.outcome.claimed + ', recomputed ' + (rep.outcome.recomputed ?? 'n/a'))
  lines.push('VERDICT ' + rep.verdict + (rep.verdict === MATCH && rep.rpcs.length ? ' against ' + rep.rpcs.join(', ') : ''))
  return lines.join('\n')
}

