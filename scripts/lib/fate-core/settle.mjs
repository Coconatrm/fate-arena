// scripts/lib/fate-core/settle.mjs - the outcome of one per-coin market (TZ v0.7 sections 3.0-3.3, 4.10).
//
// The question is the pool's STATE at the 24 h mark, measured by five jittered reads around migrated_at + 86400; the
// outcome is the medoid read put through the integer rule rug_v2/sol. What happened before the close window or after it
// does not enter: the functions here only ever see the close reads.
//
// Times are integer seconds (the proof's unit). Raw reserves are decimal strings or BigInt. A read object is what the tick
// stores (TZ 3.4 reads.close[]): { target_index, attempt, status, slot, block_time, b, q, pyth: { price, expo, conf,
// publish_time, status? }, vault_null?: { base, quote, second_rpc_null, close_signature } }.
//
// Base-port: pending - Fate is Solana-only for now, the rule core is chain-agnostic.

import crypto from 'node:crypto'
import { u64, parseDecimal, cmpFrac, hexBytes, requireInt } from './num.mjs'
import { RULE_DRAFT } from './rule.mjs'

export const MARK_S = 86400

// ── the integer rule (TZ 3.1) ────────────────────────────────────────────────────────────────────────────────────────
/** SOL/USD of a Pyth print as an exact fraction: { num, den } with price * 10^expo = num / den. */
export function pythUsd (pyth) {
  const price = pyth && (typeof pyth.price === 'bigint' ? pyth.price : (typeof pyth.price === 'string' && /^-?\d+$/.test(pyth.price) ? BigInt(pyth.price) : null))
  if (price == null || !Number.isInteger(pyth.expo) || pyth.expo > 0 || pyth.expo < -20) return null
  return { num: price, den: 10n ** BigInt(-pyth.expo) }
}

/** 2 * q (lamports) * SOL (USD) compared with usd: -1, 0, 1. Exact. */
export function cmpLiquidityUsd (q, sol, usd) {
  const u = parseDecimal(usd)
  return cmpFrac(2n * q * sol.num, 1_000_000_000n * sol.den, u.num, u.den)
}

/**
 * The rule on one state against the baseline. sol may be null (Pyth not usable): liquidity_floor is then null.
 * DEAD = death_return_90 || liquidity_delta || liquidity_floor.
 */
export function ruleVerdict ({ bMig, qMig, b24, q24, sol }, rule = RULE_DRAFT) {
  const bm = u64(bMig), qm = u64(qMig), b = u64(b24), q = u64(q24)
  if (bm == null || qm == null || b == null || q == null || bm === 0n || qm === 0n) throw new Error('ruleVerdict: raw u64 reserves required, baseline non-zero')
  const deathReturn = BigInt(rule.death_return_num) * q * bm <= qm * b
  const liquidityDelta = BigInt(rule.liquidity_delta_num) * q <= qm
  const liquidityFloor = sol ? cmpLiquidityUsd(q, sol, rule.liquidity_floor_usd) <= 0 : null
  const dead = deathReturn || liquidityDelta || liquidityFloor === true
  return { death_return_90: deathReturn, liquidity_delta: liquidityDelta, liquidity_floor: liquidityFloor, outcome: dead ? 'DEAD' : (liquidityFloor === null ? null : 'ALIVE') }
}

// ── Pyth (TZ 3.2) ───────────────────────────────────────────────────────────────────────────────────────────────────
/** Is the Pyth print of a read usable at its slot time? -> null when it is, else the reason. */
export function pythProblem (pyth, blockTime, rule = RULE_DRAFT) {
  const sol = pythUsd(pyth)
  if (!sol || sol.num <= 0n) return 'pyth_unreadable'
  if (pyth.status != null && pyth.status !== 'trading') return 'pyth_status'
  if (!Number.isInteger(pyth.publish_time) || !Number.isInteger(blockTime)) return 'pyth_unreadable'
  if (blockTime - pyth.publish_time > rule.pyth_max_age_s) return 'stale_pyth'
  const conf = typeof pyth.conf === 'string' && /^\d+$/.test(pyth.conf) ? BigInt(pyth.conf) : null
  if (conf == null) return 'pyth_unreadable'
  const r = parseDecimal(rule.pyth_max_conf_ratio)
  if (conf * r.den > sol.num * r.num) return 'stale_pyth'        // conf / price > 1 %
  return null
}

// ── schedule (TZ 3.3) ───────────────────────────────────────────────────────────────────────────────────────────────
/** close_jitter_v1: j_i = (u64be(sha256(close_seed || u8(i))[0..8]) mod (2J + 1)) - J, i = 0..4. Seed: 32 bytes. */
export function closeJitter (seed, J = RULE_DRAFT.close_jitter_s, n = 5) {
  const s = Buffer.isBuffer(seed) ? seed : hexBytes(seed, 32)
  if (!s || s.length !== 32) throw new Error('close_seed is exactly 32 bytes')
  if (!(Number.isInteger(J) && J >= 0 && 2 * J < 300)) throw new Error('invariant 2J < 300 broken')
  const out = []
  for (let i = 0; i < n; i++) {
    const h = crypto.createHash('sha256').update(Buffer.concat([s, Buffer.from([i])])).digest()
    out.push(Number(h.readBigUInt64BE(0) % BigInt(2 * J + 1)) - J)
  }
  return out
}

/** The five close targets of a market, in seconds: migrated_at + 86400 + close_offsets_s[i] + j_i. */
export function closeTargets (migratedAtS, seed, rule = RULE_DRAFT) {
  requireInt('migratedAtS', migratedAtS)
  const j = closeJitter(seed, rule.close_jitter_s, rule.close_offsets_s.length)
  return { jitter: j, targets: rule.close_offsets_s.map((o, i) => migratedAtS + MARK_S + requireInt('close_offsets_s[' + i + ']', o) + j[i]) }
}
export const openTargets = (tOpenS, rule = RULE_DRAFT) => rule.open_offsets_s.map((o, i) => requireInt('tOpenS', tOpenS) + requireInt('open_offsets_s[' + i + ']', o))
export const closeSeedCommit = (seedHex) => crypto.createHash('sha256').update(hexBytes(seedHex, 32)).digest('hex')
/** The moment after which a market with fewer than close_min valid reads is VOID. */
export const voidAt = (migratedAtS, rule = RULE_DRAFT) => requireInt('migratedAtS', migratedAtS) + MARK_S + requireInt('rule.void_after_s', rule.void_after_s, 0)
/** The end of the last close window (+600 + J + 120): before it, only the seed hash is public. */
export const lastWindowEnd = (migratedAtS, rule = RULE_DRAFT) => requireInt('migratedAtS', migratedAtS) + MARK_S +
  requireInt('rule.close_offsets_s[last]', rule.close_offsets_s[rule.close_offsets_s.length - 1]) + requireInt('rule.close_jitter_s', rule.close_jitter_s, 0) + requireInt('rule.valid_window_s[1]', rule.valid_window_s[1], 0)
export const inWindow = (blockTime, target, rule = RULE_DRAFT) => Number.isInteger(blockTime) && Number.isInteger(target) && blockTime >= target + rule.valid_window_s[0] && blockTime <= target + rule.valid_window_s[1]

// ── reads ───────────────────────────────────────────────────────────────────────────────────────────────────────────
const OK_STATUSES = new Set(['ok', 'pyth_stale_but_decisive', 'stale_pyth'])

/**
 * One close read against the baseline: { valid, status, b, q, sol, verdict }. A read whose Pyth is unusable stays valid
 * only when it is decisive without the floor (q = 0, or the first two conditions): status pyth_stale_but_decisive.
 * A null vault is a closed pool only with a second independent RPC AND the close-account transaction; otherwise invalid.
 */
export function classifyCloseRead (read, base, rule = RULE_DRAFT) {
  const bad = (status) => ({ valid: false, status, b: null, q: null, sol: null, verdict: null })
  if (!read || !OK_STATUSES.has(read.status)) return bad(read && read.status ? read.status : 'missing')
  let b = u64(read.b), q = u64(read.q)
  const vn = read.vault_null
  if (vn && (vn.base || vn.quote)) {
    if (vn.second_rpc_null !== true || typeof vn.close_signature !== 'string' || !vn.close_signature) return bad('vault_null_unconfirmed')
    b = 0n; q = 0n
  }
  if (b == null || q == null) return bad('reserves_unreadable')
  const problem = pythProblem(read.pyth, read.block_time, rule)
  const sol = problem ? null : pythUsd(read.pyth)
  const v = ruleVerdict({ bMig: base.b_mig, qMig: base.q_mig, b24: b, q24: q, sol }, rule)
  if (problem) {
    if (q === 0n || v.death_return_90 || v.liquidity_delta) return { valid: true, status: 'pyth_stale_but_decisive', b, q, sol: null, verdict: v }
    return bad(problem)
  }
  return { valid: true, status: 'ok', b, q, sol, verdict: v }
}

/**
 * The valid close read of each target: a read counts only for its own target_index, inside its own window, once; slots of
 * different targets differ (a duplicate tick or a read good for two targets counts once). Reads are taken in (target_index,
 * attempt, slot) order and the first valid one per target wins.
 * -> { perTarget: [ { read, index, classified } | null ], valid: [ ...same, non-null ], rejected: [ { index, reason } ] }
 */
export function assignCloseReads (reads, targets, base, rule = RULE_DRAFT) {
  const order = reads.map((r, index) => ({ r, index })).sort((x, y) =>
    (x.r.target_index - y.r.target_index) || ((x.r.attempt || 0) - (y.r.attempt || 0)) || ((x.r.slot || 0) - (y.r.slot || 0)) || (x.index - y.index))
  const perTarget = targets.map(() => null)
  const usedSlots = new Set()
  const rejected = []
  for (const { r, index } of order) {
    const ti = r.target_index
    if (!Number.isInteger(ti) || ti < 0 || ti >= targets.length) { rejected.push({ index, reason: 'no_target' }); continue }
    if (perTarget[ti]) { rejected.push({ index, reason: 'target_already_read' }); continue }
    if (!inWindow(r.block_time, targets[ti], rule)) { rejected.push({ index, reason: 'outside_window' }); continue }
    if (usedSlots.has(r.slot)) { rejected.push({ index, reason: 'slot_reused' }); continue }
    const c = classifyCloseRead(r, base, rule)
    if (!c.valid) { rejected.push({ index, reason: c.status }); continue }
    perTarget[ti] = { read: r, index, classified: c }
    usedSlots.add(r.slot)
  }
  return { perTarget, valid: perTarget.filter(Boolean), rejected }
}

/** Price in SOL of a classified read as a fraction q/b (an emptied pool is price 0). */
const priceOf = (c) => (c.b === 0n ? { n: 0n, d: 1n } : { n: c.q, d: c.b })

/**
 * The medoid of valid reads: sorted by price in SOL (ties by slot), the latest read (highest slot) dropped when the count
 * is even, then the middle one. Its b, q and SOL go into the rule together: no synthetic state.
 */
export function medoidOf (valid) {
  if (!valid.length) return null
  let pool = valid.slice()
  if (pool.length % 2 === 0) {
    let latest = 0
    for (let i = 1; i < pool.length; i++) if (pool[i].read.slot > pool[latest].read.slot) latest = i
    pool = pool.filter((_, i) => i !== latest)
  }
  pool.sort((x, y) => {
    const a = priceOf(x.classified), b = priceOf(y.classified)
    return cmpFrac(a.n, a.d, b.n, b.d) || (x.read.slot - y.read.slot)
  })
  return pool[(pool.length - 1) >> 1]
}

/**
 * The state of a market at `nowS`:
 *   { status: 'pending' } before the last close window ends (or later, while fewer than close_min reads and before voidAt,
 *     or while the seed is not revealed yet: then reveal_due is true);
 *   { status: 'VOID', reason } - close_seed_lost (no seed, or a seed that is not the committed one), reads_insufficient
 *     (fewer than close_min valid reads at voidAt), seed_not_revealed (no reveal by voidAt);
 *   { status: 'settled', outcome: 'DEAD' | 'ALIVE', medoid, verdict, ... }.
 * input: { migratedAtS, base: { b_mig, q_mig }, closeSeed (hex|null), closeSeedSha256, revealedAtS (null = not revealed),
 *          reads: close reads }
 */
export function settleMarket ({ migratedAtS, base, closeSeed, closeSeedSha256, revealedAtS = null, reads = [] }, nowS, rule = RULE_DRAFT) {
  requireInt('nowS', nowS)
  if (revealedAtS !== null) requireInt('revealedAtS', revealedAtS)
  requireInt('rule.close_min', rule.close_min, 1)
  const vAt = voidAt(migratedAtS, rule)
  if (!closeSeed || !hexBytes(closeSeed, 32) || closeSeedCommit(closeSeed) !== closeSeedSha256) return { status: 'VOID', reason: 'close_seed_lost' }
  const { jitter, targets } = closeTargets(migratedAtS, closeSeed, rule)
  const a = assignCloseReads(reads, targets, base, rule)
  const common = { targets, jitter, valid_reads: a.valid.length, rejected: a.rejected }
  if (nowS >= vAt && (revealedAtS == null || revealedAtS > vAt)) return { status: 'VOID', reason: a.valid.length < rule.close_min ? 'reads_insufficient' : 'seed_not_revealed', ...common }
  if (a.valid.length < rule.close_min) return nowS >= vAt ? { status: 'VOID', reason: 'reads_insufficient', ...common } : { status: 'pending', ...common }
  if (nowS <= lastWindowEnd(migratedAtS, rule)) return { status: 'pending', ...common }
  // TZ 3.3: an outcome exists only together with the revealed seed - until the reveal it is pending, never settled
  if (revealedAtS === null || revealedAtS > nowS) return { status: 'pending', reveal_due: true, ...common }
  const m = medoidOf(a.valid)
  return { status: 'settled', outcome: m.classified.verdict.outcome, medoid: m.index, medoid_target: m.read.target_index, verdict: m.classified.verdict, ...common }
}

// ── open reads and gates (TZ 1.2 items 3-4, 3.3) ────────────────────────────────────────────────────────────────────
/** Valid open reads: own target window, reserves non-zero, Pyth usable. -> { valid: [read], sol_open, problems } */
export function openReadsOf (reads, tOpenS, rule = RULE_DRAFT) {
  const targets = openTargets(tOpenS, rule)
  const valid = []
  const usedTargets = new Set(), usedSlots = new Set()
  const sorted = reads.map((r, i) => ({ r, i })).sort((x, y) => (x.r.offset - y.r.offset) || ((x.r.attempt || 0) - (y.r.attempt || 0)) || (x.i - y.i))
  for (const { r } of sorted) {
    const ti = rule.open_offsets_s.indexOf(r.offset)
    if (ti < 0 || usedTargets.has(ti) || usedSlots.has(r.slot) || r.status !== 'ok') continue
    if (!inWindow(r.block_time, targets[ti], rule)) continue
    const b = u64(r.b), q = u64(r.q)
    if (b == null || q == null || b === 0n || q === 0n) continue
    if (pythProblem(r.pyth, r.block_time, rule)) continue
    usedTargets.add(ti); usedSlots.add(r.slot)
    valid.push(r)
  }
  return { valid, sol_open: valid.length ? pythUsd(valid[0].pyth) : null }
}

/** Pool liquidity at graduation 2 * q_mig * SOL_open >= min_grad_liq_usd (TZ 1.2 item 3), exact. */
export const passesGradFloor = (qMig, solOpen, rule = RULE_DRAFT) => cmpLiquidityUsd(u64(qMig), solOpen, rule.min_grad_liq_usd) >= 0

/** Open deviation gate P_open / P_mig in [0.25, 2] (TZ 1.2 item 4), P = q / b, exact. */
export function passesOpenDeviation ({ bMig, qMig, bOpen, qOpen }, rule = RULE_DRAFT) {
  const lo = parseDecimal(rule.open_deviation[0]), hi = parseDecimal(rule.open_deviation[1])
  const n = u64(qOpen) * u64(bMig), d = u64(bOpen) * u64(qMig)
  return cmpFrac(n, d, lo.num, lo.den) >= 0 && cmpFrac(n, d, hi.num, hi.den) <= 0
}
