// scripts/lib/fate-core/score.mjs - calls, the score brier_v1 and the Death count market (TZ v0.7 sections 4.2, 4.4, 4.5).
//
// Every probability is on the call grid: two decimals in [0.05, 0.95], handled as an integer number of hundredths. A p
// outside the range is REFUSED (p_out_of_range), never clamped; a p off the grid is refused (p_off_grid). The memory m is
// different: it is the market's reference share, put on the grid by "round2_then_range" (round to two decimals, then into
// [0.05, 0.95]) so a copy of the memory scores exactly 0.
//   a = (m - y)^2 - (p - y)^2, y = 1 when the event happened (DEAD on a coin, OVER on a Death count); points = round(1000 a).
// With m and p in hundredths, 10^4 * a is an integer, so a is exact (four decimals) and points are exact too.
//
// Base-port: pending - Fate is Solana-only for now, the rule core is chain-agnostic.

import { parseDecimal, roundHalfAway, fixed, cmpFrac } from './num.mjs'
import { RULE_DRAFT } from './rule.mjs'

export const SIDES = Object.freeze({ per_coin: Object.freeze(['ALIVE', 'DEAD', 'ABSTAIN']), death_count: Object.freeze(['OVER', 'UNDER', 'ABSTAIN']) })
const EVENT_SIDE = { per_coin: 'DEAD', death_count: 'OVER' }
export const OUTCOMES = Object.freeze({ per_coin: Object.freeze(['DEAD', 'ALIVE', 'VOID']), death_count: Object.freeze(['OVER', 'UNDER', 'VOID']) })

const hundredthsRange = (rule) => rule.scoring.p_range.map((x) => { const d = parseDecimal(x); return Number(d.num * 100n / d.den) })

/** A probability on the call grid -> { ok, h (hundredths) } | { ok: false, reason: 'p_out_of_range' | 'p_off_grid' | 'p_unreadable' }. */
export function gridP (p, rule = RULE_DRAFT) {
  const d = parseDecimal(p)
  if (!d) return { ok: false, reason: 'p_unreadable' }
  const [lo, hi] = hundredthsRange(rule)
  if (cmpFrac(d.num, d.den, BigInt(lo), 100n) < 0 || cmpFrac(d.num, d.den, BigInt(hi), 100n) > 0) return { ok: false, reason: 'p_out_of_range' }
  if ((d.num * 100n) % d.den !== 0n) return { ok: false, reason: 'p_off_grid' }
  return { ok: true, h: Number(d.num * 100n / d.den) }
}

/**
 * A call as submitted -> { ok: true, side, p_h (hundredths, null for ABSTAIN), p_source: 'given' | 'default' | null }
 * or { ok: false, reason }. kind: 'per_coin' | 'death_count'. Without p a non-abstain call takes the no-confidence default.
 * side must agree with p: the event side when p > 0.50, the other when p < 0.50, either at exactly 0.50.
 */
export function validateCall ({ kind, side, p = null }, rule = RULE_DRAFT) {
  const sides = SIDES[kind]
  if (!sides) return { ok: false, reason: 'bad_kind' }
  if (!sides.includes(side)) return { ok: false, reason: 'bad_side' }
  if (side === 'ABSTAIN') return p == null ? { ok: true, side, p_h: null, p_source: null } : { ok: false, reason: 'abstain_with_p' }
  let h, src
  if (p == null) {
    const g = gridP(rule.scoring.default_p && rule.scoring.default_p[side], rule)
    if (!g.ok) return { ok: false, reason: 'default_p_invalid' }
    h = g.h; src = 'default'
  } else {
    const g = gridP(p, rule)
    if (!g.ok) return { ok: false, reason: g.reason }
    h = g.h; src = 'given'
  }
  const ev = EVENT_SIDE[kind]
  if ((h > 50 && side !== ev) || (h < 50 && side === ev)) return { ok: false, reason: 'side_mismatch' }
  return { ok: true, side, p_h: h, p_source: src }
}

/** m_scored: the memory share rounded to two decimals (halves up), then into the p range. -> hundredths */
export function mScoredH (m, rule = RULE_DRAFT) {
  const d = parseDecimal(m)
  if (!d || d.num < 0n || d.num > d.den) throw new Error('m is a share in [0, 1]')
  const h = Number(roundHalfAway(d.num * 100n, d.den))
  const [lo, hi] = hundredthsRange(rule)
  return Math.min(hi, Math.max(lo, h))
}
export const mScored = (m, rule = RULE_DRAFT) => fixed(BigInt(mScoredH(m, rule)), 2)

/** brier_v1 skill of one call: { a: "0.0000", a_e4, points }. pH, mH in hundredths; y in {0, 1}. */
export function brierV1 ({ pH, mH, y }) {
  if (![pH, mH].every(Number.isInteger) || (y !== 0 && y !== 1)) throw new Error('brierV1: hundredths and y in {0, 1}')
  const t = 100 * y
  const aE4 = (mH - t) ** 2 - (pH - t) ** 2
  return { a: fixed(BigInt(aE4), 4), a_e4: aE4, points: Number(roundHalfAway(BigInt(aE4), 10n)) }
}

/**
 * The status and score of one call on a closed target (TZ 3.4 scoring.per_call, 4.2, 4.4, 4.11).
 * input: { kind, call: { side, p_h, accepted_at, owner }, market: { outcome: 'DEAD'|'ALIVE'|'OVER'|'UNDER'|'VOID',
 *          m (share string) | null, accept_until (last acceptance second), late_seal (bool), excluded_owners: [pubkey] } }
 * Status: voided (target VOID) | unscored (no memory) | late (accepted after the window, or its seal late) |
 *         excluded (owner excluded) | abstained (ABSTAIN: a = 0, i.e. p = m) | scored.
 */
export function scoreCall ({ kind, call, market }, rule = RULE_DRAFT) {
  const res = (status, extra = {}) => ({ status, a: null, a_e4: null, points: null, ...extra })
  // the outcome must be one this kind of market can have; anything else (null, pending, the other kind's side) is not
  // scored as "the event did not happen"
  if (!OUTCOMES[kind] || !OUTCOMES[kind].includes(market.outcome)) throw new Error('fate-core: outcome ' + String(market.outcome) + ' is not a closed ' + kind + ' outcome')
  if (market.outcome === 'VOID') return res('voided')
  if (market.m == null) return res('unscored', { unscored: 'no_memory' })
  if (!(Number.isInteger(call.accepted_at) && Number.isInteger(market.accept_until)) || call.accepted_at > market.accept_until) return res('late')
  if (market.late_seal === true) return res('late', { detail: 'late_seal' })
  if ((market.excluded_owners || []).includes(call.owner)) return res('excluded', { a: '0.0000', a_e4: 0, points: 0 })
  if (call.side === 'ABSTAIN') return res('abstained', { a: '0.0000', a_e4: 0, points: 0 })
  const y = market.outcome === EVENT_SIDE[kind] ? 1 : 0
  const s = brierV1({ pH: call.p_h, mH: mScoredH(market.m, rule), y })
  return { status: 'scored', ...s }
}

/** The acceptance of a call at `nowS` before it is written (TZ 4.2): calls_closed, late, call_window_too_short. */
export function acceptance ({ nowS, callsOpen, tOpenS, deadlineS, sealMarginS, minCallWindowS }) {
  if (typeof callsOpen !== 'boolean') return { ok: false, reason: 'invalid_input', detail: 'callsOpen' }
  for (const [k, v] of [['nowS', nowS], ['tOpenS', tOpenS], ['deadlineS', deadlineS]]) if (!Number.isSafeInteger(v)) return { ok: false, reason: 'invalid_input', detail: k }
  if (!callsOpen) return { ok: false, reason: 'calls_closed' }
  if (sealMarginS == null || minCallWindowS == null) return { ok: false, reason: 'rule_not_frozen' }
  if (!Number.isSafeInteger(sealMarginS) || sealMarginS < 0) return { ok: false, reason: 'invalid_input', detail: 'sealMarginS' }
  if (!Number.isSafeInteger(minCallWindowS) || minCallWindowS < 0) return { ok: false, reason: 'invalid_input', detail: 'minCallWindowS' }
  const until = deadlineS - sealMarginS
  if (until - tOpenS < minCallWindowS) return { ok: false, reason: 'call_window_too_short' }
  if (nowS > until) return { ok: false, reason: 'late' }
  return { ok: true, accept_until: until }
}

// ── Death count (TZ 4.5) ────────────────────────────────────────────────────────────────────────────────────────────
/** L = 1 - dead/n, to 0.1 pp (three decimals, halves away from zero). -> { L: "0.473", L_e3 } */
export function deathCountLine ({ dead, n }) {
  if (!(Number.isInteger(dead) && Number.isInteger(n) && n > 0 && dead >= 0 && dead <= n)) throw new Error('deathCountLine: 0 <= dead <= n, n > 0')
  const e3 = Number(roundHalfAway(BigInt(n - dead) * 1000n, BigInt(n)))
  return { L: fixed(BigInt(e3), 3), L_e3: e3 }
}

export const COUNT_VOID_ORDER = Object.freeze(['count_cap_skipped', 'count_void_share', 'count_min_n'])

/**
 * The Death count outcome of day D: share = alive / (N - void); OVER when share > L, else UNDER (equality is UNDER).
 * VOID when the day had cap_skipped, void / N > max_void_share, or N - void < min_n. Exact rationals.
 * -> { outcome, void_reason, void_reasons, share: { num, den, str } | null }
 */
export function deathCountOutcome ({ N, alive, voided, capSkipped, L, minN, maxVoidShare }) {
  if (![N, alive, voided].every((x) => Number.isInteger(x) && x >= 0) || alive + voided > N) throw new Error('deathCountOutcome: counts with alive + void <= N')
  if (!Number.isInteger(minN) || maxVoidShare == null) throw new Error('count.min_n and count.max_void_share are pending owner decisions (TZ No. 45, 53)')
  const mv = parseDecimal(maxVoidShare), l = parseDecimal(L)
  const reasons = []
  if (capSkipped) reasons.push('count_cap_skipped')
  if (N > 0 && cmpFrac(BigInt(voided), BigInt(N), mv.num, mv.den) > 0) reasons.push('count_void_share')
  const den = N - voided
  if (den < minN || den === 0) reasons.push('count_min_n')
  const share = den > 0 ? { num: alive, den, str: fixed(roundHalfAway(BigInt(alive) * 1000000n, BigInt(den)), 6) } : null
  if (reasons.length) return { outcome: 'VOID', void_reason: COUNT_VOID_ORDER.find((r) => reasons.includes(r)), void_reasons: reasons, share }
  return { outcome: cmpFrac(BigInt(alive), BigInt(den), l.num, l.den) > 0 ? 'OVER' : 'UNDER', void_reason: null, void_reasons: [], share }
}
