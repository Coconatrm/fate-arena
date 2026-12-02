// scripts/lib/fate-core/select.mjs - which graduates become markets (TZ v0.7 section 1.2), the lottery, the cap and the
// daily five (4.5a). Every decision is a pure function of facts the tick (PR-2) has gathered; each mint gets exactly ONE
// reason, and the same facts always give the same reason (a repeated tick is idempotent).
//
// Base-port: pending - Fate is Solana-only for now, the rule core is chain-agnostic.

import crypto from 'node:crypto'
import { base58Bytes, hexBytes, parseDecimal, u64, cmpFrac, requireInt } from './num.mjs'
import { RULE_DRAFT } from './rule.mjs'
import { openReadsOf, passesGradFloor, passesOpenDeviation } from './settle.mjs'

export const REASONS = Object.freeze(['opened', 'lottery_out', 'cap_skipped',
  'refused:not_canonical', 'refused:ambiguous', 'refused:below_floor', 'refused:open_deviation', 'refused:read_failed',
  'refused:create_not_found', 'refused:baseline_traded', 'refused:not_meme', 'refused:late_open'])

export const DAY_S = 86400
export const utcDayOfS = (s) => new Date(s * 1000).toISOString().slice(0, 10)
export const dayStartS = (day) => Date.parse(day + 'T00:00:00Z') / 1000

/** market_id of fate_proof_v1: "fate:<mint>:<graduation_slot>" (the slot of the pool-creation transaction). */
export const marketIdOf = (mint, graduationSlot) => 'fate:' + mint + ':' + requireInt('graduationSlot', graduationSlot, 0)

// Origin facts (TZ 1.2 item 2), split by when they are knowable: the first three from the recorded migrate call and the
// mint; the pool decode, its wSOL quote and the vault checks only once the pool-creation transaction is found.
export const ORIGIN_BEFORE_SEARCH = Object.freeze(['pump_migration', 'mint_unambiguous', 'pool_is_canonical'])
export const ORIGIN_AFTER_SEARCH = Object.freeze(['pool_decodes', 'quote_is_wsol', 'vaults_ok'])

// ── lottery (TZ 1.2 item 6) ─────────────────────────────────────────────────────────────────────────────────────────
/** H = sha256(day_seed_raw32 || blockhash_raw32(S_D) || mint_raw32 || signature_raw64), bytes not strings. -> hex */
export function lotteryHash ({ daySeed, entropyBlockhash, mint, signature }) {
  const parts = [hexBytes(daySeed, 32), base58Bytes(entropyBlockhash, 32), base58Bytes(mint, 32), base58Bytes(signature, 64)]
  if (parts.some((p) => !p)) throw new Error('lotteryHash: day_seed 32 bytes hex, blockhash and mint 32 bytes, signature 64 bytes (base58)')
  return crypto.createHash('sha256').update(Buffer.concat(parts)).digest('hex')
}
/** selected iff uint256(H) < q * 2^256, exact for a decimal q. */
export function lotterySelected (hashHex, q) {
  const d = parseDecimal(q)
  if (!d || d.num < 0n || d.num > d.den) throw new Error('lottery q is a decimal in [0, 1]')
  return BigInt('0x' + hashHex) * d.den < d.num * (1n << 256n)
}
export const daySeedCommit = (seedHex) => crypto.createHash('sha256').update(hexBytes(seedHex, 32)).digest('hex')
/** Is `slot` S_D, the first produced slot with blockTime >= the start of day D? `prev` is the produced slot before it. */
export function isEntropySlot (cur, prev, day) {
  const start = dayStartS(day)
  return !!cur && !!prev && cur.slot > prev.slot && Number.isInteger(cur.block_time) && Number.isInteger(prev.block_time) &&
    cur.block_time >= start && prev.block_time < start
}

/** The medoid open read by price in SOL (q/b), the latest dropped when the count is even (the close aggregate, TZ 3.3). */
export function openMedoid (valid) {
  if (!valid.length) return null
  let pool = valid.slice()
  if (pool.length % 2 === 0) {
    let latest = 0
    for (let i = 1; i < pool.length; i++) if (pool[i].slot > pool[latest].slot) latest = i
    pool = pool.filter((_, i) => i !== latest)
  }
  pool.sort((x, y) => cmpFrac(u64(x.q), u64(x.b), u64(y.q), u64(y.b)) || (x.slot - y.slot))
  return pool[(pool.length - 1) >> 1]
}

/**
 * The one §1.2 decision of a graduate, checks in the TZ's order (items 1 to 6, then the cap).
 * facts: {
 *   in_snapshot, capture_block_time (s), tick_start_s,
 *   origin: { pump_migration, mint_unambiguous, pool_is_canonical, pool_decodes, quote_is_wsol, vaults_ok },
 *   search: the findPoolCreation result after retryOrRefuse ({ status, reason, creation }),
 *   open_reads: [read], meme_refused, lottery: { selected }, opened_today (markets already opened on the day)
 * }
 * -> { reason, detail? , creation?, sol_open?, p_open_read? }
 */
export function eligibilityDecision (f, rule = RULE_DRAFT) {
  const out = (reason, extra = {}) => ({ reason, ...extra })
  requireInt('tick_start_s', f.tick_start_s)
  requireInt('capture_block_time', f.capture_block_time)
  requireInt('rule.open_min', rule.open_min, 1)
  requireInt('rule.max_open_per_day', rule.max_open_per_day, 0)
  requireInt('rule.late_open_after_s', rule.late_open_after_s, 0)
  if (f.in_snapshot !== true) return out('refused:not_canonical', { detail: 'not_in_graduation_snapshot' })
  const o = f.origin || {}
  // knowable from the recorded migrate call and the mint alone, before the search
  for (const k of ORIGIN_BEFORE_SEARCH) if (o[k] !== true) return out('refused:not_canonical', { detail: k })
  const s = f.search
  if (!s || s.status === 'need' || s.status === 'retry') {
    return f.tick_start_s > f.capture_block_time + rule.late_open_after_s ? out('refused:read_failed', { detail: 'search_unfinished' }) : out(null, { pending: 'search' })
  }
  if (s.status === 'refused') return out('refused:' + s.reason, { detail: s.detail || null })
  if (s.status !== 'found') throw new Error('fate-core: unknown search status ' + String(s.status))
  const c = s.creation
  // knowable only once the creation (and with it the pool's vaults) is found
  for (const k of ORIGIN_AFTER_SEARCH) if (o[k] !== true) return out('refused:not_canonical', { detail: k, creation: c })
  // item 1: the opening tick starts no later than migrated_at + 20 min (migrated_at = the creation's block time, TZ 3.2)
  if (!Number.isInteger(c.block_time) || f.tick_start_s > c.block_time + rule.late_open_after_s) return out('refused:late_open', { creation: c })
  // item 3: floor at the first valid open read's SOL; no valid open read (or fewer than open_min) is read_failed
  const op = openReadsOf(f.open_reads || [], f.tick_start_s, rule)
  if (op.valid.length < rule.open_min || !op.sol_open) return out('refused:read_failed', { detail: 'open_reads_insufficient', creation: c })
  if (u64(c.q_mig) == null || u64(c.b_mig) == null || u64(c.b_mig) === 0n) return out('refused:read_failed', { detail: 'baseline_unreadable', creation: c })
  if (!passesGradFloor(c.q_mig, op.sol_open, rule)) return out('refused:below_floor', { creation: c, sol_open: op.sol_open })
  // item 4: the open read did not leave the baseline
  const pm = openMedoid(op.valid)
  if (!passesOpenDeviation({ bMig: c.b_mig, qMig: c.q_mig, bOpen: pm.b, qOpen: pm.q }, rule)) return out('refused:open_deviation', { creation: c, p_open_read: pm })
  // item 5: the meme gate
  if (f.meme_refused !== false) return out('refused:not_meme', { creation: c })
  if (f.lottery && f.lottery.selected !== undefined && typeof f.lottery.selected !== 'boolean') throw new TypeError('fate-core: lottery.selected must be a boolean')
  // item 6: the lottery, then the emergency cap
  if (!f.lottery || typeof f.lottery.selected !== 'boolean') return out(null, { pending: 'lottery', creation: c })
  if (!f.lottery.selected) return out('lottery_out', { creation: c })
  requireInt('opened_today', f.opened_today, 0)
  if (f.opened_today >= rule.max_open_per_day) return out('cap_skipped', { creation: c })
  return out('opened', { creation: c, sol_open: op.sol_open, p_open_read: pm })
}

// ── the daily five (TZ 4.5a) ────────────────────────────────────────────────────────────────────────────────────────
/**
 * The first five markets of day D with migrated_at >= T_D, in on-chain order (migrated_at, slot, signature); a market with
 * no memory (unscored: no_memory) is not taken (TZ 4.4). Only markets of day D: fewer than five by the end of D stay fewer.
 * markets: [{ market_id, migrated_at (s), slot, signature, unscored }]
 */
export function dailyFive (markets, day, startUtcS) {
  if (!Number.isInteger(startUtcS)) throw new Error('five.start_utc is a pending owner decision (TZ No. 50): pass T_D')
  const end = dayStartS(day) + DAY_S
  return markets
    .filter((m) => m.migrated_at >= startUtcS && m.migrated_at < end && m.unscored !== 'no_memory')
    .sort((a, b) => (a.migrated_at - b.migrated_at) || (a.slot - b.slot) || (a.signature < b.signature ? -1 : a.signature > b.signature ? 1 : 0))
    .slice(0, 5)
    .map((m) => m.market_id)
}
