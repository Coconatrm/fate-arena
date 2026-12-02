// scripts/lib/fate-core/rule.mjs - the `rule` object of fate_proof_v1 (TZ v0.7 section 3.4) and its hash.
//
// Every number here is copied from TZ v0.7 (C:\GT\TZ\fate-markets-2026-11-25.md, sections 1.2, 3.1-3.4, 4.2, 4.4-4.5),
// which the owner kept UNCHANGED on 2026-11-26 («Yes, all three», S4). Parameters the TZ leaves to an owner decision that is
// not taken yet (section 9: No. 43, 45, 50, 51, 53 and the board minimums) are null here and named in PENDING_RULE_PARAMS:
// a rule with a pending value is a DRAFT, and ruleIsFrozen() says so. The tick (PR-2) must refuse to seal a market under a
// draft rule; freezing is the owner's step, before the first house seal (TZ 4.0).
//
// The hash is sha256 over canonical JSON (keys sorted at every depth, no whitespace). For the values this protocol carries
// (strings, booleans, null, safe integers; every fraction is a decimal STRING) that is byte-identical to JCS, RFC 8785:
// both sort keys by UTF-16 code units and both write strings and integers as ECMAScript JSON.stringify does.
// canonicalJsonStrict() refuses a non-integer number, so a float can never sneak into a hashed document.
//
// Base-port: pending - Fate is Solana-only for now, the rule core is chain-agnostic.

import { canonicalJson, sha256Hex } from '../fate-agent-core.mjs'

export const WSOL_MINT = 'So11111111111111111111111111111111111111112'
export const PUMP_FUN_PROGRAM = '6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P'
export const PUMPSWAP_PROGRAM = 'pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA'
export const SPL_TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA'
export const TOKEN_2022_PROGRAM = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb'
// Pyth sponsored SOL/USD price-update account, shard 0 (= pyth-onchain-price.mjs ORACLE_FEEDS.sol.account; copied so this
// core stays a leaf, the test pins both equal).
export const PYTH_SOL_USD_ACCOUNT = '7UVimffxr9ow1uXYxsr4LHAcV58mLzhmwaeKvJ1pjLiE'

/** Throws on a value canonical JSON would hash ambiguously across implementations (a float, a BigInt, undefined). */
export function assertHashable (v, path = '$') {
  if (v === null || typeof v === 'string' || typeof v === 'boolean') return
  if (typeof v === 'number') { if (!Number.isSafeInteger(v)) throw new Error('not hashable at ' + path + ': a non-integer number (write fractions as decimal strings)'); return }
  if (Array.isArray(v)) { v.forEach((x, i) => assertHashable(x, path + '[' + i + ']')); return }
  if (typeof v === 'object') { for (const k of Object.keys(v)) assertHashable(v[k], path + '.' + k); return }
  throw new Error('not hashable at ' + path + ': ' + typeof v)
}
export function canonicalJsonStrict (v) { assertHashable(v); return canonicalJson(v) }
export const hashOf = (v) => 'sha256:' + sha256Hex(canonicalJsonStrict(v))

export const CLOSE_JITTER_S = 120
const J = CLOSE_JITTER_S
export const VALID_WINDOW_S = Object.freeze([-5, 120])
// void_after_s = last offset + J + the validity tail + 180 s of finalisation margin (TZ 3.3) = 1020 with J = 120.
export const VOID_AFTER_S = 600 + J + VALID_WINDOW_S[1] + 180

export const PENDING_RULE_PARAMS = Object.freeze([
  'min_call_window_s',        // TZ No. 51 (at least 5 min)
  'seal_margin_s',            // TZ No. 53
  'scoring.presets',          // TZ No. 43
  'scoring.min_days',         // TZ No. 53
  'scoring.min_calls',        // TZ No. 42
  'five.start_utc',           // TZ No. 50
  'count.min_n',              // TZ No. 45
  'count.max_void_share',     // TZ No. 53
])

const F = (o) => Object.freeze(o)

// A rule value that does not apply to this slice, written explicitly so it is hashed and cannot be mistaken for a value
// still pending. scoring.min_pairs is the minimum of "Humans vs Bots" pairs; humans are cut from the hackathon slice
// (owner 2026-11-26, S2), so there are no pairs to count.
export const NOT_APPLICABLE_S2 = 'not_applicable_s2'

/** The rule of fate_rule_v1 with the owner's pending values filled in by `pending` (an object keyed like PENDING_RULE_PARAMS). */
export function buildRule (pending = {}) {
  const get = (k) => (Object.prototype.hasOwnProperty.call(pending, k) ? pending[k] : null)
  return F({
    id: 'rug_v2/sol', policy_version: '2.0', baseline: 'post_pool_create',
    min_grad_liq_usd: '5000', min_grad_liq_price: 'pyth_first_valid_open_read',
    death_return_num: 10, liquidity_delta_num: 20, liquidity_floor_usd: '1000',
    pyth_sol_usd_account: PYTH_SOL_USD_ACCOUNT, pyth_max_age_s: 120, pyth_max_conf_ratio: '0.01',
    commitment: 'finalized',
    open_offsets_s: F([0, 30, 60]), open_min: 2, open_deviation: F(['0.25', '2']),
    close_offsets_s: F([-600, -300, 0, 300, 600]), close_min: 3, valid_window_s: VALID_WINDOW_S,
    close_jitter_s: J, close_jitter_fn: 'close_jitter_v1',
    one_read_one_target: true,
    aggregate: 'medoid_price_sol_drop_latest_if_even', void_after_s: VOID_AFTER_S,
    call_deadline: 't_open+900', late_open_after_s: 1200,
    min_call_window_s: get('min_call_window_s'), seal_margin_s: get('seal_margin_s'),
    max_open_per_day: 300,
    lottery: F({ fn: 'lottery_v1', hash: 'sha256(day_seed_raw32 || blockhash_raw32(S_D) || mint_raw32 || signature_raw64)', signature: 'pool_create_signature' }),
    scoring: F({
      fn: 'brier_v1', p_range: F(['0.05', '0.95']), m_scored: 'round2_then_range', points_scale: 1000,
      presets: get('scoring.presets'),
      default_p: F({ DEAD: '0.75', ALIVE: '0.25', OVER: '0.75', UNDER: '0.25' }),
      min_days: get('scoring.min_days'), prior_mode: 'base_forward',
      base_forward: 'dead_share_graduates_D-8..D-2_v1', min_calls: get('scoring.min_calls'), min_pairs: NOT_APPLICABLE_S2,
    }),
    five: F({ start_utc: get('five.start_utc'), order: 'migrated_at,slot,signature' }),
    count: F({
      kind: 'death_count', min_n: get('count.min_n'), max_void_share: get('count.max_void_share'),
      L: '1 - dead_share(graduates D-9..D-3, 24h outcome matured at commit publication), 0.1pp',
      m: '0.50', tie: 'UNDER', share: 'alive/(N-void)', void_share: 'void/N', cap_skipped: 'VOID',
      call_window: '[D-1 00:00, D 00:00)', commit_by: 'D-1 00:00',
      shadow_exception: '2026-12-02: commit by 2026-12-01T23:00Z, call window [commit, 2026-12-02T00:00Z)',
    }),
    version: 'fate_rule_v1',
  })
}

function pendingValue (rule, k) {
  const [a, b] = k.split('.')
  return b ? rule[a][b] : rule[a]
}

/** Pending owner values still null in this rule (an empty list = frozen). */
export function pendingOf (rule) { return PENDING_RULE_PARAMS.filter((k) => pendingValue(rule, k) == null) }
export const ruleIsFrozen = (rule) => pendingOf(rule).length === 0
export const ruleHash = (rule) => hashOf(rule)

export const RULE_DRAFT = buildRule()
