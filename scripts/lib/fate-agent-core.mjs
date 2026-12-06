// scripts/lib/fate-agent-core.mjs - the ONE definition of a sealed Fate call and of what its on-chain seal commits to.
// Read by scripts/fate-agent-calls.mjs (writes and seals the house calls), scripts/fate-agent-reveal.mjs (publishes a
// closed market day) and scripts/fate-agent-verify.mjs (an outsider recomputes the seal). Node builtins only: the
// verifier must run on a bare `node` for someone who has nothing but the revealed files.
//
// Owner decisions 2026-11-25: (1) translated "yes, all three as you recommend": the risk agent seals its own call on every
// Fate candidate from now on, committed by hash before the outcome and revealed after; (2) relayed by the Lead the same day:
// the product is an arena where agents and humans submit sealed calls, this stream is its HOUSE side (our AI plus baseline
// house bots), and the record format is frozen BEFORE the first sealed batch, because pre-launch history cannot be
// re-sealed. Fate Markets TZ: C:\GT\TZ\fate-markets-2026-11-25.md, sections 0-3.
//
// ── THE FROZEN RECORD: FORMAT fate_seal_call_v1 ─────────────────────────────────────────────────────────────────
// One row = one commit slot = one (market, participant). A slot is written once and never again (batchText refuses a
// duplicate inside a batch, the writer refuses a slot that any earlier batch holds). Every field is always present; a
// value that cannot be known yet, or that does not apply to the market kind, is a null with a named reason, never an
// absent key:
//   market_kind: 'per_coin' (alive or dead at the 24 h mark; call ALIVE | DEAD | ABSTAIN, p = P(DEAD)) or 'death_count'
//     ("is the share of day D's opened markets ALIVE at their 24 h mark above the line?"; call OVER | UNDER | ABSTAIN,
//     p = P(OVER)); p_of names which: 'DEAD' or 'OVER'
//   market_id (+ market_id_scheme), mint, pool, market_day, migrated_at
//   line (+ line_null_reason, line_rule_id, line_inputs_hash): the death count line is a SHARE in [0, 1], set before day D
//     from the memory's forward base rate and sealed as a value with the rule that set it and the hash of its inputs;
//     never a count computed after the day. Null on a per-coin market.
//   market_open_at = null, market_open_null_reason = 'fate_tick_not_live'   until the Fate tick opens real markets
//   open_for_deadline_at (+ open_basis): the open the deadline counts from - market_open_at once it exists, until then
//     the stand-in graduation + 20 min (the latest a market may open; later = not opened, refused late_open)
//   call_deadline_at = open_for_deadline_at + 15 min (+ deadline_rule): every market gets the same 15-minute window, and
//     the information horizon is bounded at graduation + 35 min
//   lottery_selected = null, lottery_null_reason = 'fate_tick_not_live'     (the draw rule is RULE.market_set_entropy)
//   outcome_at (+ outcome_rule)
//   eligible, eligibility_reason, ref_liq_usd (+ eligibility_id): the pre-tick eligibility, see ELIGIBILITY below
//   prior_hash, prior_null_reason, prior: the market's reference prior, BASE FORWARD (RULE.prior): the DEAD share among the
//     eligible graduates of the 7 days before the market day, by the Fate outcome rule, sealed as rule id + inputs hash +
//     value. Its source is the Fate settle tick's file (BASE_FORWARD_FILE); until that exists the prior is a null with
//     reason base_forward_source_not_live. (The corpus memory by cap band was measured unfit as Fate's prior; it stays a
//     participant, house-memory, with its own value and hash in its evidence.)
//   participant_id, participant_type (agent | human), participant_kind (house | external), participant_version,
//   participant_sha (sha256 of the participant's definition), model_id, model_sha256 (null for a bot with no model)
//   call, p (the probability of p_of, or null), abstain_reason (only on ABSTAIN)
//   scoring_rule (brier_v1), scoring_p: the probability the score uses - p, or the fixed default of a call without a
//     probability (RULE.scoring.no_confidence_p: 0.75 for DEAD / OVER, 0.25 for ALIVE / UNDER), null for ABSTAIN (not
//     scored, counted)
//   inputs_as_of, submitted_at: a HOUSE row is a deterministic function of data no later than inputs_as_of = the
//     deadline, so it is judged by inputs_as_of; an EXTERNAL row is judged by submitted_at. A row past its deadline is
//     refused here and never counts.
//   evidence: what the participant read (the risk row's times, the coin-flip hash), or null.
//
// ── THE SEAL ────────────────────────────────────────────────────────────────────────────────────────────────────
// One batch = the rows of one run for one market day (the UTC day of migrated_at), so the reveal of a day never exposes a
// row of the next one. The batch file is canonical: one canonical-JSON row per line (keys sorted, no whitespace), rows
// sorted by (market_id, participant_id), LF, trailing LF. Its sha256 over the exact bytes goes into a Memo transaction:
//   fate-seal v1 <market_day> <batch_id> sha256:<hex> n=<rows> m=<markets> id=fc24a436
// The revealed file IS the preimage: `sha256sum` of it equals the memo's hex. 🔴 The memo carries NOTHING derived from a
// call or a probability (review 2026-11-25, ZCode B2): in a quiet window one batch is one coin, and a sum of probabilities in
// the memo would publish the call 24 h before the reveal. Our AI's expected death count of the day is the sum of its
// scoring_p over the day's rows: committed by the digests, readable only after the reveal.
// A seal counts only if it lands within MAX_SEAL_LAG_MS of the earliest deadline of its batch (review B3); the writer stops
// trying after that and the verifier refuses a later one.
//
// ⚠ Every constant of RULE was written on 2026-11-25 BEFORE any outcome of a Fate call existed and without reading any
// outcome. Changing ANY of it requires a new RULE_ID (and a changed row a new FORMAT); tests/test-fate-agent.mjs pins the
// rule's hash to its id.
//
// Base-port: pending - the seal is chain-agnostic, the graduation source is pump.fun.

import crypto from 'node:crypto'

export const FORMAT = 'fate_seal_call_v1'
export const MANIFEST_SCHEMA = 'fate_seal_batch_manifest_v1'
export const REVEAL_SCHEMA = 'fate_seal_reveal_v1'
export const MEMO_PREFIX = 'fate-seal'
export const MEMO_VERSION = 'v1'
// The same neutral project tag as the benchmark anchors (scripts/lib/bench-anchor-core.mjs PROJECT_TAG): one tag marks every
// memo of ours, whatever its kind. Copied, not imported, so this file stays a leaf; the test pins both equal.
export const PROJECT_TAG = 'fc24a436'
export const MEMO_MAX_BYTES = 566
export const MIN_MS = 60e3
export const HOUR_MS = 3600e3
export const DAY_MS = 86400e3

// The frozen risk model the AI participant reads (scripts/lib/risk-v1-online.mjs MODEL_ID / MODEL_SPEC.model_sha256).
// Copied, not imported (leaf); the test pins both equal.
export const RISK_MODEL = Object.freeze({ model_id: 'risk-v1-2026-10-15', model_sha256: '3a0f910a4753ec18d9279364fda5262327a4f9885310c76aba7b3d87b17a8b57' })
// 1-to-1 with similar-outcomes.js / analysis/build_similar_outcomes_cohorts.py MCAP_BANDS (the test reads the source).
export const MCAP_BANDS = Object.freeze([[0, 1e5, '<100K'], [1e5, 5e5, '100K-500K'], [5e5, 2e6, '500K-2M'], [2e6, 1e7, '2M-10M'], [1e7, 1e8, '10M-100M'], [1e8, 9e18, '>100M']])

export const AI_ID = 'solynx-ai'
const P = (o) => Object.freeze(o)

// ── RULE VERSIONS ──────────────────────────────────────────────────────────────────────────────────────────────────
// Owner decision 2026-12-03 (relayed by the Lead; translated: "the whole isotonic map, seal it"): the AI's probability is put through a
// sealed calibration map before the call. Its probability was the risk model's own label, which is not the Fate event, so
// a right side at a probability less confident than the market prior scored below zero. The participant changed, so the
// rule (which carries the participants) has a new id; v1 stays in RULES with its pinned hash, so every day sealed under
// it verifies as before. One market day is one rule: a day keeps the rule of its first batch (ruleForDay), so the switch
// falls on the first UTC day that has no batch yet after the deploy, and a day never mixes rules (the reveal and the
// verifier refuse one that does).
//
// The map is a data file (CALIBRATION.file), pinned here by the sha256 of its canonical JSON: the participant definition
// carries that hash, so a changed map is a changed participant_sha in every row. loadCalibration refuses any other bytes.
export const CALIBRATION = Object.freeze({ id: 'fate_iso_v1', file: 'ops/fate-house-calibration-fate_iso_v1.json',
  sha256: '0cb15534a418294a64e5c038a68dd2e2b3a0d4a498feeb1a3739bbcd08d6aca8' })
export const CALIBRATION_SCHEMA = 'fate_house_calibration_v1'

// The house participants of rule v1 (2026-11-25 to the switch day). Frozen: changing a byte changes the pinned v1 hash.
export const PARTICIPANTS_V1 = Object.freeze([
  P({ id: AI_ID, type: 'agent', kind: 'house', version: 'risk-v1-2026-10-15/fate_agent_call_v1', model_id: RISK_MODEL.model_id,
    model_sha256: RISK_MODEL.model_sha256, rule: 'DEAD when the online shadow score_cal (probability of the 24 h loss label) >= 0.5; ABSTAIN when no point-in-time score', dead_threshold: 0.5, scan_window_before_ms: 60 * MIN_MS }),
  P({ id: 'house-always-dead', type: 'agent', kind: 'house', version: 'always_dead_v1', model_id: null, model_sha256: null,
    rule: 'DEAD on every per-coin market, without a probability (scored at the no-confidence default)' }),
  P({ id: 'house-base-rate', type: 'agent', kind: 'house', version: 'base_rate_v1', model_id: null, model_sha256: null,
    rule: 'p = P(DEAD) = the market reference prior (base forward, RULE.prior) exactly: its Brier skill against the prior is 0 by construction; DEAD when p >= 0.5; ABSTAIN when the prior is null', dead_threshold: 0.5 }),
  P({ id: 'house-coin-flip', type: 'agent', kind: 'house', version: 'coin_flip_v1', model_id: null, model_sha256: null,
    rule: 'p = P(DEAD) = 0.5; DEAD when the lowest bit of the first byte of sha256("fate-coin-flip-v1|" + market_id) is 1 (reproducible, no seed of ours)' }),
  P({ id: 'house-memory', type: 'agent', kind: 'house', version: 'memory_band_v1', model_id: null, model_sha256: null,
    rule: 'p = P(DEAD) = the corpus memory of the market mcap band (RULE.memory, evidence.memory.ref_share); DEAD when p >= 0.5; ABSTAIN when that memory is null', dead_threshold: 0.5 }),
])

// The house participants of rule v2: the AI's probability goes through the sealed calibration map; the baselines are v1's.
// Frozen: changing a byte changes the pinned v2 hash.
export const PARTICIPANTS_V2 = Object.freeze([
  P({ id: AI_ID, type: 'agent', kind: 'house', version: 'risk-v1-2026-10-15+fate_iso_v1/fate_agent_call_v2', model_id: RISK_MODEL.model_id,
    model_sha256: RISK_MODEL.model_sha256,
    rule: 'p = P(DEAD) = the sealed calibration map (calibration) applied to the online shadow score_cal of risk v1, before the call grid; DEAD when p >= 0.5; ABSTAIN when no point-in-time score',
    calibration: P({ id: CALIBRATION.id, schema: CALIBRATION_SCHEMA, sha256: CALIBRATION.sha256, of: 'score_cal', applied: 'before the call threshold and the call grid' }),
    dead_threshold: 0.5, scan_window_before_ms: 60 * MIN_MS }),
  ...PARTICIPANTS_V1.slice(1),
])

// ── HOUSE BOTS (rule v3) ──────────────────────────────────────────────────────────────────────────────────────────
// Owner 2026-12-03 (translated): "add different bots, about ten, let them compete with each other, train them differently".
// Ten house bots, each a different way of learning the Fate outcome (fate_alive_dead_at_24h_v1) from the SAME point-in-time
// inputs: the graduation slot's liquidity and cap, the +15 min slot's move against it (only when it was observed no later
// than the deadline), and ZoroAgent's own calibrated p. Their parameters are one data file (BOTS.file), fitted by
// scripts/fate-house-bots-train.mjs on the settled Fate markets and the base-forward sample, and pinned here by the sha256
// of its canonical JSON: every bot carries that hash as model_sha256, so a refit is a new participant_sha in every row and
// a new rule id. They are house bots, shown unranked beside the baselines, never on the board.
export const BOTS = Object.freeze({ id: 'fate_bots_v1', file: 'ops/fate-house-bots-fate_bots_v1.json',
  sha256: 'd7783483d0606a173e6c2c99fa5f520e56b83a4e1f58423fd0bcdec731b9fe6d' })
export const BOTS_SCHEMA = 'fate_house_bots_v1'
const BOT = (id, version, rule) => P({ id, type: 'agent', kind: 'house', version, model_id: BOTS.id, model_sha256: BOTS.sha256,
  rule: rule + '; p clipped to [0.02, 0.98] and rounded to 3 decimals; DEAD when p >= 0.5; ABSTAIN when the graduation slot has no market by the deadline',
  dead_threshold: 0.5 })
export const BOT_PARTICIPANTS = Object.freeze([
  BOT('house-liq-cut', 'stump_liq_v1', 'p = the DEAD share on its side of one learned cut of the graduation liquidity'),
  BOT('house-cap-table', 'table_cap_v1', 'p = the DEAD share of the learned graduation-cap bin, shrunk to the base'),
  BOT('house-momentum', 'table_ret15_mcap_v1', 'p = the DEAD share of the learned bin of the cap move from the graduation to +15 min, shrunk to the base'),
  BOT('house-liq-drift', 'table_ret15_liq_v1', 'p = the DEAD share of the learned bin of the liquidity move from the graduation to +15 min, shrunk to the base'),
  BOT('house-grid', 'table2_liq_ret15_v1', 'p = the DEAD share of the learned cell of graduation liquidity x cap move to +15 min, shrunk to the base'),
  BOT('house-logit', 'logit_market_v1', 'p = an L2 logistic regression on the market inputs (no ZoroAgent), a learned weight per missing input'),
  BOT('house-bayes', 'naive_bayes_v1', 'p = naive Bayes over binned inputs, ZoroAgent included, a learned bin for a missing input'),
  BOT('house-boost', 'boost_stumps_v1', 'p = boosted decision stumps on the logit scale over all inputs, a learned leaf for a missing input'),
  BOT('house-zoro-blend', 'logit_zoro_blend_v1', 'p = an L2 logistic regression on the logit of ZoroAgent\'s calibrated p and the market inputs'),
  BOT('house-ensemble', 'mean_v1', 'p = the mean of the p of house-logit, house-bayes and house-boost'),
])
// The house participants of rule v3: v2's, then the bots.
export const PARTICIPANTS = Object.freeze([...PARTICIPANTS_V2, ...BOT_PARTICIPANTS])

export const RULE_V1_ID = 'fate_house_calls_v1'
export const RULE_V2_ID = 'fate_house_calls_v2'
export const RULE_ID = 'fate_house_calls_v3'
const ruleOf = (ruleId, participants) => Object.freeze({
  rule_id: ruleId,
  format: FORMAT,
  market: P({
    per_coin: P({ id_scheme: 'fate_candidate_pumpfun_graduate_v1', id_of: '"pfgrad:" + mint', calls: Object.freeze(['ALIVE', 'DEAD', 'ABSTAIN']), p_of: 'DEAD' }),
    death_count: P({ id_scheme: 'fate_death_count_day_v1', id_of: '"deathcount:" + market_day', calls: Object.freeze(['OVER', 'UNDER', 'ABSTAIN']), p_of: 'OVER',
      question: 'is the share of day D opened markets ALIVE at their 24 h mark above the line',
      line: 'a share in [0, 1] fixed and published at the open, set before day D from the memory forward base rate; sealed with line_rule_id and line_inputs_hash' }),
    open: 'null with reason fate_tick_not_live until the Fate tick opens markets',
  }),
  deadline: P({ id: 'call_deadline_open_plus_15m_v1', window_ms: 15 * MIN_MS, stand_in_open_after_graduation_ms: 20 * MIN_MS,
    open_basis: P({ open: 'market_open_at', stand_in: 'graduation + 20 min while market_open_at is null (the tick is not live)' }),
    late_open: 'a market that cannot open by graduation + 20 min is not opened (refused: late_open)',
    acceptance: P({ house: 'inputs_as_of <= call_deadline_at', external: 'submitted_at <= call_deadline_at' }), late: 'refused, never counts' }),
  outcome: P({ id: 'fate_alive_dead_at_24h_v1', horizon_ms: 24 * HOUR_MS }),
  scoring: P({ id: 'brier_v1', no_confidence_p: P({ DEAD: 0.75, ALIVE: 0.25, OVER: 0.75, UNDER: 0.25 }), abstain: 'not scored, counted per participant' }),
  market_set_entropy: P({ id: 'future_blockhash_v1', rule: 'a lottery or market-set draw uses the blockhash of a slot fixed and published before that slot is produced; never a seed we choose' }),
  eligibility: P({ id: 'fate_pretick_eligibility_v1', in_graduation_snapshot: true, ref_liq_min_usd: 5000,
    not_checked: Object.freeze(['origin_create_pool', 'pool_creation_liquidity_pyth', 'open_deviation', 'meme_gate', 'lottery']) }),
  prior: P({ id: 'base_forward_7d_v1', definition: 'the DEAD share, by the Fate outcome rule, among the pre-tick eligible graduates whose 24 h mark fell in the 7 UTC days before the market day',
    source: 'data/fate_agent/base_forward.json (schema fate_base_forward_v1), written by the Fate settle tick; absent = null, reason base_forward_source_not_live',
    computed_no_later_than: 'the start of the market day', sealed: 'rule_id, market_day, value, n, inputs_sha256, computed_at' }),
  memory: P({ id: 'memory_band_baseline_24h_v1', source: 'similar-outcomes cohorts: baselines[mcap_band].horizons["24h"].rug_v2_rate_token and n_tokens',
    mcap_input: 'graduation-slot mcap_usd of the graduation snapshot (DexScreener), observed no later than the deadline',
    built_no_later_than: 'call_deadline_at', used_by: 'house-memory only' }),
  participants,
})
export const RULE_V1 = ruleOf(RULE_V1_ID, PARTICIPANTS_V1)
export const RULE_V2 = ruleOf(RULE_V2_ID, PARTICIPANTS_V2)
export const RULE = ruleOf(RULE_ID, PARTICIPANTS)
export const DEAD_THRESHOLD = PARTICIPANTS[0].dead_threshold
export const STAND_IN_OPEN_MS = RULE.deadline.stand_in_open_after_graduation_ms
export const CALL_WINDOW_MS = RULE.deadline.window_ms
/** The open a market's deadline counts from: its real open, or the stand-in graduation + 20 min while there is none. */
export function openForDeadline (migratedAt, marketOpenAt = null) { return marketOpenAt != null ? marketOpenAt : migratedAt + STAND_IN_OPEN_MS }
/** The call deadline of a per-coin market. */
export function deadlineOf (migratedAt, marketOpenAt = null) { return openForDeadline(migratedAt, marketOpenAt) + CALL_WINDOW_MS }

export const ABSTAIN_REASONS = Object.freeze([
  'no_risk_row',               // AI: no first-scan row of the mint was scored by the deadline
  'risk_row_after_decision',   // AI: the first scan exists but was scanned or scored after the deadline
  'first_scan_before_window',  // AI: the first scan is older than the window before the graduation
  'risk_status',               // AI: the row is not a score (out of domain, model loading, ...): see evidence.risk_status
  'model_pin_mismatch',        // AI: the row names another model or model hash than the pinned risk-v1
  'no_prior',                  // base rate: no reference prior for this market (see prior_null_reason)
  'no_memory',                 // memory: no corpus memory for this market (see evidence.memory_null_reason)
  'no_ref_market',             // bots: the graduation slot has no liquidity and cap observed by the deadline (evidence.null_reason)
  'missed_seal_window',        // all: this job did not run between the deadline and the deadline + MAX_SEAL_LAG_MS
])
// A house call written later than this after its deadline is ABSTAIN (named): a seal hours late is no longer a call "at
// the market's opening". The 24 h outcome is far later, so a call inside the lag is still sealed before it.
export const MAX_SEAL_LAG_MS = 2 * HOUR_MS
// A call is made only once its deadline is this far in the past, so a scan of the last seconds is flushed.
export const SETTLE_MS = 2 * MIN_MS
// The reveal of market day D is allowed once every row of D has passed its 24 h mark plus this grace (the Fate close reads
// may land after the mark, TZ 3.3).
export const REVEAL_GRACE_MS = 3 * HOUR_MS

const MINT_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/
const DAY_RE = /^\d{4}-\d{2}-\d{2}$/
const BATCH_RE = /^fa-\d{8}T\d{4}Z(-[0-9a-z]{1,8})?$/

export const utcDay = (ms) => new Date(ms).toISOString().slice(0, 10)
export function isValidDay (d) { return typeof d === 'string' && DAY_RE.test(d) && utcDay(Date.parse(d + 'T00:00:00Z')) === d }
export function isValidBatchId (s) { return typeof s === 'string' && BATCH_RE.test(s) }
export function isValidMint (s) { return typeof s === 'string' && MINT_RE.test(s) }
export function dayEndMs (day) { return Date.parse(day + 'T00:00:00Z') + DAY_MS }
export const marketIdOf = (mint) => 'pfgrad:' + mint
export const deathCountMarketIdOf = (day) => 'deathcount:' + day
export const slotKey = (marketId, participantId) => marketId + '|' + participantId
/** The batch id of a run at `nowMs`: one per minute; the optional suffix separates two runs of the same minute. */
export function batchIdOf (nowMs, suffix = '') {
  const s = new Date(nowMs).toISOString()
  return 'fa-' + s.slice(0, 4) + s.slice(5, 7) + s.slice(8, 10) + 'T' + s.slice(11, 13) + s.slice(14, 16) + 'Z' + (suffix ? '-' + suffix : '')
}

function num (v) {
  if (typeof v === 'number') return Number.isFinite(v) ? v : null
  if (typeof v !== 'string' || !v.trim()) return null     // blank, array, object, boolean: unknown, never 0 (LESSONS #30)
  const n = Number(v)
  return Number.isFinite(n) ? n : null
}

/** Canonical JSON: keys sorted at every depth, no whitespace. Numbers as JSON.stringify writes them. */
export function canonicalJson (v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v === undefined ? null : v)
  if (Array.isArray(v)) return '[' + v.map(canonicalJson).join(',') + ']'
  return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonicalJson(v[k])).join(',') + '}'
}
export const sha256Hex = (b) => crypto.createHash('sha256').update(b).digest('hex')
export const RULE_SHA256 = sha256Hex(canonicalJson(RULE))
// Every rule a sealed row may carry, by id, with the hash its revealed text must have. An id not here is refused, never guessed.
export const RULES = Object.freeze({
  [RULE_V1_ID]: Object.freeze({ rule: RULE_V1, sha256: sha256Hex(canonicalJson(RULE_V1)) }),
  [RULE_V2_ID]: Object.freeze({ rule: RULE_V2, sha256: sha256Hex(canonicalJson(RULE_V2)) }),
  [RULE_ID]: Object.freeze({ rule: RULE, sha256: RULE_SHA256 }),
})
/** The pinned rule of `id`, or null when the registry does not pin it. */
export function ruleById (id) { return typeof id === 'string' && Object.prototype.hasOwnProperty.call(RULES, id) ? RULES[id] : null }
/** True when `rule` is a pinned rule: its id is in RULES and its canonical JSON hashes to that id's pin. */
export function isPinnedRule (rule) {
  const r = rule && typeof rule === 'object' ? ruleById(rule.rule_id) : null
  return Boolean(r) && sha256Hex(canonicalJson(rule)) === r.sha256
}
/**
 * The rule of market day `day`, given the rule ids its batches already hold: the one rule they hold, or the current RULE
 * for a day with no batch yet. Throws when they hold more than one rule or one the registry does not pin.
 */
export function ruleForDay (day, heldRuleIds = []) {
  const ids = [...new Set(heldRuleIds)]
  if (ids.length > 1) throw new Error('market day ' + day + ' holds rows of more than one rule: ' + ids.sort().join(','))
  if (!ids.length) return RULE
  const r = ruleById(ids[0])
  if (!r) throw new Error('market day ' + day + ' holds rows of a rule the registry does not pin: ' + String(ids[0]))
  return r.rule
}

/**
 * The calibration map from its file text: parsed, its canonical JSON hashed against `pin`, its steps checked (upto strictly
 * increasing in (0, 1] and ending at 1, p in [0, 1] and non-decreasing, so the map is monotone). Throws on anything else.
 */
export function loadCalibration (text, pin = CALIBRATION) {
  const doc = JSON.parse(text)
  if (sha256Hex(canonicalJson(doc)) !== pin.sha256) throw new Error('calibration ' + pin.id + ': the file does not hash to the pinned sha256')
  if (!doc || doc.schema !== CALIBRATION_SCHEMA || doc.id !== pin.id || !Array.isArray(doc.steps) || !doc.steps.length) throw new Error('calibration ' + pin.id + ': not a ' + CALIBRATION_SCHEMA + ' map')
  let lastUpto = 0, lastP = 0
  for (const st of doc.steps) {
    if (!st || typeof st.upto !== 'number' || typeof st.p !== 'number' || !(st.upto > lastUpto) || st.upto > 1 || !(st.p >= lastP) || st.p > 1) {
      throw new Error('calibration ' + pin.id + ': steps are not monotone in (0, 1]')
    }
    lastUpto = st.upto; lastP = st.p
  }
  if (lastUpto !== 1) throw new Error('calibration ' + pin.id + ': the last step must reach 1')
  return Object.freeze({ id: doc.id, sha256: pin.sha256, steps: Object.freeze(doc.steps.map((x) => Object.freeze({ upto: x.upto, p: x.p }))) })
}
/** The calibrated probability of a score in [0, 1]: the p of the first step whose upto is >= score. */
export function applyCalibration (cal, score) {
  for (const st of cal.steps) if (score <= st.upto) return st.p
  return cal.steps[cal.steps.length - 1].p
}
export const participantSha = (p) => sha256Hex(canonicalJson(p))

/** A risk-v1 online row -> the compact record this job keeps per mint, or null when it is not one. */
export function riskRecordOf (r) {
  if (!r || typeof r !== 'object' || typeof r.address !== 'string') return null
  return {
    record_id: typeof r.record_id === 'string' ? r.record_id : null,
    ts: num(r.ts), scored_at: num(r.scored_at),
    status: typeof r.status === 'string' ? r.status : null,
    domain_reason: typeof r.domain_reason === 'string' ? r.domain_reason : null,
    score_cal: num(r.score_cal),
    model_id: typeof r.model_id === 'string' ? r.model_id : null,
    model_sha256: typeof r.model_sha256 === 'string' ? r.model_sha256 : null,
  }
}

/** First record per mint wins: the online shadow writes one row per first scan, and a replay must not replace it. */
export function noteRisk (index, r) {
  const rec = riskRecordOf(r)
  if (!rec) return false
  if (Object.prototype.hasOwnProperty.call(index, r.address)) return false
  index[r.address] = rec
  return true
}

export function mcapBand (v) {
  if (typeof v !== 'number' || !Number.isFinite(v)) return null
  for (const [lo, hi, lbl] of MCAP_BANDS) if (v >= lo && v < hi) return lbl
  return null
}

/**
 * A cohorts document (similar-outcomes-cohorts) -> the compact prior version this job keeps: its sha256, generated_at,
 * the 24 h band baselines and the pooled base rate. Null when the document carries no usable baseline.
 */
export function priorVersionOf (doc, sha256) {
  if (!doc || typeof doc !== 'object' || !doc.baselines) return null
  const gen = Date.parse(doc.generated_at)
  if (!Number.isFinite(gen)) return null
  const bands = {}
  let sw = 0, sn = 0
  for (const [, , lbl] of MCAP_BANDS) {
    const h = doc.baselines[lbl] && doc.baselines[lbl].horizons && doc.baselines[lbl].horizons['24h']
    const rate = h ? num(h.rug_v2_rate_token) : null, n = h ? num(h.n_tokens) : null
    if (rate == null || n == null || !(n > 0) || rate < 0 || rate > 1) continue
    bands[lbl] = { rate, n }
    sw += rate * n; sn += n
  }
  if (!sn) return null
  return { cohorts_sha256: sha256, generated_at: gen, bands, base_rate: { rate: Math.round((sw / sn) * 1e4) / 1e4, n: sn } }
}

/** The newest prior version built no later than `at`, or null. */
export function priorVersionAt (versions, at) {
  let best = null
  for (const v of versions || []) if (v && v.generated_at <= at && (!best || v.generated_at > best.generated_at)) best = v
  return best
}

/** The corpus memory of one market's mcap band (house-memory's input): { memory, memory_hash, memory_null_reason }. */
export function memoryOf (g, deadline, versions) {
  const out = (reason) => ({ memory: null, memory_hash: null, memory_null_reason: reason })
  if (!versions || !versions.length) return out('cohorts_missing')
  const v = priorVersionAt(versions, deadline)
  if (!v) return out('no_cohorts_built_before_deadline')
  const s = g && g.slots && g.slots.ref
  if (!s || s.status !== 'observed') return out('ref_slot_' + (s ? s.status || 'unknown' : 'missing'))
  const at = num(s.observed_at)
  if (at == null || at > deadline) return out('ref_slot_after_deadline')
  const mcap = num(s.mcap_usd)
  if (mcap == null) return out('ref_mcap_unknown')
  const band = mcapBand(mcap)
  if (!band) return out('mcap_unbanded')
  const b = v.bands[band]
  if (!b) return out('no_band_baseline')
  const memory = { basis: RULE.memory.id, mcap_usd: mcap, mcap_band: band, ref_share: b.rate, n_tokens: b.n,
    cohorts_sha256: v.cohorts_sha256, cohorts_generated_at: new Date(v.generated_at).toISOString() }
  return { memory, memory_hash: sha256Hex(canonicalJson(memory)), memory_null_reason: null }
}

export const BASE_FORWARD_SCHEMA = 'fate_base_forward_v1'
const HEX64 = /^[0-9a-f]{64}$/
/** A base forward document -> { day: entry } of its valid entries for RULE.prior, or null. An invalid entry is left out. */
export function baseForwardOf (doc) {
  if (!doc || doc.schema !== BASE_FORWARD_SCHEMA || doc.rule_id !== RULE.prior.id || !doc.days || typeof doc.days !== 'object') return null
  const out = {}
  for (const [day, e] of Object.entries(doc.days)) {
    if (!isValidDay(day) || !e) continue
    const value = num(e.value), n = num(e.n), at = Date.parse(e.computed_at)
    if (value == null || value < 0 || value > 1 || !(Number.isInteger(n) && n > 0) || !HEX64.test(String(e.inputs_sha256)) || !Number.isFinite(at)) continue
    out[day] = { rule_id: RULE.prior.id, market_day: day, value, n, inputs_sha256: e.inputs_sha256, computed_at: new Date(at).toISOString() }
  }
  return out
}

/** The reference prior (base forward) of a market day: { prior, prior_hash, prior_null_reason }. */
export function priorOf (marketDay, baseForward) {
  const out = (reason) => ({ prior: null, prior_hash: null, prior_null_reason: reason })
  if (!baseForward) return out('base_forward_source_not_live')
  const e = baseForward[marketDay]
  if (!e) return out('no_base_forward_for_day')
  // computed from the 7 days BEFORE the market day: a value computed after the day began could have seen it
  if (Date.parse(e.computed_at) > dayEndMs(marketDay) - DAY_MS) return out('base_forward_computed_after_day_start')
  return { prior: e, prior_hash: sha256Hex(canonicalJson(e)), prior_null_reason: null }
}

/** The pre-tick eligibility of one snapshot row at the deadline: { eligible: true|false|null, reason, ref_liq_usd }. */
export function eligibilityOf (g, deadline, rule = RULE) {
  const s = g && g.slots && g.slots.ref
  if (!s) return { eligible: null, reason: 'ref_slot_missing', ref_liq_usd: null }
  if (s.status !== 'observed') return { eligible: null, reason: 'ref_slot_' + (s.status || 'unknown'), ref_liq_usd: null }
  const at = num(s.observed_at)
  // a graduation-slot read after the deadline would be a later look at the coin than the call itself
  if (at == null || at > deadline) return { eligible: null, reason: 'ref_slot_after_decision', ref_liq_usd: null }
  const liq = num(s.liquidity_usd)
  if (liq == null) return { eligible: null, reason: 'ref_liq_unknown', ref_liq_usd: null }
  if (liq < rule.eligibility.ref_liq_min_usd) return { eligible: false, reason: 'below_floor', ref_liq_usd: liq }
  return { eligible: true, reason: null, ref_liq_usd: liq }
}

const abstain = (reason, evidence = null) => ({ call: 'ABSTAIN', p: null, abstain_reason: reason, evidence })
const byThreshold = (p, t) => ({ call: p >= t ? 'DEAD' : 'ALIVE', p, abstain_reason: null })

/** The AI's call from the risk record of the mint (or null). */
export function aiCallOf ({ migratedAt, deadline, risk, participant = PARTICIPANTS[0], calibration = null }) {
  if (!risk) return abstain('no_risk_row')
  const ev = { risk_record_id: risk.record_id, risk_ts: risk.ts, risk_scored_at: risk.scored_at, risk_status: null,
    scan_offset_s: risk.ts == null ? null : Math.round((risk.ts - migratedAt) / 1000) }
  if (risk.ts == null || risk.scored_at == null || risk.ts > deadline || risk.scored_at > deadline) return abstain('risk_row_after_decision', ev)
  if (risk.ts < migratedAt - participant.scan_window_before_ms) return abstain('first_scan_before_window', ev)
  if (risk.model_id !== participant.model_id || risk.model_sha256 !== participant.model_sha256) return abstain('model_pin_mismatch', ev)
  if (risk.status !== 'ok' || risk.score_cal == null || !(risk.score_cal >= 0 && risk.score_cal <= 1)) {
    const st = risk.status === 'ok' ? 'ok_without_score' : (risk.status || 'unknown')
    return abstain('risk_status', { ...ev, risk_status: risk.domain_reason ? st + ':' + risk.domain_reason : st })
  }
  if (!participant.calibration) return { ...byThreshold(risk.score_cal, participant.dead_threshold), evidence: ev }
  // the map is applied to the model's score first; the call threshold reads the mapped p, and the grid snaps it later
  if (!(calibration && calibration.id === participant.calibration.id && calibration.sha256 === participant.calibration.sha256)) {
    throw new Error('participant ' + participant.version + ' needs its calibration ' + participant.calibration.id + ' (loadCalibration)')
  }
  const p = applyCalibration(calibration, risk.score_cal)
  return { ...byThreshold(p, participant.dead_threshold), evidence: { ...ev, score_cal: risk.score_cal, calibration_id: calibration.id } }
}

// ── the bots' inputs and their evaluation (pure; the fitting is scripts/lib/fate-house-bots-fit.mjs) ──────────────
export const BOT_FEATURES = Object.freeze(['log_ref_liq', 'log_ref_mcap', 'ret15_mcap', 'ret15_liq', 'no_pair15', 'zoro_logit'])
export const BOT_P_MIN = 0.02
export const BOT_P_MAX = 0.98
const RET_CLIP = 3
const clip = (v, lo, hi) => (v < lo ? lo : v > hi ? hi : v)
/**
 * The bots' inputs of one market at its deadline: { x, null_reason }. x is null when the graduation slot has no market
 * observed by the deadline. A +15 min input is null unless that slot was observed no later than the deadline: a later look
 * at the coin would be information the call could not have had. zoroP is ZoroAgent's calibrated p, or null.
 */
export function botInputsOf ({ g, deadline, zoroP = null }) {
  const s = g && g.slots && g.slots.ref
  if (!s || s.status !== 'observed') return { x: null, null_reason: 'ref_slot_' + (s ? s.status || 'unknown' : 'missing') }
  const at = num(s.observed_at)
  if (at == null || at > deadline) return { x: null, null_reason: 'ref_slot_after_deadline' }
  const liq = num(s.liquidity_usd), mcap = num(s.mcap_usd)
  if (!(liq > 0) || !(mcap > 0)) return { x: null, null_reason: 'ref_market_unknown' }
  const zp = num(zoroP)
  const x = { log_ref_liq: Math.log(liq), log_ref_mcap: Math.log(mcap), ret15_mcap: null, ret15_liq: null, no_pair15: null,
    zoro_logit: zp == null ? null : Math.log(clip(zp, 0.01, 0.99) / (1 - clip(zp, 0.01, 0.99))) }
  const q = g.slots['15m']
  const qAt = q ? num(q.observed_at) : null
  if (q && qAt != null && qAt <= deadline) {
    if (q.status === 'no_pair') x.no_pair15 = 1
    else if (q.status === 'observed') {
      x.no_pair15 = 0
      const m15 = num(q.mcap_usd), l15 = num(q.liquidity_usd)
      if (m15 > 0) x.ret15_mcap = clip(Math.log(m15 / mcap), -RET_CLIP, RET_CLIP)
      if (l15 > 0) x.ret15_liq = clip(Math.log(l15 / liq), -RET_CLIP, RET_CLIP)
    }
  }
  return { x, null_reason: null }
}
const sigmoid = (z) => 1 / (1 + Math.exp(-z))
/** The bin of v among ascending edges: 0 .. edges.length (a value equal to an edge falls in the lower bin). */
export function binOf (edges, v) { let i = 0; while (i < edges.length && v > edges[i]) i++; return i }
function rawBotP (bots, id, x) {
  const m = bots.bots[id]
  if (!m) throw new Error('the bots file has no model for ' + id)
  const val = (f) => (x[f] == null ? null : x[f])
  switch (m.kind) {
    case 'stump': { const v = val(m.feature); return v == null ? m.p_missing : (v <= m.cut ? m.p_le : m.p_gt) }
    case 'table': { const v = val(m.feature); return v == null ? m.p_missing : m.p[binOf(m.edges, v)] }
    case 'table2': {
      const a = val(m.fa); if (a == null) return m.p_missing
      const b = val(m.fb); return m.p[binOf(m.ea, a)][b == null ? m.eb.length + 1 : binOf(m.eb, b)]
    }
    case 'logit': {
      let z = m.b
      m.features.forEach((f, i) => { const v = val(f); z += v == null ? m.w_missing[i] : m.w[i] * (v - m.mean[i]) / m.scale[i] })
      return sigmoid(z)
    }
    case 'nb': {
      let z = m.prior_logit
      for (const t of m.tables) { const v = val(t.feature); z += v == null ? t.llr_missing : t.llr[binOf(t.edges, v)] }
      return sigmoid(z)
    }
    case 'boost': {
      let z = m.base
      for (const st of m.stumps) { const v = val(st.feature); z += v == null ? st.m : (v <= st.cut ? st.l : st.r) }
      return sigmoid(z)
    }
    case 'mean': return m.of.reduce((a, o) => a + botPOf(bots, o, x), 0) / m.of.length
    default: throw new Error('unknown bot kind ' + m.kind)
  }
}
/** A bot's p = P(DEAD): its model on x, clipped to [BOT_P_MIN, BOT_P_MAX] and rounded to 3 decimals. */
export function botPOf (bots, id, x) {
  const p = rawBotP(bots, id, x)
  if (!Number.isFinite(p)) throw new Error('bot ' + id + ' gave a non-finite p')
  return Math.round(clip(p, BOT_P_MIN, BOT_P_MAX) * 1000) / 1000
}
/** The bots file from its text: hashed against the pin, its schema and every bot of BOT_PARTICIPANTS present. Throws on anything else. */
export function loadBots (text, pin = BOTS) {
  const doc = JSON.parse(text)
  if (sha256Hex(canonicalJson(doc)) !== pin.sha256) throw new Error('bots ' + pin.id + ': the file does not hash to the pinned sha256')
  if (!doc || doc.schema !== BOTS_SCHEMA || doc.id !== pin.id || !doc.bots || typeof doc.bots !== 'object') throw new Error('bots ' + pin.id + ': not a ' + BOTS_SCHEMA + ' file')
  for (const p of BOT_PARTICIPANTS) if (!doc.bots[p.id]) throw new Error('bots ' + pin.id + ': no model for ' + p.id)
  return Object.freeze({ id: doc.id, sha256: pin.sha256, bots: doc.bots })
}
const BOT_IDS = new Set(BOT_PARTICIPANTS.map((p) => p.id))

/** The call of one house participant on one market. */
export function houseCallOf (participant, { marketId, migratedAt, deadline, risk, prior, memory, calibration = null, botIn = null, bots = null }) {
  if (BOT_IDS.has(participant.id)) {
    // like the AI and its map: no inputs is a named ABSTAIN; a bot that does compute needs its pinned parameters
    if (!botIn || !botIn.x) return abstain('no_ref_market', { null_reason: botIn ? botIn.null_reason : 'no_inputs' })
    if (!(bots && bots.id === participant.model_id && bots.sha256 === participant.model_sha256)) {
      throw new Error('participant ' + participant.id + ' needs its bots file ' + participant.model_id + ' (loadBots)')
    }
    const p = botPOf(bots, participant.id, botIn.x)
    return { ...byThreshold(p, participant.dead_threshold), evidence: { bots_id: bots.id } }
  }
  switch (participant.id) {
    case AI_ID: return aiCallOf({ migratedAt, deadline, risk, participant, calibration })
    case 'house-always-dead': return { call: 'DEAD', p: null, abstain_reason: null, evidence: null }
    case 'house-base-rate': return prior && prior.prior ? { ...byThreshold(prior.prior.value, participant.dead_threshold), evidence: { prior_hash: prior.prior_hash } } : abstain('no_prior')
    case 'house-coin-flip': {
      const h = sha256Hex('fate-coin-flip-v1|' + marketId)
      return { call: (parseInt(h.slice(0, 2), 16) & 1) ? 'DEAD' : 'ALIVE', p: 0.5, abstain_reason: null, evidence: { flip_sha256: h } }
    }
    case 'house-memory': return memory && memory.memory
      ? { ...byThreshold(memory.memory.ref_share, participant.dead_threshold), evidence: { memory: memory.memory, memory_hash: memory.memory_hash } }
      : abstain('no_memory', { memory: null, memory_hash: null, memory_null_reason: memory ? memory.memory_null_reason : 'cohorts_missing' })
    default: throw new Error('unknown house participant ' + participant.id)
  }
}

/** The probability the score uses (RULE.scoring): p, the no-confidence default of the call, or null for ABSTAIN. */
export function scoringP (call, p, rule = RULE) {
  if (call === 'ABSTAIN') return null
  return p != null ? p : rule.scoring.no_confidence_p[call]
}

/**
 * The rows of one market: one per house participant whose slot is not in `taken`. `g` is the graduation snapshot row,
 * `risk` the AI's risk record (or null), `versions` the prior versions, `submittedAt` the run time.
 */
export function buildMarketRows ({ g, risk, versions, baseForward = null, submittedAt, missed = false, taken = new Set(), rule = RULE, calibration = null, bots = null }) {
  const migratedAt = g.migrated_at
  const marketId = marketIdOf(g.mint)
  const openAt = migratedAt + rule.deadline.stand_in_open_after_graduation_ms   // market_open_at is null: the stand-in
  const deadline = openAt + rule.deadline.window_ms
  const el = eligibilityOf(g, deadline, rule)
  const pr = priorOf(utcDay(migratedAt), baseForward)
  const mem = memoryOf(g, deadline, versions)
  const base = {
    format: rule.format, rule_id: rule.rule_id, market_kind: 'per_coin', market_id: marketId, market_id_scheme: rule.market.per_coin.id_scheme,
    mint: g.mint, pool: typeof g.pool === 'string' ? g.pool : null, market_day: utcDay(migratedAt), migrated_at: migratedAt,
    line: null, line_null_reason: 'per_coin_market', line_rule_id: null, line_inputs_hash: null,
    market_open_at: null, market_open_null_reason: 'fate_tick_not_live',
    open_for_deadline_at: openAt, open_basis: 'stand_in',
    lottery_selected: null, lottery_null_reason: 'fate_tick_not_live',
    call_deadline_at: deadline, deadline_rule: rule.deadline.id,
    outcome_at: migratedAt + rule.outcome.horizon_ms, outcome_rule: rule.outcome.id,
    eligibility_id: rule.eligibility.id, eligible: el.eligible, eligibility_reason: el.reason, ref_liq_usd: el.ref_liq_usd,
    prior: pr.prior, prior_hash: pr.prior_hash, prior_null_reason: pr.prior_null_reason,
    scoring_rule: rule.scoring.id, inputs_as_of: deadline, submitted_at: submittedAt,
  }
  // the bots read ZoroAgent's calibrated p of the same rule: computed once per market, only when the rule has bots
  let botIn = null
  if (!missed && rule.participants.some((p) => BOT_IDS.has(p.id))) {
    const ai = rule.participants.find((p) => p.id === AI_ID)
    const z = ai ? aiCallOf({ migratedAt, deadline, risk, participant: ai, calibration }) : null
    botIn = botInputsOf({ g, deadline, zoroP: z && z.call !== 'ABSTAIN' ? z.p : null })
  }
  const rows = []
  for (const p of rule.participants) {
    if (taken.has(slotKey(marketId, p.id))) continue
    const c = missed ? abstain('missed_seal_window') : houseCallOf(p, { marketId, migratedAt, deadline, risk, prior: pr, memory: mem, calibration, botIn, bots })
    rows.push({ ...base, participant_id: p.id, participant_type: p.type, participant_kind: p.kind, participant_version: p.version,
      participant_sha: participantSha(p), model_id: p.model_id, model_sha256: p.model_sha256,
      call: c.call, p_of: rule.market.per_coin.p_of, p: c.p, abstain_reason: c.abstain_reason, scoring_p: scoringP(c.call, c.p, rule), evidence: c.evidence ?? null })
  }
  return rows
}

/**
 * One Death count row (market_kind death_count): the day's set against `line`, committed with the market. The house does
 * not write these until the Fate tick publishes a line; the builder fixes the shape for every participant now.
 */
export function deathCountRow ({ marketDay, line, lineRuleId = null, lineInputsHash = null, marketOpenAt, participant, call, p = null, abstainReason = null, submittedAt, inputsAsOf, evidence = null, rule = RULE }) {
  if (!isValidDay(marketDay)) throw new Error('invalid market day ' + marketDay)
  const openAt = marketOpenAt != null ? marketOpenAt : dayEndMs(marketDay) - DAY_MS + rule.deadline.stand_in_open_after_graduation_ms
  const deadline = openAt + rule.deadline.window_ms
  return {
    format: rule.format, rule_id: rule.rule_id, market_kind: 'death_count', market_id: deathCountMarketIdOf(marketDay), market_id_scheme: rule.market.death_count.id_scheme,
    mint: null, pool: null, market_day: marketDay, migrated_at: null, line, line_null_reason: line == null ? 'line_not_published' : null,
    line_rule_id: lineRuleId, line_inputs_hash: lineInputsHash,
    market_open_at: marketOpenAt ?? null, market_open_null_reason: marketOpenAt != null ? null : 'fate_tick_not_live',
    open_for_deadline_at: openAt, open_basis: marketOpenAt != null ? 'open' : 'stand_in',
    lottery_selected: null, lottery_null_reason: 'not_per_coin',
    call_deadline_at: deadline, deadline_rule: rule.deadline.id,
    outcome_at: dayEndMs(marketDay) + rule.outcome.horizon_ms, outcome_rule: rule.outcome.id,
    eligibility_id: rule.eligibility.id, eligible: null, eligibility_reason: 'not_per_coin', ref_liq_usd: null,
    prior: null, prior_hash: null, prior_null_reason: 'not_per_coin',
    scoring_rule: rule.scoring.id, inputs_as_of: inputsAsOf ?? deadline, submitted_at: submittedAt,
    participant_id: participant.id, participant_type: participant.type, participant_kind: participant.kind, participant_version: participant.version,
    participant_sha: participantSha(participant), model_id: participant.model_id ?? null, model_sha256: participant.model_sha256 ?? null,
    call, p_of: rule.market.death_count.p_of, p, abstain_reason: abstainReason, scoring_p: scoringP(call, p, rule), evidence,
  }
}

/** Throws when a row is not an acceptable sealed call of FORMAT (the same rule for house and future external rows). */
export function validateRow (r) {
  if (!r || r.format !== FORMAT) throw new Error('not a ' + FORMAT + ' row')
  const kind = RULE.market[r.market_kind]
  if (r.market_kind !== 'per_coin' && r.market_kind !== 'death_count') throw new Error('market_kind is per_coin or death_count')
  if (r.market_kind === 'per_coin') {
    if (!isValidMint(r.mint) || r.market_id !== marketIdOf(r.mint)) throw new Error('bad market id')
    if (r.line != null || r.line_rule_id != null || r.line_inputs_hash != null) throw new Error('a per-coin market has no line')
  } else {
    if (r.mint != null || r.market_id !== deathCountMarketIdOf(r.market_day)) throw new Error('bad market id')
    if (!(typeof r.line === 'number' && r.line >= 0 && r.line <= 1)) throw new Error('a death count market carries its line, a share in [0, 1]')
    if (typeof r.line_rule_id !== 'string' || !r.line_rule_id || !/^[0-9a-f]{64}$/.test(String(r.line_inputs_hash))) throw new Error('a death count line is sealed with its rule id and inputs hash')
  }
  if (r.p_of !== kind.p_of) throw new Error('p is the probability of ' + kind.p_of + ' on a ' + r.market_kind + ' market')
  if (typeof r.participant_id !== 'string' || !r.participant_id) throw new Error('no participant id')
  if (r.participant_type !== 'agent' && r.participant_type !== 'human') throw new Error('participant_type is agent or human')
  if (r.participant_kind !== 'house' && r.participant_kind !== 'external') throw new Error('participant_kind is house or external')
  if (!kind.calls.includes(r.call)) throw new Error('call is one of ' + kind.calls.join(', ') + ' on a ' + r.market_kind + ' market')
  if (r.p != null && !(typeof r.p === 'number' && r.p >= 0 && r.p <= 1)) throw new Error('p outside [0, 1]')
  if (r.call === 'ABSTAIN' && (r.p != null || typeof r.abstain_reason !== 'string')) throw new Error('an ABSTAIN carries a reason and no probability')
  if (r.call !== 'ABSTAIN' && r.abstain_reason != null) throw new Error('only an ABSTAIN carries an abstain reason')
  if (r.scoring_p !== scoringP(r.call, r.p)) throw new Error('scoring_p is not what the scoring rule gives')
  const expectOpen = r.market_open_at != null ? r.market_open_at : (r.market_kind === 'per_coin' ? r.migrated_at + STAND_IN_OPEN_MS : r.open_for_deadline_at)
  if (r.open_for_deadline_at !== expectOpen || r.open_basis !== (r.market_open_at != null ? 'open' : 'stand_in')) throw new Error('the deadline does not count from the market open or its stand-in')
  if (r.market_kind === 'per_coin' && r.market_open_at != null && r.market_open_at > r.migrated_at + STAND_IN_OPEN_MS) throw new Error('late_open: a market opened after graduation + 20 min is not a market')
  if (r.call_deadline_at !== r.open_for_deadline_at + CALL_WINDOW_MS) throw new Error('the deadline is not open + 15 min')
  if (r.prior_hash == null ? typeof r.prior_null_reason !== 'string' : r.prior_hash !== sha256Hex(canonicalJson(r.prior))) throw new Error('prior_hash does not match the prior')
  const accepted = r.participant_kind === 'house' ? r.inputs_as_of : r.submitted_at
  if (!(typeof accepted === 'number' && typeof r.call_deadline_at === 'number' && accepted <= r.call_deadline_at)) throw new Error('late call refused: after its deadline')
}

const cmpRow = (a, b) => (a.market_id < b.market_id ? -1 : a.market_id > b.market_id ? 1 : a.participant_id < b.participant_id ? -1 : a.participant_id > b.participant_id ? 1 : 0)

/** The canonical batch text: valid rows sorted by (market, participant), canonical JSON, LF, trailing LF. */
export function batchText (rows) {
  if (!rows.length) throw new Error('an empty batch is not sealed')
  const day = rows[0].market_day
  const seen = new Set()
  for (const r of rows) {
    validateRow(r)
    if (r.market_day !== day) throw new Error('a batch holds one market day: ' + day + ' and ' + r.market_day)
    const k = slotKey(r.market_id, r.participant_id)
    if (seen.has(k)) throw new Error('one commit slot per (market, participant): ' + k + ' twice')
    seen.add(k)
  }
  return rows.slice().sort(cmpRow).map(canonicalJson).join('\n') + '\n'
}

const round3 = (x) => Math.round(x * 1000) / 1000
/** Per participant: calls, abstains, DEAD calls and the expected death count (sum of scoring_p), overall and eligible.
 *  Summed in canonical order: a float sum depends on its order, and the writer and the verifier must agree. */
export function summarize (rows) {
  const per = {}
  const markets = new Set()
  let eligibleMarkets = 0
  for (const r of rows.slice().sort(cmpRow)) {
    if (!markets.has(r.market_id)) { markets.add(r.market_id); if (r.eligible === true) eligibleMarkets++ }
    const s = per[r.participant_id] || (per[r.participant_id] = { calls: 0, abstains: 0, dead_calls: 0, expected_deaths: 0, eligible_calls: 0, expected_deaths_eligible: 0, abstain_reasons: {} })
    if (r.call === 'ABSTAIN') { s.abstains++; s.abstain_reasons[r.abstain_reason] = (s.abstain_reasons[r.abstain_reason] || 0) + 1; continue }
    s.calls++
    if (r.market_kind !== 'per_coin') continue      // a death count call is counted, its p is not an expected death
    if (r.call === 'DEAD') s.dead_calls++
    s.expected_deaths += r.scoring_p
    if (r.eligible === true) { s.eligible_calls++; s.expected_deaths_eligible += r.scoring_p }
  }
  for (const s of Object.values(per)) { s.expected_deaths = round3(s.expected_deaths); s.expected_deaths_eligible = round3(s.expected_deaths_eligible) }
  return { rows: rows.length, markets: markets.size, eligible_markets: eligibleMarkets, participants: per }
}

/** The memo of one batch: the digest and two counts that say nothing about any call. */
export function buildMemo ({ marketDay, batchId, sha256, summary }) {
  if (!isValidDay(marketDay)) throw new Error('invalid market day ' + marketDay)
  if (!isValidBatchId(batchId)) throw new Error('invalid batch id ' + batchId)
  if (!/^[0-9a-f]{64}$/.test(sha256)) throw new Error('invalid sha256')
  const memo = [MEMO_PREFIX, MEMO_VERSION, marketDay, batchId, 'sha256:' + sha256, 'n=' + summary.rows, 'm=' + summary.markets,
    'id=' + PROJECT_TAG].join(' ')
  if (Buffer.byteLength(memo, 'utf8') > MEMO_MAX_BYTES) throw new Error('memo over ' + MEMO_MAX_BYTES + ' bytes')
  return memo
}

/** Parse a memo of this kind; null for anything else (a malformed claim is not one of ours). */
export function parseMemo (s) {
  if (typeof s !== 'string') return null
  const t = s.trim().split(' ')
  if (t.length !== 8 || t[0] !== MEMO_PREFIX || t[1] !== MEMO_VERSION) return null
  if (!isValidDay(t[2]) || !isValidBatchId(t[3])) return null
  const m = /^sha256:([0-9a-f]{64})$/.exec(t[4])
  if (!m) return null
  const kv = {}
  for (const x of t.slice(5)) { const i = x.indexOf('='); if (i < 1 || Object.prototype.hasOwnProperty.call(kv, x.slice(0, i))) return null; kv[x.slice(0, i)] = x.slice(i + 1) }
  if (kv.id !== PROJECT_TAG) return null
  for (const k of ['n', 'm']) if (!/^\d+$/.test(kv[k] || '')) return null
  if (Object.keys(kv).length !== 3) return null
  return { market_day: t[2], batch_id: t[3], sha256: m[1], n: Number(kv.n), m: Number(kv.m) }
}

/** What a memo must say for these rows (the verifier compares it field by field). */
export function memoCounts (summary) { return { n: summary.rows, m: summary.markets } }

/** The last moment a batch may be sealed: its earliest call deadline plus MAX_SEAL_LAG_MS (review B3). */
export function sealDeadlineOf (rows) {
  let d = Infinity
  for (const r of rows) if (r.call_deadline_at < d) d = r.call_deadline_at
  return d + MAX_SEAL_LAG_MS
}

/** The moment the reveal of market day D is allowed (by the rule; the reveal also waits for every row's own outcome_at). */
export function revealAllowedAt (day, rule = RULE) { return dayEndMs(day) + rule.outcome.horizon_ms + REVEAL_GRACE_MS }

/** Parse a batch text back into rows (the verifier's side). Throws on a line that is not canonical or a row that is invalid. */
export function parseBatch (text) {
  if (typeof text !== 'string' || !text.endsWith('\n')) throw new Error('a batch ends with LF')
  const rows = []
  for (const line of text.slice(0, -1).split('\n')) {
    const r = JSON.parse(line)
    if (canonicalJson(r) !== line) throw new Error('a line is not canonical JSON')
    rows.push(r)
  }
  if (batchText(rows) !== text) throw new Error('rows are not in canonical order')
  return rows
}
