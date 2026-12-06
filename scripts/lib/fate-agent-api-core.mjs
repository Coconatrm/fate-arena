// scripts/lib/fate-agent-api-core.mjs - the pure rules of the Fate Arena agent API (PR-4 of the hackathon slice plan,
// C:\GT\Report\fate-hackathon-slice-plan-2026-11-26.md; Fate TZ v0.7 sections 4.2, 4.6, 4.7, 5.3). No I/O, no clock, no
// randomness: time, salt and the stores are arguments. Node builtins only, so the public verifier can carry it.
//
// Owner decision 2026-11-27 (in English "yes"): build the agent API in SHADOW behind a default-off flag. Points only: the API
// takes no money, holds no funds and gives no trading advice.
//
// ── WHAT A PARTICIPANT SIGNS: one path for agents and humans ──────────────────────────────────────────────────────
// Owner decision 2026-11-27 (relayed by the Lead; it reverses S2 of the slice plan): humans play on the same arena as
// agents, through the SAME registration, forecast, receipt, seal and score. A human signs with a browser wallet (Phantom
// signMessage: ed25519 over the message bytes as given), an agent with its own key; the server cannot tell them apart and
// does not try. `kind` (agent | human) is declared at registration and is shown on the receipt and the board, and is used
// for NOTHING else: no rule, limit or score reads it.
// Keys are ed25519; public keys and signatures are base58 (the Solana convention), and only the canonical base58 spelling
// of a key is accepted, so one key never gets two ids.
// Every signed message is a HUMAN-READABLE text the server rebuilds from the request fields (registrationText, callText):
// it names the domain, states that the signature moves no funds and that the arena is points only, and carries the market,
// the side, the probability, the participant and a nonce. A signature is checked against the text the SERVER renders, so
// a signature over any other text (another domain, another market, another nonce) does not verify. The same nonce store
// serves the API and the browser, so one signature is accepted once, wherever it is sent.
//   registration  msg = { domain: 'fate-arena', action: 'register', kind, agent_pubkey, agent_name, primary, chain: 'mainnet',
//                         owner_pubkey, nonce, expires }, signed over registrationText(msg) TWICE: by the owner's wallet and
//                 by the participant key (it proves the key exists, so nobody registers a key they do not hold). A human
//                 is their own owner: agent_pubkey = owner_pubkey, and the wallet signs both. The server keeps no secret.
//   forecast      body = { target, side, p, agent_pubkey, nonce, ts }, signed by the participant key over callText(body).
//                 target is the sealed market id 'pfgrad:<mint>'; side ALIVE | DEAD | ABSTAIN; p the probability of DEAD as
//                 a two-decimal STRING on the call grid [0.05, 0.95] or null (no-confidence default); nonce 16 random bytes
//                 as 32 hex; ts the client's integer seconds. (TZ 4.2 named sha256(JCS(body)); a wallet shows the text it
//                 signs, so the text replaces the digest for both kinds, and the body's JCS sha256 stays in the row.)
//
// ── WHAT THE SERVER DECIDES, NEVER THE CLIENT ────────────────────────────────────────────────────────────────────────
// The acceptance moment is the SERVER's clock. The client's ts only has to sit within TS_SKEW_S of it (a stale signed body
// replayed later is refused even before its nonce is looked up). Acceptance closes at call_deadline - seal_margin_s
// (fate-core acceptance(), FATE_RULE); a later call is refused `late`. One call per (agent, target), never changed; one
// nonce per agent, kept for the season.
//
// ── THE SEALED ROW ───────────────────────────────────────────────────────────────────────────────────────────────────
// An accepted call becomes a row of the FROZEN format fate_seal_call_v1 (scripts/lib/fate-agent-core.mjs), participant_kind
// 'external', judged by submitted_at. It is sealed by the house writer (scripts/fate-agent-calls.mjs) in the same batch,
// with the same memo and the same seal as the house calls, and revealed and verified by the same scripts: there is no
// second path. Fields the frozen format has no slot for travel in `evidence` (schema fate_external_call_v1): the signed
// body, its sha256, the agent's signature, the registration hash and a 32-byte salt, so the leaf hash a receipt carries
// cannot be guessed from the call. The receipt is { leaf_hash = sha256(canonicalJson(row)), row }: after the reveal the
// agent finds a line of a revealed batch equal to canonicalJson(row), and the batch's sha256 in a memo on chain.
//
// Base-port: pending - the API is chain-agnostic, the markets are pump.fun graduates.

import crypto from 'node:crypto'
import {
  FORMAT, RULE, canonicalJson, sha256Hex, isValidMint, isValidDay, marketIdOf, scoringP, validateRow, priorOf, utcDay,
} from './fate-agent-core.mjs'
import { base58Bytes, validateCall, acceptance } from './fate-core.mjs'

export const API_VERSION = 'fate_agent_api_v1'
export const DOMAIN = 'fate-arena'
export const CHAIN = 'mainnet'
export const REGISTRATION_SCHEMA = 'fate_agent_registration_v1'
export const EVIDENCE_SCHEMA = 'fate_external_call_v1'
export const RECEIPT_SCHEMA = 'fate_receipt_v1'
export const PARTICIPANT_PREFIX = 'ext:'
export const PARTICIPANT_VERSION = API_VERSION
// The client's ts may differ from the server's clock by this much; beyond it the body is refused (stale or from the future).
export const TS_SKEW_S = 120
// A registration message lives at most this long; one past its expiry is refused.
export const REGISTRATION_TTL_MAX_S = 600
export const MAX_AGENTS_PER_OWNER = 3
// Owners are wallets and wallets are cheap: in shadow the whole registry is capped, so registrations cannot grow the file
// (and the per-agent rows) without bound. Raising it is a decision for the open arena, not a tuning knob.
export const MAX_AGENTS_TOTAL = 200
export const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 ._-]{1,31}$/
const NONCE_RE = /^[0-9a-f]{32}$/
const SEAL_ID_RE = /^pfgrad:([1-9A-HJ-NP-Za-km-z]{32,44})$/
const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex')
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

/** Bytes -> base58 (Bitcoin alphabet). */
export function base58Encode (bytes) {
  const b = Buffer.from(bytes)
  let n = 0n
  for (const x of b) n = (n << 8n) | BigInt(x)
  let s = ''
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n }
  for (const x of b) { if (x !== 0) break; s = '1' + s }
  return s
}

/** A base58 string of exactly `len` bytes in its ONE canonical spelling -> Buffer, else null. */
export function canonicalB58 (s, len) {
  if (typeof s !== 'string' || s.length > 100) return null
  const b = base58Bytes(s, len)
  return b && base58Encode(b) === s ? b : null
}

/** ed25519 verify of `sigB58` over `msg` (Buffer) by `pubB58`; false on anything malformed, never a throw. */
export function verifyEd25519 (pubB58, msg, sigB58) {
  const pub = canonicalB58(pubB58, 32)
  const sig = canonicalB58(sigB58, 64)
  if (!pub || !sig || !Buffer.isBuffer(msg)) return false
  try {
    const key = crypto.createPublicKey({ key: Buffer.concat([SPKI_ED25519, pub]), format: 'der', type: 'spki' })
    return crypto.verify(null, msg, key, sig)
  } catch { return false }
}

export const KINDS = Object.freeze(['agent', 'human'])
const NOTICE = 'Signature only. This moves no funds and is not a transaction. Points only: no money, no prizes, no withdrawals.'
const str = (v) => (v === null || v === undefined ? '-' : String(v))

/** The text a registration is signed over (shown by a wallet). Every value comes from validated fields without newlines. */
export function registrationText (m) {
  return ['Fate Arena registration', NOTICE, '',
    'domain: ' + str(m.domain), 'action: ' + str(m.action), 'kind: ' + str(m.kind), 'name: ' + str(m.agent_name),
    'participant: ' + str(m.agent_pubkey), 'owner: ' + str(m.owner_pubkey), 'primary: ' + str(m.primary), 'chain: ' + str(m.chain),
    'nonce: ' + str(m.nonce), 'expires: ' + str(m.expires)].join('\n')
}
/** The text a forecast is signed over (shown by a wallet). */
export function callText (b) {
  return ['Fate Arena forecast', NOTICE, '',
    'domain: ' + DOMAIN, 'market: ' + str(b.target), 'side: ' + str(b.side), 'p(DEAD): ' + str(b.p),
    'participant: ' + str(b.agent_pubkey), 'nonce: ' + str(b.nonce), 'ts: ' + str(b.ts)].join('\n')
}
export const registrationBytes = (msg) => Buffer.from(registrationText(msg), 'utf8')
export const callBytes = (body) => Buffer.from(callText(body), 'utf8')
/** sha256 of the body's canonical JSON (kept in the row: the body hashed independently of how it was signed). */
export const callDigest = (body) => crypto.createHash('sha256').update(canonicalJson(body), 'utf8').digest()

const refuse = (reason, detail = null) => ({ ok: false, reason, ...(detail ? { detail } : {}) })
const isPlainObject = (v) => v != null && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype
const exactKeys = (o, keys) => isPlainObject(o) && Object.keys(o).length === keys.length && keys.every((k) => Object.prototype.hasOwnProperty.call(o, k))

export const REGISTRATION_KEYS = Object.freeze(['domain', 'action', 'kind', 'agent_pubkey', 'agent_name', 'primary', 'chain', 'owner_pubkey', 'nonce', 'expires'])
export const CALL_KEYS = Object.freeze(['target', 'side', 'p', 'agent_pubkey', 'nonce', 'ts'])

/**
 * The shape of a registration message: every field is validated BEFORE its text is rendered, so the text holds no free
 * input (no newline, no object, no unbounded string). null = well formed, else the refusal. The message route renders only
 * what passes here.
 */
export function registrationShape (m) {
  if (!exactKeys(m, REGISTRATION_KEYS)) return refuse('bad_message', 'fields: ' + REGISTRATION_KEYS.join(', '))
  if (m.domain !== DOMAIN || m.action !== 'register' || m.chain !== CHAIN) return refuse('wrong_domain')
  if (!canonicalB58(m.agent_pubkey, 32)) return refuse('bad_agent_pubkey')
  if (!canonicalB58(m.owner_pubkey, 32)) return refuse('bad_owner_pubkey')
  if (!KINDS.includes(m.kind)) return refuse('bad_kind')
  // a human is their own owner (one wallet signs both); an agent key is never its owner's wallet key
  if (m.kind === 'human' ? m.agent_pubkey !== m.owner_pubkey : m.agent_pubkey === m.owner_pubkey) return refuse(m.kind === 'human' ? 'human_is_own_owner' : 'agent_key_is_owner_key')
  if (typeof m.agent_name !== 'string' || !NAME_RE.test(m.agent_name)) return refuse('bad_agent_name')
  if (typeof m.primary !== 'boolean') return refuse('bad_primary')
  if (typeof m.nonce !== 'string' || !NONCE_RE.test(m.nonce)) return refuse('bad_nonce')
  if (!Number.isSafeInteger(m.expires)) return refuse('bad_expires')
  return null
}

/** The shape of a forecast body (validated before its text is rendered, as registrationShape). null = well formed. */
export function callShape (b) {
  if (!exactKeys(b, CALL_KEYS)) return refuse('bad_body', 'fields: ' + CALL_KEYS.join(', '))
  if (!canonicalB58(b.agent_pubkey, 32)) return refuse('bad_agent_pubkey')
  if (typeof b.nonce !== 'string' || !NONCE_RE.test(b.nonce)) return refuse('bad_nonce')
  if (!Number.isSafeInteger(b.ts)) return refuse('bad_ts')
  if (typeof b.target !== 'string' || !SEAL_ID_RE.test(b.target)) return refuse('bad_target')
  if (b.p !== null && (typeof b.p !== 'string' || !/^\d\.\d{2}$/.test(b.p))) return refuse('bad_p', 'p is a two-decimal string such as "0.62", or null')
  if (!['ALIVE', 'DEAD', 'ABSTAIN'].includes(b.side)) return refuse('bad_side')
  return null
}

/**
 * Check a registration request { message, owner_signature, agent_signature } at the server's `nowS` against the current
 * registry `reg` ({ byPubkey: Map, byOwner: Map owner -> [record], ownerNonces: Set }). -> { ok, record } | refusal.
 * Pure: the caller writes the record and then updates `reg` in the same serialized step.
 */
export function checkRegistration (req, { nowS, reg }) {
  if (!Number.isSafeInteger(nowS)) throw new Error('checkRegistration: nowS is the server clock in integer seconds')
  if (!exactKeys(req, ['message', 'owner_signature', 'agent_signature'])) return refuse('bad_request', 'fields: message, owner_signature, agent_signature')
  const m = req.message
  const shape = registrationShape(m)
  if (shape) return shape
  if (m.expires <= nowS) return refuse('expired')
  if (m.expires > nowS + REGISTRATION_TTL_MAX_S) return refuse('expires_too_far')
  const bytes = registrationBytes(m)
  if (!verifyEd25519(m.owner_pubkey, bytes, req.owner_signature)) return refuse('bad_owner_signature')
  if (!verifyEd25519(m.agent_pubkey, bytes, req.agent_signature)) return refuse('bad_agent_signature')
  if (reg.ownerNonces.has(m.owner_pubkey + '|' + m.nonce)) return refuse('replay')
  if (reg.byPubkey.has(m.agent_pubkey)) return refuse('agent_already_registered')
  if (reg.byPubkey.size >= MAX_AGENTS_TOTAL) return refuse('registrations_full')
  const mine = reg.byOwner.get(m.owner_pubkey) || []
  if (mine.length >= MAX_AGENTS_PER_OWNER) return refuse('owner_agent_limit')
  if (m.primary && mine.some((r) => r.primary)) return refuse('owner_has_primary')
  const record = {
    schema: REGISTRATION_SCHEMA, kind: m.kind, agent_pubkey: m.agent_pubkey, agent_name: m.agent_name, owner_pubkey: m.owner_pubkey,
    primary: m.primary, participant_id: PARTICIPANT_PREFIX + m.agent_pubkey, registered_at: nowS,
    message: m, owner_signature: req.owner_signature, agent_signature: req.agent_signature,
  }
  record.registration_sha256 = registrationSha(record)
  return { ok: true, record }
}

/** The hash a sealed row names its registration by: the signed message and both signatures (public, recomputable). */
export function registrationSha (record) {
  return sha256Hex(canonicalJson({ message: record.message, owner_signature: record.owner_signature, agent_signature: record.agent_signature }))
}

/** The participant definition hashed into participant_sha (fate_seal_call_v1). */
export function participantDefOf (record) {
  return { id: record.participant_id, type: record.kind, kind: 'external', version: PARTICIPANT_VERSION, agent_pubkey: record.agent_pubkey,
    agent_name: record.agent_name, owner_pubkey: record.owner_pubkey, primary: record.primary, registration_sha256: record.registration_sha256 }
}

/**
 * The open market a call targets, from the tick's market_open row (fate_market_row_v1) -> the facts the row and the
 * acceptance need, or null when the row is not an open per-coin market this API can take calls on.
 */
export function marketFactsOf (open) {
  if (!open || open.kind !== 'market_open' || !isValidMint(open.mint) || open.seal_market_id !== marketIdOf(open.mint)) return null
  const g = open.graduation
  if (!g || !Number.isSafeInteger(g.block_time) || !Number.isSafeInteger(open.t_open)) return null
  if (!open.call_deadline || !Number.isSafeInteger(open.call_deadline.time)) return null
  if (!isValidDay(open.market_day) || open.market_day !== utcDay(g.block_time * 1000)) return null
  return { market_id: open.seal_market_id, fate_market_id: open.market_id, mint: open.mint, pool: typeof open.pool === 'string' ? open.pool : null,
    market_day: open.market_day, migrated_at_s: g.block_time, t_open_s: open.t_open, deadline_s: open.call_deadline.time,
    rule_hash: open.rule_hash, shadow: open.shadow === true,
    lottery_selected: open.selection && typeof open.selection.selected === 'boolean' ? open.selection.selected : null,
    q_mig: typeof g.q_mig === 'string' && /^\d{1,20}$/.test(g.q_mig) ? g.q_mig : null }
}

/** The acceptance window of a market under `rule` (FATE_RULE): { ok, accept_until } | refusal (fate-core acceptance). */
export function windowOf (facts, nowS, rule) {
  return acceptance({ nowS, callsOpen: true, tOpenS: facts.t_open_s, deadlineS: facts.deadline_s, sealMarginS: rule.seal_margin_s, minCallWindowS: rule.min_call_window_s })
}

/**
 * Check one call request { body, signature } at the server's `nowS`. ctx: { agents: Map pubkey -> record, marketOf(target)
 * -> market facts | null, closed(target) -> bool, nonces: Set 'pubkey|nonce', slots: Set 'market|participant', rule }.
 * -> { ok, agent, facts, call: { side, p_h, p_source }, accept_until } | refusal. Pure.
 */
export function checkCall (req, { nowS, agents, marketOf, nonces, slots, rule }) {
  if (!Number.isSafeInteger(nowS)) throw new Error('checkCall: nowS is the server clock in integer seconds')
  if (!exactKeys(req, ['body', 'signature'])) return refuse('bad_request', 'fields: body, signature')
  const b = req.body
  const shape = callShape(b)
  if (shape) return shape
  // the signature first: nothing below is looked up for a body its key did not sign
  if (!verifyEd25519(b.agent_pubkey, callBytes(b), req.signature)) return refuse('bad_signature')
  const agent = agents.get(b.agent_pubkey)
  if (!agent) return refuse('unknown_agent')
  if (agent.revoked_at != null) return refuse('agent_revoked')
  if (Math.abs(nowS - b.ts) > TS_SKEW_S) return refuse('stale_ts', 'ts must be within ' + TS_SKEW_S + ' s of the server clock')
  if (nonces.has(b.agent_pubkey + '|' + b.nonce)) return refuse('replay')
  const c = validateCall({ kind: 'per_coin', side: b.side, p: b.p }, rule)
  if (!c.ok) return refuse(c.reason)
  const facts = marketOf(b.target)
  if (!facts) return refuse('unknown_market')
  if (facts.closed) return refuse('market_closed')            // settled or VOID: nothing is open to forecast
  const w = windowOf(facts, nowS, rule)
  if (!w.ok) return refuse(w.reason === 'late' ? 'late' : w.reason)
  if (slots.has(facts.market_id + '|' + agent.participant_id)) return refuse('already_called')
  return { ok: true, agent, facts, call: c, accept_until: w.accept_until }
}

/**
 * The sealed row (fate_seal_call_v1) of an accepted call. baseForward: the house's base forward document (baseForwardOf),
 * the same prior the house rows of the market carry. submittedAtMs: the server clock. salt: 32 random bytes as hex.
 */
export function buildExternalRow ({ ok, agent, facts, call, req, submittedAtMs, salt, baseForward, dayRule = RULE }) {
  if (!ok) throw new Error('buildExternalRow: not an accepted call')
  if (!/^[0-9a-f]{64}$/.test(String(salt))) throw new Error('buildExternalRow: salt is 32 bytes of hex')
  const pr = priorOf(facts.market_day, baseForward)
  const openMs = facts.t_open_s * 1000, deadlineMs = facts.deadline_s * 1000
  const p = call.p_source === 'given' ? call.p_h / 100 : null
  const row = {
    // the rule of the market's day (fate-agent-core ruleForDay): a day's rows never mix rules. The fields below are the same
    // in every pinned rule (tests/test-fate-agent.mjs pins that the rules differ only in rule_id and participants)
    format: FORMAT, rule_id: dayRule.rule_id, market_kind: 'per_coin', market_id: facts.market_id, market_id_scheme: RULE.market.per_coin.id_scheme,
    mint: facts.mint, pool: facts.pool, market_day: facts.market_day, migrated_at: facts.migrated_at_s * 1000,
    line: null, line_null_reason: 'per_coin_market', line_rule_id: null, line_inputs_hash: null,
    market_open_at: openMs, market_open_null_reason: null, open_for_deadline_at: openMs, open_basis: 'open',
    lottery_selected: facts.lottery_selected, lottery_null_reason: facts.lottery_selected == null ? 'no_selection_in_market_open' : null,
    call_deadline_at: deadlineMs, deadline_rule: RULE.deadline.id,
    outcome_at: facts.migrated_at_s * 1000 + RULE.outcome.horizon_ms, outcome_rule: RULE.outcome.id,
    eligibility_id: RULE.eligibility.id, eligible: null, eligibility_reason: 'external_call_no_pretick_eligibility', ref_liq_usd: null,
    prior: pr.prior, prior_hash: pr.prior_hash, prior_null_reason: pr.prior_null_reason,
    scoring_rule: RULE.scoring.id, inputs_as_of: submittedAtMs, submitted_at: submittedAtMs,
    participant_id: agent.participant_id, participant_type: agent.kind, participant_kind: 'external', participant_version: PARTICIPANT_VERSION,
    participant_sha: sha256Hex(canonicalJson(participantDefOf(agent))), model_id: null, model_sha256: null,
    call: call.side, p_of: RULE.market.per_coin.p_of, p, abstain_reason: call.side === 'ABSTAIN' ? 'agent_abstained' : null,
    scoring_p: scoringP(call.side, p),
    evidence: {
      schema: EVIDENCE_SCHEMA, api_version: API_VERSION, body: req.body, body_sha256: callDigest(req.body).toString('hex'),
      signed: 'fate_call_text_v1', agent_signature: req.signature, registration_sha256: agent.registration_sha256, fate_market_id: facts.fate_market_id,
      fate_rule_hash: facts.rule_hash, shadow: facts.shadow, salt,
    },
  }
  validateRow(row)
  return row
}

/** sha256 of the row's canonical JSON: the line the revealed batch must contain, hashed. */
export const leafHashOf = (row) => sha256Hex(canonicalJson(row))

/** The receipt of an accepted call: what an agent keeps to check the reveal later. */
export function receiptOf (row) {
  return { schema: RECEIPT_SCHEMA, kind: row.participant_type, market_id: row.market_id, fate_market_id: row.evidence.fate_market_id, agent_pubkey: row.evidence.body.agent_pubkey,
    participant_id: row.participant_id, call: row.call, p: row.p, scoring_p: row.scoring_p, submitted_at: row.submitted_at,
    call_deadline_at: row.call_deadline_at, leaf_hash: leafHashOf(row), salt: row.evidence.salt, row }
}

/** Recompute an external row's own claims: its body is the signed body, signed by its agent key, matching the row. */
export function checkExternalRow (row) {
  try { validateRow(row) } catch (e) { return refuse('invalid_row', String(e.message).slice(0, 120)) }
  const ev = row.evidence
  if (row.participant_kind !== 'external' || !ev || ev.schema !== EVIDENCE_SCHEMA) return refuse('not_external')
  const b = ev.body
  if (!exactKeys(b, CALL_KEYS)) return refuse('bad_body')
  if (callDigest(b).toString('hex') !== ev.body_sha256) return refuse('body_hash_mismatch')
  if (ev.signed !== 'fate_call_text_v1' || !verifyEd25519(b.agent_pubkey, callBytes(b), ev.agent_signature)) return refuse('bad_signature')
  if (row.participant_id !== PARTICIPANT_PREFIX + b.agent_pubkey) return refuse('participant_mismatch')
  if (b.target !== row.market_id || b.side !== row.call) return refuse('row_differs_from_body')
  const p = b.p == null ? null : Number(b.p)
  if (p !== row.p) return refuse('row_differs_from_body')
  // the fields the score reads are a function of the body: an edited scoring_p or abstain reason is not the signed call
  if (row.scoring_p !== scoringP(b.side, p) || row.p_of !== RULE.market.per_coin.p_of ||
    row.abstain_reason !== (b.side === 'ABSTAIN' ? 'agent_abstained' : null)) return refuse('row_differs_from_body')
  if (!KINDS.includes(row.participant_type)) return refuse('bad_kind')
  if (Math.abs(Math.floor(row.submitted_at / 1000) - b.ts) > TS_SKEW_S) return refuse('ts_outside_skew')
  return { ok: true }
}
