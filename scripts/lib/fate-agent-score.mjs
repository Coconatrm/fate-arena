// scripts/lib/fate-agent-score.mjs - the ONE scorer of sealed Fate calls (fate_seal_call_v1) against closed Fate markets
// (fate_proof_v1). The agent API's score route and the standalone checker scripts/fate-agent-score.mjs both call
// scoreParticipant() over the same inputs, so an agent's score on the API is by construction what an outsider recomputes
// from the revealed batches and the published proofs (owner 2026-11-27 "yes", PR-4 of the hackathon slice plan).
//
// Inputs, and where an outsider gets each:
//   rows     the sealed rows of the participant, each with `sealed` (its batch has a confirmed seal): the revealed day
//            directory (scripts/fate-agent-reveal.mjs; index.json names sealed per batch), checked on chain by
//            scripts/fate-agent-verify.mjs;
//   proofs   fate_proof_v1 documents of closed markets: the outcome of each market, checked by fate-verify (TZ 3.5). Here
//            only the proof's own hashes are recomputed (proofHashesMatch); a proof whose hashes fail is not used, and the
//            row says so. The outcome is the proof's verdict, never a second settlement.
// The rule is the PROOF's rule (proof.rule, hashed into proof.rule_hash): seal_margin_s and the scoring grid come from it.
//
// Per row (fate-core scoreCall, TZ 4.4): voided (VOID market) | unscored (no prior m, or a probability off the call grid,
// or an external row whose signature does not check) | late (accepted after its window, or its batch not sealed) |
// abstained (a = 0) | scored. Acceptance follows the frozen format: a house row by inputs_as_of <= call_deadline_at, an
// external row by submitted_at <= call_deadline_at - seal_margin_s (TZ 4.2: acceptance closes before the seal deadline).
// a = (m - y)^2 - (p - y)^2 with m = m_scored(prior), p = scoring_p, exact in units of 1e-4.
//
// This is NOT board_v1 (season, mandatory set, clustered interval): that is PR-5. It is the per-call record and its sum.
//
// Node builtins only (through fate-core and fate-agent-core), so the public verifier carries it unchanged.
// Base-port: pending - chain-agnostic scoring, pump.fun markets.

import { scoreCall, gridP, mScored, proofHashesMatch, roundHalfAway, fixed } from './fate-core.mjs'
import { canonicalJson, sha256Hex, isValidMint } from './fate-agent-core.mjs'
import { checkExternalRow } from './fate-agent-api-core.mjs'

export const SCORE_SCHEMA = 'fate_agent_score_v1'

/** fate_proof_v1 documents -> Map sealed market id ('pfgrad:<mint>') -> { outcome, proof_hash, fate_market_id, rule, deadline_s } | { bad }. */
export function outcomesOf (proofs) {
  const out = new Map()
  for (const p of proofs) {
    if (!p || p.schema !== 'fate_proof_v1' || !isValidMint(p.mint)) continue
    const id = 'pfgrad:' + p.mint
    if (!proofHashesMatch(p)) { out.set(id, { bad: 'proof_hash_mismatch', fate_market_id: p.market_id }); continue }
    const outcome = p.verdict && p.verdict.outcome
    if (outcome !== 'DEAD' && outcome !== 'ALIVE' && outcome !== 'VOID') { out.set(id, { bad: 'proof_without_outcome', fate_market_id: p.market_id }); continue }
    out.set(id, { outcome, proof_hash: p.proof_hash, fate_market_id: p.market_id, rule: p.rule,
      deadline_s: p.call_deadline && Number.isSafeInteger(p.call_deadline.time) ? p.call_deadline.time : null })
  }
  return out
}

/**
 * The house AI seals its model's own probability (e.g. 0.5600584, or 0.0155), and the call grid takes hundredths inside
 * p_range only, so such a row is unscored as sealed (its probability is not rounded when it is written). For
 * the house AI's OWN page lines (houseGrid, unranked, never the board) a house row is scored at its sealed probability put
 * on the grid by the m_scored steps: rounded half away to hundredths, then into p_range. A pure function of the sealed
 * number, so the outcome takes no part in it; an external row is never moved. -> the grid string, or null (ABSTAIN / none).
 */
export function houseGridP (row, rule) {
  if (!row || row.participant_kind !== 'house' || row.call === 'ABSTAIN' || row.scoring_p == null) return null
  const p = Number(row.scoring_p)
  if (!Number.isFinite(p) || p < 0 || p > 1) return null
  return mScored(String(row.scoring_p), rule)
}

/**
 * The score record of ONE sealed row against the outcomes; null when its market has not closed (nothing to say yet).
 * opts.houseGrid: score a house row at houseGridP (see there) and say so in `scored_p`; the leaf hash stays the sealed row's.
 */
export function scoreRow (row, outcomes, check = checkExternalRow, { houseGrid = false } = {}) {
  const o = outcomes.get(row.market_id)
  if (!o) return null
  const base = { market_id: row.market_id, fate_market_id: o.fate_market_id, market_day: typeof row.market_day === 'string' ? row.market_day : null,
    participant_id: row.participant_id, call: row.call, p: row.p,
    scoring_p: row.scoring_p, leaf_hash: sha256Hex(canonicalJson(row)), sealed: row.sealed === true, outcome: o.outcome ?? null, proof_hash: o.proof_hash ?? null }
  const res = (status, extra = {}) => ({ ...base, status, a: null, a_e4: null, points: null, ...extra })
  if (o.bad) return res('unscored', { unscored: o.bad })
  if (row.market_kind !== 'per_coin') return res('unscored', { unscored: 'market_kind_not_scored_v1' })
  const ext = row.participant_kind === 'external'
  if (ext) {
    const c = check(row)
    if (!c.ok) return res('unscored', { unscored: 'external_row_' + c.reason })
    if (o.deadline_s != null && row.call_deadline_at !== o.deadline_s * 1000) return res('unscored', { unscored: 'deadline_differs_from_proof' })
  }
  const deadlineS = Math.floor(row.call_deadline_at / 1000)
  const margin = Number.isSafeInteger(o.rule && o.rule.seal_margin_s) ? o.rule.seal_margin_s : null
  if (ext && margin == null) return res('unscored', { unscored: 'rule_without_seal_margin' })
  const acceptedAt = Math.floor((ext ? row.submitted_at : row.inputs_as_of) / 1000)
  const acceptUntil = ext ? deadlineS - margin : deadlineS
  let pH = null
  const snapped = houseGrid ? houseGridP(row, o.rule) : null
  if (row.call !== 'ABSTAIN') {
    const g = gridP(String(snapped ?? row.scoring_p), o.rule)
    if (!g.ok) return res('unscored', { unscored: g.reason })
    pH = g.h
  }
  const m = row.prior && typeof row.prior.value === 'number' ? String(row.prior.value) : null
  const s = scoreCall({ kind: 'per_coin', call: { side: row.call, p_h: pH, accepted_at: acceptedAt, owner: null },
    market: { outcome: o.outcome, m, accept_until: acceptUntil, late_seal: row.sealed !== true, excluded_owners: [] } }, o.rule)
  return snapped != null ? { ...base, scored_p: snapped, ...s } : { ...base, ...s }
}

/**
 * Every closed row of ONE participant -> { schema, participant_id, calls: [...], totals }. Rows sorted by market id, so the
 * API and the standalone checker print the same bytes. `rows` may hold other participants: they are left out.
 */
export function scoreParticipant (participantId, rows, outcomes, check = checkExternalRow, opts = {}) {
  const calls = []
  for (const r of rows.filter((x) => x && x.participant_id === participantId).sort((a, b) => (a.market_id < b.market_id ? -1 : a.market_id > b.market_id ? 1 : 0))) {
    const s = scoreRow(r, outcomes, check, opts)
    if (s) calls.push(s)
  }
  const t = { closed: calls.length, scored: 0, abstained: 0, voided: 0, late: 0, unscored: 0, excluded: 0, sum_a_e4: 0 }
  const days = new Set()
  for (const c of calls) {
    t[c.status] = (t[c.status] || 0) + 1
    if (c.status === 'scored') { t.sum_a_e4 += c.a_e4; if (c.market_day) days.add(c.market_day) }
  }
  // the UTC market days of the settled (scored) calls: board_v1 9.1 ranks a participant with >= 10 of them over >= 2 days
  t.scored_days = days.size
  t.sum_a = fixed(BigInt(t.sum_a_e4), 4)
  t.points = Number(roundHalfAway(BigInt(t.sum_a_e4), 10n))
  t.mean_a_scored = t.scored ? fixed(roundHalfAway(BigInt(t.sum_a_e4), BigInt(t.scored)), 4) : null
  return { schema: SCORE_SCHEMA, participant_id: participantId, calls, totals: t }
}

/** THE seal rule, the same as scripts/fate-agent-reveal.mjs: a batch is sealed when a signed attempt is confirmed or finalized. */
export const isSealedManifest = (m) => Boolean(m && Array.isArray(m.anchors) && m.anchors.some((x) => x && x.signature && (x.status === 'confirmed' || x.status === 'finalized')))

export const BOARD_SCHEMA = 'fate_board_v1'
export const BOARD_KINDS = Object.freeze(['all', 'agent', 'human'])
export const BOARD_CAVEATS = Object.freeze(['shadow: no places are given yet', 'luck is not excluded', 'not protected from wallet farms'])

/**
 * The board over the participants of `kind` (all | agent | human): each participant's totals from scoreParticipant, ordered
 * by mean skill over scored calls (none last), then by scored calls, then by id. kind is a display field and a filter
 * only: it changes no score.
 */
export function boardOf ({ participants, rows, outcomes, kind = 'all', check = checkExternalRow }) {
  if (!BOARD_KINDS.includes(kind)) throw new Error('board kind is all, agent or human')
  const byPid = new Map()
  for (const r of rows) { if (!byPid.has(r.participant_id)) byPid.set(r.participant_id, []); byPid.get(r.participant_id).push(r) }
  const out = []
  for (const p of participants) {
    if (kind !== 'all' && p.kind !== kind) continue
    const s = scoreParticipant(p.participant_id, byPid.get(p.participant_id) || [], outcomes, check)
    out.push({ participant_id: p.participant_id, kind: p.kind, name: p.agent_name, pubkey: p.agent_pubkey, primary: p.primary, totals: s.totals })
  }
  const mean = (x) => (x.totals.mean_a_scored == null ? -Infinity : Number(x.totals.mean_a_scored))
  out.sort((a, b) => mean(b) - mean(a) || b.totals.scored - a.totals.scored || (a.participant_id < b.participant_id ? -1 : 1))
  return { schema: BOARD_SCHEMA, kind, ranked: false, caveats: BOARD_CAVEATS, participants: out }
}
