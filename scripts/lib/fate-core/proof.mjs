// scripts/lib/fate-core/proof.mjs - the proof object fate_proof_v1 (TZ v0.7 section 3.4) and its hash.
//
// proof_hash = "sha256:" + hex sha256 of the canonical JSON (= JCS for these values, see rule.mjs) of the document WITHOUT
// the proof_hash field. Times are integer seconds; raw amounts and fractions are strings, and canonicalJsonStrict refuses
// anything else, so two implementations cannot disagree about a float.
//
// The schedule block follows the seed embargo of TZ 3.3: before the end of the last close window only close_seed_sha256
// and seed_committed_at exist; the seed, the applied jitter and the targets are added together after it.
//
// Base-port: pending - Fate is Solana-only for now, the rule core is chain-agnostic.

import { hashOf, ruleHash, RULE_DRAFT } from './rule.mjs'
import { closeTargets, lastWindowEnd } from './settle.mjs'

export const PROOF_SCHEMA = 'fate_proof_v1'
export const COUNT_PROOF_SCHEMA = 'fate_count_proof_v1'
export const PROOF_KEYS = Object.freeze(['schema', 'market_id', 'mint', 'decimals', 'pool', 'base_vault', 'quote_vault', 'creator_pubkey',
  'graduation', 'capture', 'transport', 't_open', 'call_deadline', 'open_commit', 'schedule', 'selection', 'prior', 'rule', 'rule_hash',
  'code', 'reads', 'verdict', 'exclusions', 'scoring'])

/** The schedule block at `nowS`: the seed and the targets only after the last close window (TZ 3.3 embargo). */
export function scheduleBlock ({ migratedAtS, closeSeed, closeSeedSha256, seedCommittedAt }, nowS, rule = RULE_DRAFT) {
  const block = { close_seed_sha256: closeSeedSha256, seed_committed_at: seedCommittedAt }
  // lastWindowEnd throws on a missing time; the embargo lifts only on a strict, integer comparison
  const end = lastWindowEnd(migratedAtS, rule)
  if (!Number.isSafeInteger(nowS) || !(nowS > end)) return block
  const t = closeTargets(migratedAtS, closeSeed, rule)
  return { ...block, close_seed: closeSeed, close_jitter_applied_s: t.jitter, close_targets: t.targets }
}

/** The proof hash of a document (its own proof_hash field, if present, is left out). */
export function proofHash (doc) {
  const { proof_hash: _omit, ...rest } = doc
  return hashOf(rest)
}

/**
 * A complete fate_proof_v1 from its parts: every key of PROOF_KEYS present (a value not known is null, never absent),
 * rule_hash recomputed from `rule`, proof_hash added. Throws on a missing key or a non-hashable value.
 */
export function sealProof (parts) {
  const doc = { schema: PROOF_SCHEMA }
  for (const k of PROOF_KEYS) {
    if (k === 'schema' || k === 'rule_hash') continue
    if (!Object.prototype.hasOwnProperty.call(parts, k)) throw new Error('fate_proof_v1: missing ' + k)
    doc[k] = parts[k]
  }
  doc.rule_hash = ruleHash(doc.rule)
  if (parts.rule_hash != null && parts.rule_hash !== doc.rule_hash) throw new Error('fate_proof_v1: rule_hash does not match rule')
  doc.proof_hash = proofHash(doc)
  return doc
}

/** Does a document's proof_hash and rule_hash match its content? (the RULE item of fate-verify starts here) */
export function proofHashesMatch (doc) {
  try { return doc.rule_hash === ruleHash(doc.rule) && doc.proof_hash === proofHash(doc) } catch { return false }
}
