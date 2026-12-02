// scripts/lib/bench-anchor-core.mjs - the ONE definition of what a prospective-benchmark day anchor
// commits to. Read by scripts/bench-anchor.mjs (writes the anchor) and scripts/bench-anchor-verify.mjs
// (an outsider recomputes it). Node builtins only: the verifier must run on a bare `node`, with no
// `npm install`, for someone who has nothing but the public files.
//
// Owner decision 2026-10-09 ("1 and 2"): make the benchmark verifiable by outsiders - a daily time anchor
// of the previous UTC day's decision file in a Solana Memo transaction (docs/332).
//
// ── TWO DIGESTS, AND WHY NOT ONE ────────────────────────────────────────────────────────────────
// pub (the one outsiders check) = sha256 over the PUBLIC PROJECTION of the day's rows:
//   1. every line of the day file is parsed; a line that is not a JSON object with a valid record_id
//      is a torn fragment (the writer terminates a torn tail with LF, it never truncates) and is
//      counted `bad`, not hashed;
//   2. each row is reduced to the fixed field list PUB_FIELDS (bench_pub_v1), absent fields -> null,
//      a failure's internal error_code -> a coarse error_class;
//   3. rows are deduplicated by record_id, the FIRST in file order wins (the writer's own first_wins);
//   4. the projected rows are sorted by record_id and serialised as canonical JSON (keys sorted, no
//      whitespace), one per line, LF, trailing LF.
//   The digest is therefore a function of the SET of decisions, not of the bytes on disk:
//   - gzip rotation, CRLF conversion, key reordering or re-serialisation cannot change it;
//   - the writer is at-least-once: after a crash its outbox WAL is replayed and the same record can be
//     exported twice, in an order set by flush timing, not by decision time. Sorting + dedup makes the
//     replay invisible, where a file-order hash would have anchored an accident of the flush;
//   - the PUBLIC release file IS this preimage, byte for byte, so `sha256sum` of the public file equals
//     the anchored hex. An outsider needs neither our private file nor our code to check the hash.
//   Why a projection and not the full row: the release withholds fields (docs/332 §3). A digest over
//   the full row could never be recomputed from the release, which would make the anchor unverifiable
//   by exactly the people it is for.
// raw = sha256 over the decompressed bytes of the private day file, exactly as they are. Gzip-invariant
//   (decompression is lossless), but ANY other change - a CRLF conversion, a dropped torn fragment, a
//   re-serialisation - changes it. It lets the owner later show an auditor the full private file and
//   prove that it, too, is the file that existed at anchor time.
//
// ── WHY THE DAY FILE IS CLOSED AT 00:00Z (the "still growing" rule) ─────────────────────────────
// sidecar-writer.js routes every exported row to `<stream>-<day of persisted_at>.jsonl`, and
// persisted_at is set at flush time. A row still sitting in the outbox at midnight is therefore
// written to the NEXT day's file; yesterday's file cannot receive rows after 00:00Z plus the length of
// one flush. The anchor still waits a grace period and refuses a recently modified file.
// ⚠ Consequence for readers: the file day is the PERSIST day. A decision made at 23:59:59Z can sit in
// the next day's file. decided_day is in every row; the anchor anchors files, not decided_day.
//
// ── TWO KINDS OF ANCHOR: DAY AND RUN (docs/338 §4.3 and §7 A0; owner decisions 2026-10-11 Q1
// "run anchor - yes, A0 before A" and 2026-11-03 R2 "a cron line for the run anchor - yes") ────────
// The DAY anchor commits a CLOSED day and is sent the next day, i.e. AFTER the 24 h outcome of a
// decision of that day can be known - it proves nothing about the 24 h horizon. The RUN anchor is sent
// right after the logger run, chained in the same cron line, and commits the SAME digests over the SAME
// day file as it stands at the end of that run. Both kinds compare against one recomputed value, and
// the verifier's rule is unchanged: every commitment for day D (either kind) is collected and the
// EARLIEST decides. A day that received rows after its run anchor (a second run) has an earliest
// commitment that no longer matches the closed file - shown, never laundered by the later day anchor.
// The run memo:
//   risk-agent-bench-run v1 <day> <run_id> pub=sha256:<hex> raw=sha256:<hex> n=.. d=.. c=.. f=.. [o=..] bad=.. dup=.. r=<rows of this run> id=fc24a436
// The run id is POSITIONAL (the head is prefix, version, day, run); the rest are key=value. `id=` is
// REQUIRED on a run memo: the kind was born after the project tag, so it has no legacy form. `r=` is
// informative (how many of the n rows this run wrote); an outsider cannot recompute it, because the
// writer envelope (run_id) is withheld from the public release.

import crypto from 'crypto'

export const ANCHOR_VERSION = 'v1'
// ── MEMO PREFIX AND PROJECT TAG (owner decision 2026-10-11) ─────────────────────────────────────
// The product is not named yet, so the memo carries a NEUTRAL prefix plus a fixed project tag.
// `ANCHOR_VERSION` (v1) is the FORMAT version and did not change: the digests, the field order and the
// projection are the same; only the leading word changed and `id=` was appended as the LAST token.
// The writer emits ONLY `MEMO_PREFIX`. Readers accept every prefix in `MEMO_PREFIXES`.
export const MEMO_PREFIX = 'risk-agent-bench'
// LEGACY: the prefix of the anchors sent before 2026-10-11. The 2026-10-10 anchor (slot 455581440) is
// on mainnet with it and can never change, so it must keep verifying. A legacy memo carries no `id=`.
export const MEMO_PREFIX_LEGACY = 'solynx-bench'
export const MEMO_PREFIXES = Object.freeze([MEMO_PREFIX, MEMO_PREFIX_LEGACY])
// The RUN anchor kind (docs/338 §7 A0). A separate first word, so a reader of the day kind can never
// mistake a run memo for a day memo: MEMO_PREFIXES above stays the set of DAY prefixes.
export const MEMO_PREFIX_RUN = 'risk-agent-bench-run'
// Every first word that marks a memo as one of ours, whatever its kind.
export const MEMO_PREFIXES_ALL = Object.freeze([...MEMO_PREFIXES, MEMO_PREFIX_RUN])
// Fixed project tag, generated once by the Lead. Neutral - it carries no brand - and lets anyone
// recognise all our anchors by text alone, even if the signing key is ever rotated. Never change it:
// a memo of the current prefix with any other `id=` is a malformed claim, not one of ours.
export const PROJECT_TAG = 'fc24a436'
export const PROJECTION_VERSION = 'bench_pub_v1'
export const MEMO_MAX_BYTES = 566
export const STREAM = 'prospective-bench-decisions'
export const MEMO_PROGRAM_ID = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr'
export const MEMO_PROGRAM_ID_V1 = 'Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo'
const RECORD_ID_RE = /^[A-Za-z0-9._:\-]{1,256}$/
const DAY_RE = /^\d{4}-\d{2}-\d{2}$/
// A run id: what the writer envelope carries as run_id (the cron line sets APP_RUN_ID). No `=`, so it
// cannot pass for a key=value field; never a day, so namesDay() cannot read it as the day it names;
// a safe file name on every OS (no `:`, no leading dot), because the run manifest is named after it.
const RUN_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}$/
export function isValidRunId(s) { return typeof s === 'string' && RUN_ID_RE.test(s) && !DAY_RE.test(s) }

/** The published fields, in this exact list (bench_pub_v1). Changing it is a new projection version. */
export const PUB_FIELDS = Object.freeze([
  'record_id', 'schema', 'event', 'arm', 'mint', 'decided_at', 'decided_day',
  'decision', 'decision_basis', 'error_class',
  'sampling_version', 'stratum_band', 'stratum_pass', 'stratum_candidates', 'stratum_selected_in_band',
  'assignment_version', 'assignment_seed', 'assignment_p_control', 'assignment_u',
])

/**
 * Coarse class of a failure's error_code. The raw code can carry an internal message (a loopback
 * address, an exception text); the class keeps what an outsider needs - was it a timeout, a server
 * error, or "the token gave no decision" - and nothing about our hosts.
 */
export function errorClass(code) {
  if (code == null) return null
  const c = String(code)
  if (c === 'timeout') return 'timeout'
  if (/^HTTP_5\d\d$/.test(c)) return 'http_5xx'
  if (/^HTTP_4\d\d$/.test(c)) return 'http_4xx'
  if (c === 'no_decision') return 'no_decision'
  if (c === 'no_packet') return 'no_packet'
  return 'other'
}

/** One private row -> its public projection. Absent fields are null, never omitted (fixed shape). */
export function projectRow(r) {
  const n = (v) => (v === undefined ? null : v)
  return {
    record_id: r.record_id,
    schema: n(r._schema_version),
    event: n(r.event),
    arm: n(r.arm),
    mint: n(r.mint),
    decided_at: n(r.decided_at),
    decided_day: n(r.decided_day),
    decision: n(r.decision),
    decision_basis: Array.isArray(r.decision_basis) ? r.decision_basis.map(String) : [],
    error_class: r.event === 'bench_decision_failed' ? errorClass(r.error_code) : null,
    sampling_version: n(r.sampling_version),
    stratum_band: n(r.stratum_band),
    stratum_pass: n(r.stratum_pass),
    stratum_candidates: n(r.stratum_candidates),
    stratum_selected_in_band: n(r.stratum_selected_in_band),
    assignment_version: n(r.assignment_version),
    assignment_seed: n(r.assignment_seed),
    assignment_p_control: n(r.assignment_p_control),
    assignment_u: n(r.assignment_u),
  }
}

/** Canonical JSON: object keys sorted at every depth, no whitespace. Arrays keep their order. */
export function canonicalJson(v) {
  if (v === null || typeof v !== 'object') {
    if (typeof v === 'number' && !Number.isFinite(v)) throw new Error('non-finite number')
    return JSON.stringify(v)
  }
  if (Array.isArray(v)) return '[' + v.map(canonicalJson).join(',') + ']'
  const keys = Object.keys(v).filter(k => v[k] !== undefined).sort()
  return '{' + keys.map(k => JSON.stringify(k) + ':' + canonicalJson(v[k])).join(',') + '}'
}

/**
 * Bytes of a day file, already decompressed. Decompression lives in one place, jsonl-fs.mjs
 * (readJsonlBuffer) - tests/test-one-gz-door.mjs. Compressed bytes are refused, never digested as
 * text: a digest of the gzip stream would change at every rotation and match nothing.
 */
export function decodeFileBytes(buf) {
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) throw new Error('compressed day bytes - read the file through jsonl-fs readJsonlBuffer')
  return buf
}

const sha256hex = (b) => crypto.createHash('sha256').update(b).digest('hex')

/**
 * Digest a day file (private or public release - the same rules apply to both).
 * @param {Buffer} fileBuf the file as stored (plain or gzip)
 * @returns {{ pub_sha256, raw_sha256, raw_bytes, lines, rows, by_event, bad, dup, conflicting_dup,
 *            public_form, public_text, has_private_fields }}
 */
export function digestDay(fileBuf) {
  const raw = decodeFileBytes(fileBuf)
  const text = raw.toString('utf8')
  const lines = text.split(/\r?\n/)
  if (lines.length && lines[lines.length - 1] === '') lines.pop()
  const firstById = new Map()
  let bad = 0, dup = 0, conflicting = 0, nonEmpty = 0, privateFields = false
  const pubSet = new Set(PUB_FIELDS)
  for (const line of lines) {
    if (!line.trim()) continue
    nonEmpty++
    let o
    try { o = JSON.parse(line) } catch { bad++; continue }
    if (!o || typeof o !== 'object' || Array.isArray(o) || typeof o.record_id !== 'string' || !RECORD_ID_RE.test(o.record_id)) { bad++; continue }
    // A public row carries only projection fields (and `schema`); a private row carries
    // `_schema_version` and the withheld fields. Decided per row, never per file.
    const isPublic = ('schema' in o) && Object.keys(o).every(k => pubSet.has(k))
    if (!isPublic) privateFields = true
    const p = isPublic ? _publicRow(o) : projectRow(o)
    let c
    try { c = canonicalJson(p) } catch { bad++; continue }
    const prior = firstById.get(o.record_id)
    if (prior !== undefined) { dup++; if (prior !== c) conflicting++; continue }   // first in file order wins
    firstById.set(o.record_id, c)
  }
  const ids = [...firstById.keys()].sort()
  const publicText = ids.map(id => firstById.get(id) + '\n').join('')
  const byEvent = {}
  for (const id of ids) { const ev = JSON.parse(firstById.get(id)).event || 'unknown'; byEvent[ev] = (byEvent[ev] || 0) + 1 }
  return {
    pub_sha256: sha256hex(Buffer.from(publicText, 'utf8')),
    raw_sha256: sha256hex(raw),
    raw_bytes: raw.length,
    lines: nonEmpty,
    rows: ids.length,
    by_event: byEvent,
    bad, dup, conflicting_dup: conflicting,
    has_private_fields: privateFields,
    public_text: publicText,
  }
}

// A row of the public release is already projected: re-project it field by field so that a
// re-serialised public file (keys reordered, whitespace) digests the same, and no field is invented.
function _publicRow(o) {
  const out = {}
  for (const k of PUB_FIELDS) out[k] = (o[k] === undefined ? null : o[k])
  return out
}

const EVENT_TAGS = { bench_decision: 'd', bench_control: 'c', bench_decision_failed: 'f' }

/** The digest fields of a memo, shared by both kinds: one field order, one meaning. */
function _digestParts(dg) {
  const ev = dg.by_event || {}
  const other = Object.entries(ev).filter(([k]) => !EVENT_TAGS[k]).reduce((a, [, v]) => a + v, 0)
  const parts = ['pub=sha256:' + dg.pub_sha256, 'raw=sha256:' + dg.raw_sha256,
    'n=' + dg.rows, 'd=' + (ev.bench_decision || 0), 'c=' + (ev.bench_control || 0), 'f=' + (ev.bench_decision_failed || 0)]
  if (other) parts.push('o=' + other)
  parts.push('bad=' + dg.bad, 'dup=' + dg.dup)
  return parts
}

function _finishMemo(parts) {
  const memo = parts.join(' ')
  const bytes = Buffer.byteLength(memo, 'utf8')
  if (bytes > MEMO_MAX_BYTES) throw new Error('memo is ' + bytes + ' bytes, limit ' + MEMO_MAX_BYTES)
  return memo
}

/** The DAY memo string. Fixed field order; ASCII only. Throws when it would exceed MEMO_MAX_BYTES. */
export function buildMemo(day, dg) {
  if (!DAY_RE.test(day)) throw new Error('bad day: ' + day)
  const parts = [MEMO_PREFIX, ANCHOR_VERSION, day, ..._digestParts(dg)]
  parts.push('id=' + PROJECT_TAG)   // LAST, so the positional head (prefix, version, day) is unchanged
  return _finishMemo(parts)
}

/**
 * The RUN memo string (docs/338 §7 A0): the day file as it stands at the end of run `runId`, with the
 * same digests as the day memo, plus `r=` - how many of its rows that run wrote. Throws on a bad day,
 * a bad run id, a bad count, or a memo over MEMO_MAX_BYTES.
 */
export function buildRunMemo(day, runId, dg, runRows) {
  if (!DAY_RE.test(day)) throw new Error('bad day: ' + day)
  if (!isValidRunId(runId)) throw new Error('bad run id: ' + JSON.stringify(runId))
  if (!Number.isInteger(runRows) || runRows < 0) throw new Error('bad run row count: ' + runRows)
  const parts = [MEMO_PREFIX_RUN, ANCHOR_VERSION, day, runId, ..._digestParts(dg), 'r=' + runRows]
  parts.push('id=' + PROJECT_TAG)
  return _finishMemo(parts)
}

/**
 * How many rows of a PRIVATE day file the run `runId` wrote (writer envelope run_id), counted the way
 * digestDay counts rows: valid record_id only, first in file order wins. other_rows = the rest of the
 * file's rows (an earlier run of the same persist day).
 */
export function runRowCount(fileBuf, runId) {
  const text = decodeFileBytes(fileBuf).toString('utf8')
  const seen = new Set()
  let run = 0, other = 0
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue
    let o
    try { o = JSON.parse(line) } catch { continue }
    if (!o || typeof o !== 'object' || Array.isArray(o) || typeof o.record_id !== 'string' || !RECORD_ID_RE.test(o.record_id)) continue
    if (seen.has(o.record_id)) continue
    seen.add(o.record_id)
    if (o.run_id === runId) run++
    else other++
  }
  return { run_rows: run, other_rows: other }
}

/** Does a memo text START with one of our prefixes (day current / legacy, or run)? Says nothing about its shape. */
export function hasOurPrefix(s) {
  const t = String(s || '').trim().split(/\s+/)
  return MEMO_PREFIXES_ALL.includes(t[0])
}

/**
 * Parse a memo of ours, or null if it is not one (or is a malformed claim to be one).
 * DAY kind: the current prefix (`id=` optional, but when present it must equal PROJECT_TAG) and the
 * LEGACY prefix (exactly as it was written: no `id=`). RUN kind (MEMO_PREFIX_RUN): a valid run id as
 * the fourth token and `id=` REQUIRED, equal to PROJECT_TAG. A repeated key is malformed: with
 * `last wins` a memo `id=<other> id=<ours>` would pass a check it should fail.
 * Returns { kind: 'day' | 'run', run (run id or null), prefix, legacy, version, day, fields, id,
 * pub_sha256, raw_sha256, rows, run_rows }.
 */
export function parseMemo(s) {
  if (typeof s !== 'string') return null
  const t = s.trim().split(/\s+/)
  const isRun = t[0] === MEMO_PREFIX_RUN
  if ((!isRun && !MEMO_PREFIXES.includes(t[0])) || t.length < 4) return null
  const out = { kind: isRun ? 'run' : 'day', run: null, prefix: t[0], legacy: t[0] === MEMO_PREFIX_LEGACY, version: t[1], day: t[2], fields: Object.create(null) }
  if (!DAY_RE.test(out.day)) return null
  let head = 3
  if (isRun) {
    if (!isValidRunId(t[3])) return null
    out.run = t[3]
    head = 4
  }
  for (const kv of t.slice(head)) {
    const i = kv.indexOf('=')
    if (i <= 0) return null
    const k = kv.slice(0, i)
    if (Object.prototype.hasOwnProperty.call(out.fields, k)) return null
    out.fields[k] = kv.slice(i + 1)
  }
  if ('id' in out.fields && (out.legacy || out.fields.id !== PROJECT_TAG)) return null
  // A run memo has no legacy form, so its tag is not optional: absent = not one of ours.
  if (isRun && out.fields.id !== PROJECT_TAG) return null
  out.id = out.fields.id ?? null
  const hex = (v) => (typeof v === 'string' && /^sha256:[0-9a-f]{64}$/.test(v)) ? v.slice(7) : null
  out.pub_sha256 = hex(out.fields.pub)
  out.raw_sha256 = hex(out.fields.raw)
  out.rows = /^\d+$/.test(out.fields.n || '') ? Number(out.fields.n) : null
  out.run_rows = (isRun && /^\d+$/.test(out.fields.r || '')) ? Number(out.fields.r) : null
  return out
}

// ── "THE ANCHOR PRECEDES THE OUTCOME" (docs/338 §4.3) ──────────────────────────────────────────────
// A commitment proves a decision was not written with hindsight at horizon H only if it was made
// BEFORE the outcome at H could be known, i.e. before decided_at + H. The one rule, used by the
// verifier now and by the receipt (docs/338 Phase A) later:
//   - STRICT: a commitment at the very instant the outcome matures is not before it;
//   - a decision whose decided_at is LATER than the commitment that holds it is contradicted by the
//     chain (a commitment cannot precede the decision it commits): precedence is NOT established
//     (null), never `true` by arithmetic;
//   - no readable decided_at -> null.
export const OUTCOME_HORIZONS_MS = Object.freeze({ '24h': 24 * 3600 * 1000, '7d': 7 * 24 * 3600 * 1000 })

// An ISO time is read only with an explicit zone (Z or ±hh:mm): without one, Date.parse reads it as
// the LOCAL time of whoever runs the verifier, and the same file would give a different answer on
// another machine.
const ISO_WITH_ZONE_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/

/** decided_at as epoch ms: a finite number as is, a zoned ISO string parsed, anything else null. */
export function decidedAtMs(v) {
  if (typeof v === 'number') return Number.isFinite(v) ? v : null
  if (typeof v === 'string' && ISO_WITH_ZONE_RE.test(v)) { const t = Date.parse(v); return Number.isFinite(t) ? t : null }
  return null
}

/** true / false / null (not established) - see the rule above. */
export function anchorPrecedesOutcome(anchorMs, decidedAt, horizonMs) {
  const d = decidedAtMs(decidedAt)
  if (d == null || !Number.isFinite(anchorMs) || !Number.isFinite(horizonMs) || horizonMs <= 0) return null
  if (d > anchorMs) return null
  return anchorMs < d + horizonMs
}

/**
 * Per horizon, how many rows (decisions, controls and failures alike) of a public preimage (digestDay(...).public_text) a commitment at
 * anchorMs precedes. Counts only: { rows, undated, decided_after_anchor, horizons: { <h>: { precedes,
 * after, unknown } } }.
 */
export function precedenceSummary(publicText, anchorMs, horizons = OUTCOME_HORIZONS_MS) {
  const out = { rows: 0, undated: 0, decided_after_anchor: 0, horizons: {} }
  for (const h of Object.keys(horizons)) out.horizons[h] = { precedes: 0, after: 0, unknown: 0 }
  for (const line of String(publicText).split('\n')) {
    if (!line.trim()) continue
    let o
    try { o = JSON.parse(line) } catch { continue }
    out.rows++
    const d = decidedAtMs(o && o.decided_at)
    if (d == null) out.undated++
    else if (d > anchorMs) out.decided_after_anchor++
    for (const [h, ms] of Object.entries(horizons)) {
      const v = anchorPrecedesOutcome(anchorMs, d, ms)
      if (v === true) out.horizons[h].precedes++
      else if (v === false) out.horizons[h].after++
      else out.horizons[h].unknown++
    }
  }
  return out
}

/** Day name of a decision file from its path (`...-YYYY-MM-DD.jsonl[.gz]`), or null. */
export function dayFromFileName(p) {
  const m = /(\d{4}-\d{2}-\d{2})\.jsonl(\.gz)?$/.exec(String(p))
  return m ? m[1] : null
}

// ── base58 (Bitcoin alphabet) - signatures, keys and the Memo instruction data in a `json` transaction ──
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
const B58_MAP = new Map([...B58].map((c, i) => [c, i]))
export function base58Encode(bytes) {
  const b = Buffer.from(bytes)
  let zeros = 0
  while (zeros < b.length && b[zeros] === 0) zeros++
  const digits = []
  for (let i = zeros; i < b.length; i++) {
    let carry = b[i]
    for (let j = 0; j < digits.length; j++) { carry += digits[j] << 8; digits[j] = carry % 58; carry = (carry / 58) | 0 }
    while (carry) { digits.push(carry % 58); carry = (carry / 58) | 0 }
  }
  return '1'.repeat(zeros) + digits.reverse().map(d => B58[d]).join('')
}
export function base58Decode(s) {
  let zeros = 0
  while (zeros < s.length && s[zeros] === '1') zeros++
  const bytes = []
  for (let i = zeros; i < s.length; i++) {
    const v = B58_MAP.get(s[i])
    if (v === undefined) throw new Error('invalid base58 character')
    let carry = v
    for (let j = 0; j < bytes.length; j++) { carry += bytes[j] * 58; bytes[j] = carry & 0xff; carry >>= 8 }
    while (carry) { bytes.push(carry & 0xff); carry >>= 8 }
  }
  return Buffer.from([...new Array(zeros).fill(0), ...bytes.reverse()])
}

/** A real calendar day in YYYY-MM-DD (2026-13-45 passes the regex but is no day). */
export function isValidDay(day) {
  if (typeof day !== 'string' || !DAY_RE.test(day)) return false
  const t = Date.parse(day + 'T00:00:00Z')
  return Number.isFinite(t) && new Date(t).toISOString().slice(0, 10) === day
}

/** End of a UTC day in ms. */
export function dayEndMs(day) { return Date.parse(day + 'T00:00:00Z') + 86400000 }
