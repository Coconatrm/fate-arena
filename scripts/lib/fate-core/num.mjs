// scripts/lib/fate-core/num.mjs - exact arithmetic for the Fate rule core: decimal strings as rationals, raw u64 amounts
// as BigInt, base58 to bytes. No floats anywhere on a decision path: a boundary written as "exactly 10x" in the TZ must be
// decided by integers, never by how a double rounds (TZ v0.7 section 3.1). Node builtins only; a leaf.
//
// Base-port: pending - Fate is Solana-only for now, the rule core is chain-agnostic.

const DEC_RE = /^(-?)(\d+)(?:\.(\d+))?$/
const U64_MAX = (1n << 64n) - 1n

/** A decimal string or a finite number -> { num: BigInt, den: BigInt } (den a power of ten), or null. */
export function parseDecimal (v) {
  let s
  if (typeof v === 'number') { if (!Number.isFinite(v)) return null; s = String(v) } else if (typeof v === 'string') s = v.trim()
  else return null
  if (/e/i.test(s)) return null            // 1e-7 style: not a decimal the protocol writes
  const m = DEC_RE.exec(s)
  if (!m) return null
  const frac = m[3] || ''
  const den = 10n ** BigInt(frac.length)
  let num = BigInt(m[2] + frac)
  if (m[1] === '-') num = -num
  return { num, den }
}

/** a/b compared with c/d for positive denominators: -1, 0, 1. */
export function cmpFrac (a, b, c, d) {
  const l = a * d, r = c * b
  return l < r ? -1 : l > r ? 1 : 0
}

/** Compare two parsed decimals. */
export const cmpDec = (x, y) => cmpFrac(x.num, x.den, y.num, y.den)

/** A raw u64 amount (decimal string, BigInt or safe integer) -> BigInt, or null when it is not one. */
export function u64 (v) {
  let b
  if (typeof v === 'bigint') b = v
  else if (typeof v === 'number') { if (!Number.isSafeInteger(v)) return null; b = BigInt(v) } else if (typeof v === 'string' && /^\d+$/.test(v)) b = BigInt(v)
  else return null
  return b >= 0n && b <= U64_MAX ? b : null
}

/** Round num/den (den > 0) to an integer, halves away from zero. */
export function roundHalfAway (num, den) {
  const neg = (num < 0n) !== (den < 0n)
  const n = num < 0n ? -num : num, d = den < 0n ? -den : den
  const q = (2n * n + d) / (2n * d)
  return neg ? -q : q
}

/** An integer count of 10^-places as a fixed decimal string: (2734, 4) -> "0.2734", (-5, 2) -> "-0.05". */
export function fixed (intVal, places) {
  const neg = intVal < 0n
  const s = (neg ? -intVal : intVal).toString().padStart(places + 1, '0')
  const out = places ? s.slice(0, s.length - places) + '.' + s.slice(s.length - places) : s
  return (neg ? '-' : '') + out
}

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
const B58_IDX = new Map(Array.from(B58, (c, i) => [c, i]))

/** Base58 (Bitcoin alphabet) -> Buffer; null on a character outside the alphabet or a wrong expected length. */
export function base58Bytes (s, expectLen = null) {
  if (typeof s !== 'string' || !s.length) return null
  let n = 0n
  for (const ch of s) {
    const v = B58_IDX.get(ch)
    if (v === undefined) return null
    n = n * 58n + BigInt(v)
  }
  const bytes = []
  while (n > 0n) { bytes.push(Number(n & 0xffn)); n >>= 8n }
  for (const ch of s) { if (ch !== '1') break; bytes.push(0) }
  bytes.reverse()
  const buf = Buffer.from(bytes)
  if (expectLen != null && buf.length !== expectLen) return null
  return buf
}

/**
 * Fail closed on a missing or malformed number: an undefined, NaN, fractional or out-of-range value is a refusal, never
 * a limit that silently disappears (a NaN compared with anything is false, so `now > NaN` would lift an embargo).
 */
export function requireInt (name, v, min = -Infinity) {
  if (!Number.isSafeInteger(v) || v < min) throw new TypeError('fate-core: ' + name + ' must be an integer' + (min > -Infinity ? ' >= ' + min : '') + ', got ' + String(v))
  return v
}

/** A hex string of exactly `len` bytes -> Buffer, or null. */
export function hexBytes (s, len) {
  if (typeof s !== 'string' || s.length !== len * 2 || !/^[0-9a-f]+$/.test(s)) return null
  return Buffer.from(s, 'hex')
}
