// scripts/lib/fate-core/pda.mjs - Solana program-derived addresses without @solana/web3.js, so fate-verify (PR-3) can
// check `canonicalPoolPda(mint) == pool` (TZ v0.7 section 3.5 ORIGIN) from a copy outside this repository.
//
// findProgramAddress is the runtime's rule: for bump 255 down to 0, sha256(seeds || [bump] || program_id ||
// "ProgramDerivedAddress"), and the first hash that is NOT a point of the ed25519 curve is the address. The curve test
// follows @noble/curves ExtendedPoint.fromHex with zip215 off, which is what web3.js PublicKey.isOnCurve calls: y must be
// below p, x must exist, and x = 0 with the sign bit set is not a point. tests/test-fate-verify.mjs pins both against
// web3.js on random bytes and on real mints.
//
// Base-port: no - Solana addresses.

import crypto from 'node:crypto'
import { base58Bytes } from './num.mjs'

const P = (1n << 255n) - 19n
const mod = (a) => { const r = a % P; return r >= 0n ? r : r + P }
function pow (b, e) {
  let r = 1n
  b = mod(b)
  while (e > 0n) { if (e & 1n) r = mod(r * b); b = mod(b * b); e >>= 1n }
  return r
}
const inv = (a) => pow(a, P - 2n)
const D = mod(-121665n * inv(121666n))
const SQRT_M1 = pow(2n, (P - 1n) / 4n)

/** Is a 32-byte string the encoding of a point of ed25519? (the PDA rule: an address must NOT be one) */
export function isOnCurve (bytes) {
  if (!bytes || bytes.length !== 32) return false
  const b = Buffer.from(bytes)
  const sign = (b[31] & 0x80) !== 0
  b[31] &= 0x7f
  const y = BigInt('0x' + Buffer.from(b).reverse().toString('hex'))
  if (y >= P) return false
  const y2 = mod(y * y)
  const u = mod(y2 - 1n), v = mod(D * y2 + 1n)
  const v3 = mod(v * v * v), v7 = mod(v3 * v3 * v)
  let x = mod(u * v3 * pow(u * v7, (P - 5n) / 8n))
  const vx2 = mod(v * x * x)
  if (vx2 === u) { /* root found */ } else if (vx2 === mod(-u)) x = mod(x * SQRT_M1)
  else return false
  return !(x === 0n && sign)
}

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
/** Bytes -> base58 (Bitcoin alphabet). */
export function base58Encode (bytes) {
  const buf = Buffer.from(bytes)
  let n = BigInt('0x' + (buf.toString('hex') || '0'))
  let out = ''
  while (n > 0n) { out = B58[Number(n % 58n)] + out; n /= 58n }
  for (const x of buf) { if (x !== 0) break; out = '1' + out }
  return out
}

const PDA_MARKER = Buffer.from('ProgramDerivedAddress')

/** findProgramAddress(seeds, programId) -> base58 address, or null (no bump gives an off-curve hash, or a bad key). */
export function findProgramAddress (seeds, programId) {
  const prog = base58Bytes(programId, 32)
  if (!prog || !Array.isArray(seeds) || seeds.some((s) => !Buffer.isBuffer(s) || s.length > 32)) return null
  for (let bump = 255; bump >= 0; bump--) {
    const h = crypto.createHash('sha256').update(Buffer.concat([...seeds, Buffer.from([bump]), prog, PDA_MARKER])).digest()
    if (!isOnCurve(h)) return base58Encode(h)
  }
  return null
}

const PUMP_FUN = '6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P'
const PUMPSWAP = 'pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA'
const WSOL = 'So11111111111111111111111111111111111111112'

/**
 * The canonical PumpSwap migration pool of a pump.fun mint (the seeds of scripts/lib/creator-fee-display.mjs
 * canonicalPoolPda): authority = PDA(['pool-authority', mint], pump.fun); pool = PDA(['pool', u16 0, authority, mint, wSOL],
 * PumpSwap). -> base58 or null for a bad mint.
 */
export function canonicalPoolPda (mint) {
  const m = base58Bytes(mint, 32)
  if (!m) return null
  const authority = findProgramAddress([Buffer.from('pool-authority'), m], PUMP_FUN)
  if (!authority) return null
  return findProgramAddress([Buffer.from('pool'), Buffer.alloc(2), base58Bytes(authority, 32), m, base58Bytes(WSOL, 32)], PUMPSWAP)
}
