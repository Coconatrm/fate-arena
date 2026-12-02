// scripts/lib/fate-core/creation.mjs - the pool-creation transaction, found BY EFFECT (TZ v0.7 section 1.2 item 2, 3.2).
//
// Pure functions over transaction objects as `getTransaction(sig, { encoding: 'json', maxSupportedTransactionVersion: 1,
// commitment: 'finalized' })` returns them. The search is a decision function, not a loop: findPoolCreation() looks at what
// the caller has fetched so far and answers `need` (with the exact requests to send), `retry` (an RPC failure: the tick
// tries again next tick until late_open, then read_failed), `found`, or `refused` with one reason. So the RPC budget and
// the clock stay with the tick (PR-2), and every branch is testable on synthetic objects.
//
// Ported from the research labeller of 2026-11-26 (creationOf, the search before the recorded signature), made stricter to
// the TZ: the creation is the transaction that holds a PumpSwap create_pool instruction (Anchor discriminator) naming this
// pool, this mint and wSOL, in which the pool account had zero lamports before, neither vault was a token account before,
// and both are after. The capture's recorded signature is only a search cursor.
//
// Base-port: pending - Fate is Solana-only for now, the rule core is chain-agnostic.

import crypto from 'node:crypto'
import { base58Bytes } from './num.mjs'
import { WSOL_MINT, PUMP_FUN_PROGRAM, PUMPSWAP_PROGRAM, SPL_TOKEN_PROGRAM, TOKEN_2022_PROGRAM } from './rule.mjs'

export const MAX_TX_VERSION = 1   // the literal 1 in getTransactionRequest is what the repository's tx-version lock reads; keep both equal
export const SIG_PAGE_LIMIT = 1000
export const SIG_PAGES_MAX = 2
// At most this many getTransaction calls walk the older side (one per tick step); exhausted = create_not_found.
export const CREATION_TX_MAX = 100
// At most this many newer pages to reach the recorded slot when the older side holds no creation.
export const NEWER_PAGES_MAX = 2
const disc = (name) => crypto.createHash('sha256').update('global:' + name).digest().subarray(0, 8).toString('hex')
export const CREATE_POOL_DISC = disc('create_pool')     // e992d18ecf6840bc

/** The params of every getTransaction Fate sends (TZ 1.2: version 1 transactions are already on chain). */
export function getTransactionRequest (signature) {
  return { method: 'getTransaction', params: [signature, { encoding: 'json', maxSupportedTransactionVersion: 1, commitment: 'finalized' }] }
}
/** getSignaturesForAddress(pool) for the search: before a signature, or the newest page when `before` is null. */
export function signaturesRequest (address, before = null) {
  return { method: 'getSignaturesForAddress', params: [address, { limit: SIG_PAGE_LIMIT, commitment: 'finalized', ...(before ? { before } : {}) }] }
}

const keyStr = (k) => (typeof k === 'string' ? k : k && typeof k.pubkey === 'string' ? k.pubkey : null)

/** Every account key of a json-encoded transaction, loaded addresses included (writable, then readonly). */
export function accountKeysOf (tx) {
  const msg = tx && tx.transaction && tx.transaction.message
  if (!msg || !Array.isArray(msg.accountKeys)) return null
  const out = msg.accountKeys.map(keyStr)
  const la = (tx.meta && tx.meta.loadedAddresses) || {}
  for (const k of la.writable || []) out.push(keyStr(k))
  for (const k of la.readonly || []) out.push(keyStr(k))
  return out
}

/**
 * The instruction tree of a json-encoded transaction, flattened in execution order:
 * [{ program, accounts: [pubkey], data: Buffer|null, path: [ids of ancestors], id }]. Ancestry is rebuilt from
 * stackHeight; an inner instruction without stackHeight (old transactions) is taken as a direct child of its outer one.
 */
export function instructionTree (tx) {
  const keys = accountKeysOf(tx)
  const msg = tx && tx.transaction && tx.transaction.message
  if (!keys || !msg || !Array.isArray(msg.instructions)) return null
  const innerBy = new Map()
  for (const g of (tx.meta && tx.meta.innerInstructions) || []) innerBy.set(g.index, g.instructions || [])
  const node = (ix, id, path) => ({
    id, path,
    program: keys[ix.programIdIndex] ?? null,
    accounts: (ix.accounts || []).map((i) => keys[i] ?? null),
    data: typeof ix.data === 'string' ? base58Bytes(ix.data) || (ix.data === '' ? Buffer.alloc(0) : null) : null,
  })
  const out = []
  msg.instructions.forEach((ix, i) => {
    const top = node(ix, 'o' + i, [])
    out.push(top)
    const stack = [top]
    ;(innerBy.get(i) || []).forEach((inner, j) => {
      const h = Number.isInteger(inner.stackHeight) && inner.stackHeight >= 2 ? inner.stackHeight : 2
      while (stack.length > h - 1) stack.pop()
      const parentPath = stack.map((s) => s.id)
      const n = node(inner, 'o' + i + '.' + j, parentPath)
      out.push(n)
      stack.push(n)
    })
  })
  return out
}

const isCreatePoolOf = (ix, pool, mint) => ix.program === PUMPSWAP_PROGRAM && ix.data && ix.data.length >= 8 &&
  ix.data.subarray(0, 8).toString('hex') === CREATE_POOL_DISC &&
  ix.accounts.includes(pool) && ix.accounts.includes(mint) && ix.accounts.includes(WSOL_MINT)

// The first data byte of an SPL Token instruction is its index in the program's `TokenInstruction` enum
// (solana-program-library token/program/src/instruction.rs; Token-2022 keeps 0-24 identical and appends its
// extensions from 25 on, token/program-2022/src/instruction.rs). The names are the ones the programs log as
// "Program log: Instruction: <Name>", which is the independent vector tests/test-fate-core.mjs checks this table
// against, on real mainnet transactions.
export const TOKEN_OPCODE_NAMES = Object.freeze({
  0: 'InitializeMint', 1: 'InitializeAccount', 2: 'InitializeMultisig', 3: 'Transfer', 4: 'Approve', 5: 'Revoke',
  6: 'SetAuthority', 7: 'MintTo', 8: 'Burn', 9: 'CloseAccount', 10: 'FreezeAccount', 11: 'ThawAccount',
  12: 'TransferChecked', 13: 'ApproveChecked', 14: 'MintToChecked', 15: 'BurnChecked', 16: 'InitializeAccount2',
  17: 'SyncNative', 18: 'InitializeAccount3', 19: 'InitializeMultisig2', 20: 'InitializeMint2', 21: 'GetAccountDataSize',
  22: 'InitializeImmutableOwner', 23: 'AmountToUiAmount', 24: 'UiAmountToAmount',
})
// The ONLY token instructions treated as inert on a vault: they read sizes or convert amounts and write no account.
// Everything else that names a vault outside the allowed ancestry is a move - Transfer, MintTo, Burn, CloseAccount,
// SyncNative and their Checked forms move the balance; Approve, SetAuthority, Freeze/Thaw and the Initialize* family
// hand someone the power to move it or rebuild the account, which is not "a state the program set" either; and an
// unknown or empty opcode (any Token-2022 extension) is not provably inert. A refusal is cheaper than a traded baseline.
export const TOKEN_INERT_OPS = Object.freeze(new Set([21, 23, 24]))

/**
 * Instructions outside pump.fun's migration and PumpSwap create_pool that touch a vault through a token program with a
 * balance-moving opcode (TZ 1.2: by effect on the vaults, not by instruction names). [] = a clean baseline.
 */
export function vaultMovesOutsideCreation (tree, { pool, mint, vaults }) {
  const byId = new Map(tree.map((n) => [n.id, n]))
  const creates = tree.filter((n) => isCreatePoolOf(n, pool, mint))
  const allowed = new Set()
  for (const c of creates) {
    allowed.add(c.id)
    for (const a of c.path) { const an = byId.get(a); if (an && an.program === PUMP_FUN_PROGRAM) allowed.add(a) }
  }
  const moves = []
  for (const n of tree) {
    if (n.program !== SPL_TOKEN_PROGRAM && n.program !== TOKEN_2022_PROGRAM) continue
    if (!n.accounts.some((a) => vaults.includes(a))) continue
    const op = n.data && n.data.length ? n.data[0] : null
    if (op != null && TOKEN_INERT_OPS.has(op)) continue
    if (n.path.some((a) => allowed.has(a))) continue
    moves.push({ id: n.id, program: n.program, op })
  }
  return moves
}

const sigOf = (tx) => (tx && tx.transaction && Array.isArray(tx.transaction.signatures) ? tx.transaction.signatures[0] : null)

/**
 * Is `tx` the creation of `pool` for `mint`? -> { ok: true, creation } | { ok: false, reason }.
 * reason 'unreadable' (no token balances: TZ "no post balances is read_failed, never below_floor") or 'not_creation'.
 */
export function creationOf (tx, { pool, mint }) {
  if (!tx || !tx.meta || !tx.transaction) return { ok: false, reason: 'unreadable' }
  if (tx.meta.err != null) return { ok: false, reason: 'not_creation' }
  const keys = accountKeysOf(tx)
  const tree = instructionTree(tx)
  if (!keys || !tree) return { ok: false, reason: 'unreadable' }
  if (!tree.some((n) => isCreatePoolOf(n, pool, mint))) return { ok: false, reason: 'not_creation' }
  const pi = keys.indexOf(pool)
  if (pi < 0 || !Array.isArray(tx.meta.preBalances) || tx.meta.preBalances[pi] !== 0) return { ok: false, reason: 'not_creation' }
  const pre = tx.meta.preTokenBalances, post = tx.meta.postTokenBalances
  if (!Array.isArray(pre) || !Array.isArray(post)) return { ok: false, reason: 'unreadable' }
  const mine = post.filter((b) => b && b.owner === pool)
  const bv = mine.filter((b) => b.mint === mint), qv = mine.filter((b) => b.mint === WSOL_MINT)
  if (bv.length !== 1 || qv.length !== 1) return { ok: false, reason: 'not_creation' }
  const baseVault = keys[bv[0].accountIndex], quoteVault = keys[qv[0].accountIndex]
  if (!baseVault || !quoteVault) return { ok: false, reason: 'unreadable' }
  if (pre.some((b) => b && (keys[b.accountIndex] === baseVault || keys[b.accountIndex] === quoteVault))) return { ok: false, reason: 'not_creation' }
  const amt = (b) => (b.uiTokenAmount && typeof b.uiTokenAmount.amount === 'string' && /^\d+$/.test(b.uiTokenAmount.amount) ? b.uiTokenAmount.amount : null)
  const bMig = amt(bv[0]), qMig = amt(qv[0])
  if (bMig == null || qMig == null) return { ok: false, reason: 'unreadable' }
  return {
    ok: true,
    creation: {
      pool_create_signature: sigOf(tx), slot: tx.slot, block_time: tx.blockTime ?? null,
      base_vault: baseVault, quote_vault: quoteVault, b_mig: bMig, q_mig: qMig,
      decimals: bv[0].uiTokenAmount.decimals ?? null,
      vault_moves: vaultMovesOutsideCreation(tree, { pool, mint, vaults: [baseVault, quoteVault] }),
    },
  }
}

/** Did a NON-creation transaction (the capture's repeated migrate call) change a vault's token amount? (/fate/health counter) */
export function recordedTxMovedVault (tx, vaults) {
  const keys = accountKeysOf(tx)
  if (!keys || !tx.meta || !Array.isArray(tx.meta.preTokenBalances) || !Array.isArray(tx.meta.postTokenBalances)) return null
  const amountBy = (list) => {
    const m = new Map()
    for (const b of list) { const k = keys[b.accountIndex]; if (vaults.includes(k)) m.set(k, b.uiTokenAmount && b.uiTokenAmount.amount) }
    return m
  }
  const pre = amountBy(tx.meta.preTokenBalances), post = amountBy(tx.meta.postTokenBalances)
  return vaults.some((v) => (pre.get(v) ?? null) !== (post.get(v) ?? null))
}


const isRpcError = (x) => x && typeof x === 'object' && x.rpc_error === true
const pageReq = (pool, before, page) => ({ ...signaturesRequest(pool, before), page })

/**
 * The creation search as a decision over what is fetched so far.
 * input: { pool, mint, recorded: { signature, slot }, txs: { [sig]: tx | null | { rpc_error: true } },
 *          pages: the OLDER pages, [ { result: [sigInfo] } | { rpc_error: true } ] (page 0 before the recorded signature,
 *                 page 1 before the last of page 0),
 *          newer: the NEWER pages, [ { result } | { rpc_error } ] (page 0 without `before`, page j before the last of
 *                 page j-1); `latest` is accepted as newer[0] }
 * Every `need` request carries `page: 'older' | 'newer'` (getSignaturesForAddress) so the caller knows which list the
 * answer extends; it is not an RPC parameter.
 * returns { status: 'need', requests } | { status: 'retry', reason } | { status: 'found', via, creation }
 *       | { status: 'refused', reason: 'create_not_found' | 'ambiguous' | 'read_failed' | 'baseline_traded', detail }
 *
 * 1. The recorded signature itself.
 * 2. The older side, NEWEST FIRST, one getTransaction at a time, at most CREATION_TX_MAX transactions over at most
 *    SIG_PAGES_MAX pages: the first transaction creationOf accepts is the creation (the canonical PDA is created once:
 *    after it the pool account holds lamports, so no later transaction can pass the same test). The oldest signature is
 *    NOT the candidate: a real pool's history starts with transactions that name the PDA before it exists (real case,
 *    tests/fixtures/fate-tick/gap-oldest-not-creation.json).
 * 3. Only when the older history ended without a creation: the newer side must COVER the recorded slot (a page that
 *    reaches a lower slot, or a short page); on an active pool the newest page may hold only later slots
 *    (tests/fixtures/fate-tick/repeat-65KLnVyF.json), so it is paged further, at most NEWER_PAGES_MAX pages, and then
 *    refused create_not_found / recorded_slot_not_covered. The same-slot signatures listed after the recorded one are
 *    candidates; with nothing older at all, so is the oldest later one (a creation after the recorded call is ambiguous).
 */
export function findPoolCreation ({ pool, mint, recorded, txs = {}, pages = [], newer, latest }) {
  const has = (s) => Object.prototype.hasOwnProperty.call(txs, s)
  const judge = (c, via) => (c.vault_moves.length
    ? { status: 'refused', reason: 'baseline_traded', creation: c }
    : { status: 'found', via, creation: c })
  if (!recorded || typeof recorded.signature !== 'string' || !Number.isInteger(recorded.slot)) throw new TypeError('fate-core: recorded { signature, slot } required')
  if (!has(recorded.signature)) return { status: 'need', requests: [getTransactionRequest(recorded.signature)] }
  const rtx = txs[recorded.signature]
  if (rtx == null || isRpcError(rtx)) return { status: 'retry', reason: 'rpc_error' }
  const rc = creationOf(rtx, { pool, mint })
  if (rc.ok) return judge(rc.creation, 'recorded')
  if (rc.reason === 'unreadable') return { status: 'refused', reason: 'read_failed', detail: 'recorded_tx_unreadable' }
  const ok = (s) => s && s.err == null && typeof s.signature === 'string' && s.signature !== recorded.signature

  // 2. older side, newest first, one transaction at a time
  let budget = CREATION_TX_MAX
  let ended = false, olderAny = false
  for (let i = 0; i < SIG_PAGES_MAX; i++) {
    const pg = pages[i]
    if (!pg) return { status: 'need', requests: [pageReq(pool, i === 0 ? recorded.signature : pages[i - 1].result[pages[i - 1].result.length - 1].signature, 'older')] }
    if (pg.rpc_error || !Array.isArray(pg.result)) return { status: 'retry', reason: 'rpc_error' }
    for (const s of pg.result) {
      if (!ok(s)) continue
      olderAny = true
      if (budget === 0) return { status: 'refused', reason: 'create_not_found', detail: 'tx_budget_exhausted' }
      budget--
      if (!has(s.signature)) return { status: 'need', requests: [getTransactionRequest(s.signature)] }
      const t = txs[s.signature]
      if (t == null || isRpcError(t)) return { status: 'retry', reason: 'rpc_error' }
      const c = creationOf(t, { pool, mint })
      if (c.ok) return judge(c.creation, 'search')
      if (c.reason === 'unreadable') return { status: 'refused', reason: 'read_failed', detail: 'candidate_tx_unreadable' }
    }
    if (pg.result.length < SIG_PAGE_LIMIT) { ended = true; break }
  }
  if (!ended) return { status: 'refused', reason: 'create_not_found', detail: 'beyond_' + SIG_PAGES_MAX + '_pages' }

  // 3. newer side: cover the recorded slot first
  const nw = newer || (latest !== undefined && latest !== null ? [latest] : [])
  let covered = false
  for (let j = 0; j < NEWER_PAGES_MAX; j++) {
    const np = nw[j]
    if (!np) return { status: 'need', requests: [pageReq(pool, j === 0 ? null : nw[j - 1].result[nw[j - 1].result.length - 1].signature, 'newer')] }
    if (np.rpc_error || !Array.isArray(np.result)) return { status: 'retry', reason: 'rpc_error' }
    if (np.result.length < SIG_PAGE_LIMIT || np.result.some((s) => s && Number.isInteger(s.slot) && s.slot < recorded.slot)) { covered = true; break }
  }
  if (!covered) return { status: 'refused', reason: 'create_not_found', detail: 'recorded_slot_not_covered' }
  const fetchedNewer = nw.slice(0, NEWER_PAGES_MAX).flatMap((p) => p.result)
  const cand = new Map()
  for (const s of fetchedNewer) if (ok(s) && s.slot === recorded.slot) cand.set(s.signature, s)
  if (!olderAny) {
    const later = fetchedNewer.filter((s) => ok(s) && s.slot > recorded.slot)
    if (later.length) { const o = later[later.length - 1]; cand.set(o.signature, o) }
  }
  const missing = [...cand.keys()].filter((s) => !has(s))
  if (missing.length) return { status: 'need', requests: missing.map(getTransactionRequest) }
  const found = []
  for (const [s, info] of cand) {
    const t = txs[s]
    if (t == null || isRpcError(t)) return { status: 'retry', reason: 'rpc_error' }
    const c = creationOf(t, { pool, mint })
    if (c.ok) found.push({ info, creation: c.creation })
    else if (c.reason === 'unreadable') return { status: 'refused', reason: 'read_failed', detail: 'candidate_tx_unreadable' }
  }
  if (found.length > 1) return { status: 'refused', reason: 'ambiguous', detail: 'two_creations' }
  if (found.length === 1) {
    if (found[0].info.slot > recorded.slot) return { status: 'refused', reason: 'ambiguous', detail: 'creation_after_recorded' }
    return judge(found[0].creation, 'search')
  }
  return { status: 'refused', reason: 'create_not_found', detail: 'history_ended' }
}

/** The tick's reading of a `retry`: keep trying until the open is late, then the market is refused read_failed. */
export function retryOrRefuse (res, { tickStartS, migratedAtS, lateOpenAfterS = 1200 }) {
  if (![tickStartS, migratedAtS, lateOpenAfterS].every(Number.isInteger)) throw new TypeError('fate-core: retryOrRefuse needs integer seconds')
  if (res.status !== 'retry') return res
  return tickStartS > migratedAtS + lateOpenAfterS ? { status: 'refused', reason: 'read_failed', detail: res.reason } : res
}
