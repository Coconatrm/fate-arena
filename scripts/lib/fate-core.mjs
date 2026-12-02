// scripts/lib/fate-core.mjs - the Fate Arena rule core: one entry point over scripts/lib/fate-core/*.mjs.
//
// Owner decision 2026-11-26 («Yes, all three», S1/S4 of C:\GT\Report\fate-hackathon-slice-plan-2026-11-26.md): the Fate
// settlement runs inside MS, in shadow on prod before 2026-12-01, by the product TZ v0.7
// (C:\GT\TZ\fate-markets-2026-11-25.md) UNCHANGED. This is PR-1 of that plan: pure functions only - no network, no
// clock, no randomness. Time, seeds and chain reads are arguments; the tick (PR-2) owns the RPC, the clock and the files.
//
//   num.mjs       exact decimals, BigInt reserves, base58
//   rule.mjs      the `rule` of fate_proof_v1, its hash, the owner values still pending
//   creation.mjs  the pool-creation transaction found by effect, baseline_traded, the search as a decision
//   settle.mjs    the integer rule rug_v2/sol, Pyth usability, close_jitter_v1, read validity, the medoid, VOID
//   select.mjs    the section 1.2 decision, the lottery, the cap, the daily five
//   score.mjs     calls, brier_v1 against m_scored, the Death count line and outcome
//   proof.mjs     fate_proof_v1 and its hash, the seed embargo of the schedule block
//   pda.mjs       program-derived addresses and the canonical PumpSwap pool, without web3.js (fate-verify, PR-3)
//
// It reuses canonicalJson and sha256Hex of scripts/lib/fate-agent-core.mjs (the seal stream) and changes none of its
// frozen formats. Node builtins only, so fate-verify can carry the same files.
//
// Base-port: pending - Fate is Solana-only for now, the rule core is chain-agnostic.

export * from './fate-core/num.mjs'
export * from './fate-core/rule.mjs'
export * from './fate-core/creation.mjs'
export * from './fate-core/settle.mjs'
export * from './fate-core/select.mjs'
export * from './fate-core/score.mjs'
export * from './fate-core/proof.mjs'
export * from './fate-core/pda.mjs'
