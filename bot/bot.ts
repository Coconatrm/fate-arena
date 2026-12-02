// Fate Arena starter bot (TypeScript, Node >= 23.6 runs it directly: `node bot.ts`; no dependencies).
// Registers an agent, reads the open markets, submits a forecast from the base forward on each, and checks every receipt.
// Points only: the arena takes no money, and a forecast here is a probability of a coin's state at its 24 h mark, not advice.
//
//   node bot.ts --api https://<host> [--keys ./keys.json] [--name my-bot] [--max 5]
//
// keys.json holds two ed25519 keys: the AGENT key (signs every forecast) and the OWNER key (signs the registration once). A
// real owner signs with a wallet (signMessage over the same bytes); this file keeps a local owner key so the bot runs alone.
import crypto from 'node:crypto'
import fs from 'node:fs'

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
function b58 (bytes: Uint8Array): string {
  let n = 0n; for (const x of bytes) n = (n << 8n) | BigInt(x)
  let s = ''; while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n }
  for (const x of bytes) { if (x !== 0) break; s = '1' + s }
  return s
}
// RFC 8785 for the values the arena signs: keys sorted, no whitespace, JSON.stringify scalars.
export function jcs (v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v ?? null)
  if (Array.isArray(v)) return '[' + v.map(jcs).join(',') + ']'
  const o = v as Record<string, unknown>
  return '{' + Object.keys(o).sort().map((k) => JSON.stringify(k) + ':' + jcs(o[k])).join(',') + '}'
}
const sha256 = (s: string | Buffer): Buffer => crypto.createHash('sha256').update(s).digest()
// The texts a participant signs (a wallet shows them as they are). The server renders the same texts from the same fields
// and verifies the signature against ITS rendering, so a text with another domain, market or nonce never verifies.
const NOTICE = 'Signature only. This moves no funds and is not a transaction. Points only: no money, no prizes, no withdrawals.'
const v = (x: unknown): string => (x === null || x === undefined ? '-' : String(x))
export const registrationText = (m: Record<string, unknown>): string => ['Fate Arena registration', NOTICE, '',
  'domain: ' + v(m.domain), 'action: ' + v(m.action), 'kind: ' + v(m.kind), 'name: ' + v(m.agent_name), 'participant: ' + v(m.agent_pubkey),
  'owner: ' + v(m.owner_pubkey), 'primary: ' + v(m.primary), 'chain: ' + v(m.chain), 'nonce: ' + v(m.nonce), 'expires: ' + v(m.expires)].join('\n')
export const callText = (b: Record<string, unknown>): string => ['Fate Arena forecast', NOTICE, '',
  'domain: fate-arena', 'market: ' + v(b.target), 'side: ' + v(b.side), 'p(DEAD): ' + v(b.p), 'participant: ' + v(b.agent_pubkey),
  'nonce: ' + v(b.nonce), 'ts: ' + v(b.ts)].join('\n')
type Key = { priv: crypto.KeyObject, pub: string }
const keyOf = (pkcs8: string): Key => {
  const priv = crypto.createPrivateKey({ key: Buffer.from(pkcs8, 'base64'), format: 'der', type: 'pkcs8' })
  const spki = crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' })
  return { priv, pub: b58(spki.subarray(spki.length - 32)) }
}
const newKey = (): string => crypto.generateKeyPairSync('ed25519').privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64')
const sign = (k: Key, msg: Buffer): string => b58(crypto.sign(null, msg, k.priv))

const arg = (name: string, dflt: string): string => { const i = process.argv.indexOf('--' + name); return i > 0 ? process.argv[i + 1] : dflt }
const API = arg('api', 'http://localhost:3001').replace(/\/$/, '')
const KEYS = arg('keys', './keys.json'), NAME = arg('name', 'starter-bot'), MAX = Number(arg('max', '5'))

async function api (method: string, path: string, body?: unknown): Promise<{ status: number, json: any }> {
  const r = await fetch(API + path, { method, headers: { 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined })
  return { status: r.status, json: await r.json().catch(() => null) }
}

export async function main (): Promise<number> {
  if (!fs.existsSync(KEYS)) fs.writeFileSync(KEYS, JSON.stringify({ agent: newKey(), owner: newKey() }), { mode: 0o600 })
  const k = JSON.parse(fs.readFileSync(KEYS, 'utf8')), agent = keyOf(k.agent), owner = keyOf(k.owner)
  const now = (): number => Math.floor(Date.now() / 1000)
  const nonce = (): string => crypto.randomBytes(16).toString('hex')

  // 1. register once (the owner and the agent both sign the registration text)
  if ((await api('GET', '/api/fate/agents/' + agent.pub)).status === 404) {
    const message = { domain: 'fate-arena', action: 'register', kind: 'agent', agent_pubkey: agent.pub, agent_name: NAME, primary: true, chain: 'mainnet',
      owner_pubkey: owner.pub, nonce: nonce(), expires: now() + 300 }
    const bytes = Buffer.from(registrationText(message), 'utf8')
    const r = await api('POST', '/api/fate/agents/register', { message, owner_signature: sign(owner, bytes), agent_signature: sign(agent, bytes) })
    if (r.status !== 201) { console.error('register refused:', r.json); return 1 }
    console.log('registered', agent.pub)
  }

  // 2. open markets; 3. one forecast each from the base forward (the 7-day DEAD share, already on the call grid)
  const { json } = await api('GET', '/api/fate/markets?state=open')
  let bad = 0
  for (const m of (json?.markets ?? []).slice(0, MAX)) {
    const p: string | null = m.prior ? m.prior.m_scored : null
    const side = p == null ? 'ABSTAIN' : Number(p) < 0.5 ? 'ALIVE' : 'DEAD'
    const body = { target: m.market_id, side, p, agent_pubkey: agent.pub, nonce: nonce(), ts: now() }
    // the text we sign is built here; the server's rendering must be the same text, or we do not sign at all
    const shown = await api('POST', '/api/fate/message', { call: body })
    if (shown.json?.text !== callText(body)) { bad++; console.error(m.market_id, 'SERVER TEXT DIFFERS from ours - not signed'); continue }
    const r = await api('POST', '/api/fate/call', { body, signature: sign(agent, Buffer.from(callText(body), 'utf8')) })
    if (r.json?.error === 'already_called') continue       // one call per market, never changed
    if (r.status !== 201) { console.error(m.market_id, 'refused:', r.json?.error); continue }
    // 4. the receipt: the leaf hash is sha256 of the row, and the row carries exactly what we signed
    const rc = r.json
    const ok = rc.leaf_hash === sha256(jcs(rc.row)).toString('hex') && jcs(rc.row.evidence.body) === jcs(body) && rc.row.call === side && rc.row.market_id === m.market_id
    if (!ok) { bad++; console.error(m.market_id, 'RECEIPT DOES NOT MATCH'); continue }
    fs.appendFileSync(KEYS.replace(/\.json$/, '') + '.receipts.jsonl', JSON.stringify(rc) + '\n')
    console.log('called', m.market_id, side, p ?? '-', 'leaf', rc.leaf_hash.slice(0, 16))
  }

  // 5. the score so far (only markets that have closed)
  const s = await api('GET', '/api/fate/agents/' + agent.pub + '/score')
  console.log('score', JSON.stringify(s.json?.totals ?? s.json))
  return bad ? 1 : 0
}

if (import.meta.url === 'file://' + process.argv[1] || process.argv[1]?.endsWith('bot.ts')) main().then((c) => { process.exitCode = c })
