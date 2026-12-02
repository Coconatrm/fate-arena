// jsonl-fs.mjs (public copy) - the one function scripts/bench-anchor-verify.mjs imports from the file of the same name in
// the arena host repository: read a day file as bytes, gunzipped when it is .gz. exact: read the path as given.
import fs from 'node:fs'
import zlib from 'node:zlib'
export function readJsonlBuffer (p, { exact = false } = {}) {
  const real = exact || fs.existsSync(p) || !fs.existsSync(p + '.gz') ? p : p + '.gz'
  const raw = fs.readFileSync(real)
  return real.endsWith('.gz') ? zlib.gunzipSync(raw) : raw
}
