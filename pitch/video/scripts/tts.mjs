// Voice lines for the pitch video: ElevenLabs eleven_v4 library voices (Adrian, Daria, Derek) spoken
// through OpenRouter's ElevenLabs endpoint, the same route as the SkyGuard pitch-en.
//   node scripts/tts.mjs [lineId …] [--force] [--cut=launch]      → public/voice/<id>.mp3 + <id>.json
// The endpoint returns audio only, so each line's timing is rebuilt locally: ffmpeg finds the pauses,
// the pauses are matched to the punctuation of the text, and the words in between share the time by length.
// Keys come from the environment or pitch/video/.env (git-ignored): OPENROUTER_API_KEY.
import fs from 'node:fs'
import path from 'node:path'
import { spawnSync } from 'node:child_process'

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..')
// --cut=<name> works on another film: src/<name>/script.json → public/<name>/voice
const cut = (process.argv.find((a) => a.startsWith('--cut=')) ?? '').slice(6)
const script = JSON.parse(fs.readFileSync(path.join(root, cut ? `src/${cut}/script.json` : 'src/script.json'), 'utf8'))
const outDir = path.join(root, cut ? `public/${cut}/voice` : 'public/voice')
fs.mkdirSync(outDir, { recursive: true })

const env = (k) => {
  if (process.env[k]) return process.env[k]
  const f = path.join(root, '.env')
  if (fs.existsSync(f)) { const m = fs.readFileSync(f, 'utf8').match(new RegExp(`^${k}=(.+)$`, 'm')); if (m && m[1].trim()) return m[1].trim() }
  return null
}
const key = env('OPENROUTER_API_KEY')
if (!key) { console.error('Set OPENROUTER_API_KEY (environment or pitch/video/.env).'); process.exit(1) }

const args = process.argv.slice(2)
const force = args.includes('--force')
const named = args.filter((a) => !a.startsWith('--'))
for (const id of named) if (!script.lines.some((l) => l.id === id)) throw new Error(`unknown line ${id}`)
const todo = script.lines.filter((l) => named.length ? named.includes(l.id) : force || !fs.existsSync(path.join(outDir, `${l.id}.json`)))
if (!todo.length) { console.log('All lines exist (name a line or pass --force).'); process.exit(0) }
console.log(`${todo.length} line(s), ${todo.reduce((n, l) => n + l.text.length, 0)} characters through OpenRouter (${script.model}).`)

async function speak(line) {
  const v = script.voices[line.voice]
  for (let attempt = 1; attempt <= 3; attempt++) {
    const res = await fetch('https://openrouter.ai/api/v1/audio/speech', {
      method: 'POST',
      headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
      body: JSON.stringify({ model: `elevenlabs/${script.model.replace('_', '-')}`, input: line.text, voice: v.id, response_format: 'mp3' }),
    })
    if (res.ok) return Buffer.from(await res.arrayBuffer())
    const msg = (await res.text()).slice(0, 300)
    if (attempt === 3 || res.status < 500) throw new Error(`${line.id}: OpenRouter ${res.status} ${msg}`)
    await new Promise((r) => setTimeout(r, 1500 * attempt))
  }
}

/** Pauses inside the clip (silencedetect), plus where speech starts and ends. */
function pauses(file) {
  const dur = Number(spawnSync('ffprobe', ['-v', 'error', '-show_entries', 'format=duration', '-of', 'csv=p=0', file]).stdout.toString().trim())
  const log = spawnSync('ffmpeg', ['-hide_banner', '-i', file, '-af', 'silencedetect=noise=-34dB:d=0.11', '-f', 'null', '-'], { encoding: 'utf8' }).stderr
  const st = [...log.matchAll(/silence_start: ([\d.]+)/g)].map((m) => +m[1])
  const en = [...log.matchAll(/silence_end: ([\d.]+)/g)].map((m) => +m[1])
  const sil = st.map((s, i) => ({ s, e: en[i] ?? dur }))
  let t0 = 0, t1 = dur
  if (sil.length && sil[0].s < 0.03) t0 = sil.shift().e
  if (sil.length && sil.at(-1).e > dur - 0.03) t1 = sil.pop().s
  return { dur, t0, t1, inner: sil.filter((p) => p.s > t0 + 0.05 && p.e < t1 - 0.05) }
}

/** Character timing for `text` (audio tags included, they get zero length). */
function align(text, { t0, t1, inner }) {
  const chars = [...text]
  // spoken words (outside [tags]) with their character span
  const words = []
  let tag = false, cur = null
  chars.forEach((c, i) => {
    if (c === '[') tag = true
    const spoken = !tag && c.trim() !== ''
    if (spoken) { if (!cur) cur = { a: i, b: i }; cur.b = i } else if (cur) { words.push(cur); cur = null }
    if (c === ']') tag = false
  })
  if (cur) words.push(cur)
  const len = (w) => w.b - w.a + 1
  const total = words.reduce((n, w) => n + len(w), 0) || 1
  // words after which a pause can fall, and where (as a share of the text) each one sits
  const cand = []
  let acc = 0
  words.forEach((w, k) => { acc += len(w); if (k < words.length - 1 && /[,.;:?!…]$/.test(text.slice(w.a, w.b + 1))) cand.push({ k, share: acc / total }) })
  // match pauses to candidates in order (dynamic programming on the time error)
  const P = inner.map((p) => ({ ...p, share: ((p.s + p.e) / 2 - t0) / (t1 - t0) }))
  const n = cand.length, m = P.length
  let pick = []
  if (n && m) {
    const INF = 1e9
    const D = Array.from({ length: n + 1 }, () => new Array(m + 1).fill(INF)), B = Array.from({ length: n + 1 }, () => new Array(m + 1).fill(0))
    for (let i = 0; i <= n; i++) D[i][0] = 0
    for (let i = 1; i <= n; i++) for (let j = 1; j <= Math.min(i, m); j++) {
      const skip = D[i - 1][j], take = D[i - 1][j - 1] + Math.abs(cand[i - 1].share - P[j - 1].share)
      if (take <= skip) { D[i][j] = take; B[i][j] = 1 } else { D[i][j] = skip; B[i][j] = 0 }
    }
    // use as many pauses as possible (they are real), unmatched extras are ignored
    let j = Math.min(n, m), i = n
    while (j > 0 && D[n][j] >= INF) j--
    while (i > 0 && j > 0) { if (B[i][j]) { pick.unshift({ k: cand[i - 1].k, p: P[j - 1] }); j-- } i-- }
  }
  // segments of words between matched pauses, each spread over its own stretch of time by length
  const st = new Array(chars.length).fill(t0), en = new Array(chars.length).fill(t0)
  let wStart = 0, tStart = t0
  const bounds = [...pick.map((x) => ({ k: x.k, tEnd: x.p.s, tNext: x.p.e })), { k: words.length - 1, tEnd: t1, tNext: t1 }]
  for (const bd of bounds) {
    const seg = words.slice(wStart, bd.k + 1)
    const segLen = seg.reduce((s, w) => s + len(w) + 0.6, 0)
    let t = tStart
    for (const w of seg) {
      const wd = ((len(w) + 0.6) / segLen) * (bd.tEnd - tStart)
      for (let c = w.a; c <= w.b; c++) {
        st[c] = t + ((c - w.a) / len(w)) * wd * 0.9
        en[c] = t + ((c - w.a + 1) / len(w)) * wd * 0.9
      }
      t += wd
    }
    wStart = bd.k + 1
    tStart = bd.tNext
  }
  // characters between words (spaces, tags) take the time of the previous character
  for (let c = 1; c < chars.length; c++) if (st[c] === t0 && en[c] === t0 && c > 0 && en[c - 1] > t0) { st[c] = en[c - 1]; en[c] = en[c - 1] }
  return { characters: chars, character_start_times_seconds: st.map((x) => +x.toFixed(3)), character_end_times_seconds: en.map((x) => +x.toFixed(3)) }
}

for (const line of todo) {
  process.stdout.write(`  ${line.id} (${script.voices[line.voice].name}) … `)
  const mp3 = await speak(line)
  const file = path.join(outDir, `${line.id}.mp3`)
  fs.writeFileSync(file, mp3)
  const p = pauses(file)
  fs.writeFileSync(path.join(outDir, `${line.id}.json`), JSON.stringify({ text: line.text, voice: line.voice, duration: +p.dur.toFixed(3), speech: [+p.t0.toFixed(3), +p.t1.toFixed(3)], alignment: align(line.text, p) }))
  console.log(`${p.dur.toFixed(2)} s`)
}
