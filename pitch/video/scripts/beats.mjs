// Tempo, beat grid and phrase map of a music piece (no dependencies: ffmpeg decodes, plain JS analyses).
//   node scripts/beats.mjs public/music/c_main.mp3
// Prints the measured BPM, the time of the first strong onset (the drop), a beat-aligned grid offset,
// and the loudness of every bar, so splices can be made on bar lines between phrases.
import { spawnSync } from 'node:child_process'

const file = process.argv[2]
const SR = 11025, HOP = 256
const raw = spawnSync('ffmpeg', ['-v', 'error', '-i', file, '-ac', '1', '-ar', String(SR), '-f', 'f32le', '-'], { maxBuffer: 1 << 30 }).stdout
const x = new Float32Array(raw.buffer, raw.byteOffset, raw.byteLength / 4)
// onset envelope: positive change of high-passed energy per hop
const n = Math.floor(x.length / HOP)
const env = new Float32Array(n), rms = new Float32Array(n)
let prevE = 0, lp = 0
for (let i = 0; i < n; i++) {
  let e = 0, r = 0
  for (let k = 0; k < HOP; k++) {
    const s = x[i * HOP + k]
    lp += 0.25 * (s - lp)
    const hp = s - lp
    e += hp * hp; r += s * s
  }
  e = Math.log1p(1000 * e)
  env[i] = Math.max(0, e - prevE)
  prevE = e
  rms[i] = Math.sqrt(r / HOP)
}
const fps = SR / HOP
// first strong onset
const peak = env.reduce((m, v) => Math.max(m, v), 0)
let first = 0
for (let i = 0; i < n; i++) if (env[i] > 0.35 * peak) { first = i; break }
// tempo by autocorrelation of the envelope (100–140 BPM)
let best = 0, bestLag = 0
for (let bpm = 100; bpm <= 140; bpm += 0.05) {
  const lag = (60 / bpm) * fps
  let s = 0
  for (let i = first; i + lag * 8 < n; i += 2) {
    const j = i + lag, j0 = Math.floor(j), f = j - j0
    s += env[i] * (env[j0] * (1 - f) + env[j0 + 1] * f)
  }
  if (s > best) { best = s; bestLag = bpm }
}
const bpm = bestLag, beat = 60 / bpm
// beat phase: the offset (0..beat) whose comb best matches the envelope, from the first onset on
let bestP = 0, bestS = -1
for (let p = 0; p < beat; p += 0.005) {
  let s = 0
  for (let t = p; t * fps < n; t += beat) { const i = Math.round(t * fps); s += env[i] + 0.5 * (env[i - 1] ?? 0) + 0.5 * (env[i + 1] ?? 0) }
  if (s > bestS) { bestS = s; bestP = p }
}
// put the grid's beat 1 on the drop: the grid beat nearest the first onset
const firstT = first / fps
const k = Math.round((firstT - bestP) / beat)
const downbeat = bestP + k * beat
const bar = beat * 4
const bars = []
for (let t = downbeat, b = 0; (t + bar) * fps < n; t += bar, b++) {
  let s = 0, c = 0
  for (let i = Math.round(t * fps); i < Math.round((t + bar) * fps); i++) { s += rms[i] * rms[i]; c++ }
  bars.push({ b, t: +t.toFixed(3), db: +(10 * Math.log10(s / c + 1e-12)).toFixed(1) })
}
console.log(JSON.stringify({ file, bpm: +bpm.toFixed(2), beat: +beat.toFixed(4), firstOnset: +firstT.toFixed(3), downbeat: +downbeat.toFixed(3), duration: +(x.length / SR).toFixed(3) }))
console.log(bars.map((b) => `${b.b}:${b.t}s ${b.db}`).join('  '))
