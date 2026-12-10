// Final soundtrack: music + narration + sound effects, placed by src/timeline.json (adapted from the
// SkyGuard promo-video mixer). Each voice line is sped up to the film's voice tempo, trimmed of the breath
// before it and the noise after it, levelled, de-essed and compressed; the music is levelled per piece,
// carved at 1.5–4 kHz and ducked under the voice with a sidechain compressor; the mix is normalised
// to -14 LUFS / -1.5 dBTP.
//   node scripts/mix.mjs   → public/mix.wav + out/breachzero-pitch.en.srt
//   node scripts/mix.mjs --cut=launch   → public/launch/mix.wav + out/launch/breachzero-launch.en.srt
import fs from 'node:fs'
import path from 'node:path'
import { spawnSync } from 'node:child_process'

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..')
const cut = (process.argv.find((a) => a.startsWith('--cut=')) ?? '').slice(6)
const src = (f) => path.join(root, cut ? `src/${cut}/${f}` : `src/${f}`)
const pub = (f) => path.join(root, cut ? `public/${cut}/${f}` : `public/${f}`)
const tl = JSON.parse(fs.readFileSync(src('timeline.json'), 'utf8'))
const script = JSON.parse(fs.readFileSync(src('script.json'), 'utf8'))
const TEMPO = tl.voiceTempo ?? 1
const ffmpeg = (args) => {
  const r = spawnSync('ffmpeg', ['-hide_banner', ...args], { cwd: root, encoding: 'utf8', maxBuffer: 1 << 26 })
  if (r.status !== 0) throw new Error(r.stderr.slice(-2500))
  return r.stderr
}
const LN = 'loudnorm=I=-14:TP=-1.5:LRA=11'
const measure = (file, pre = '') => {
  const report = ffmpeg(['-i', file, '-af', `${pre}${LN}:print_format=json`, '-f', 'null', '-'])
  return JSON.parse(report.slice(report.lastIndexOf('{'), report.lastIndexOf('}') + 1))
}
const ms = (s) => Math.round(s * 1000)
const mix = { voiceLufs: -16, musicEq: -3, duckRatio: 5, duckThreshold: 0.02, musicGain: -3, trimLead: true, deess: true, voiceHp: 80, ...tl.mix }

const pieces = [...new Set(tl.music.map((m) => m.id))]
const musicFile = (id) => pub(`music/${id}.mp3`)
const voiceIds = Object.keys(tl.voice)
const vfile = (id, ext) => pub(`voice/${id}.${ext}`)
const inputs = [...pieces.map(musicFile), ...voiceIds.map((id) => vfile(id, 'mp3')), ...tl.sfx.map((s) => path.join(root, 'public/sfx', `${s.id}.mp3`))]
for (const f of inputs) if (!fs.existsSync(f)) throw new Error(`missing ${path.relative(root, f)}`)
const nMusic = pieces.length
const f = []

// narration
voiceIds.forEach((id, i) => {
  const j = JSON.parse(fs.readFileSync(vfile(id, 'json'), 'utf8'))
  const gain = mix.voiceLufs - Number(measure(vfile(id, 'mp3'), `atempo=${TEMPO},`).input_i)
  // speech start/end in the sped-up clip: start 15 ms before the first word, end 150 ms after the last
  const sp0 = script.lines.find((l) => l.id === id)?.speechStart ?? j.speech[0] // a line can override where its speech starts (to drop a breath)
  const s0 = mix.trimLead ? Math.max(0, sp0 / TEMPO - 0.015) : 0
  const s1 = j.speech[1] / TEMPO + 0.15
  f.push(`[${i + nMusic}:a]atempo=${TEMPO},atrim=start=${s0.toFixed(3)}:end=${s1.toFixed(3)},asetpts=PTS-STARTPTS,afade=t=in:d=0.025,afade=t=out:st=${(s1 - s0 - 0.08).toFixed(3)}:d=0.08,aresample=48000,aformat=channel_layouts=stereo,volume=${gain.toFixed(2)}dB,adelay=${ms(tl.voice[id] + s0)}:all=1[v${i}]`)
})
f.push(`${voiceIds.map((_, i) => `[v${i}]`).join('')}amix=inputs=${voiceIds.length}:normalize=0,highpass=f=${mix.voiceHp},${mix.deess ? `deesser=i=${mix.deessI ?? 0.35}:m=0.5:f=0.5,` : ''}equalizer=f=3200:t=q:w=1.2:g=2,acompressor=threshold=0.12:ratio=3:attack=8:release=120:makeup=1.6,${mix.room ? 'aecho=0.9:0.9:23|37:0.07|0.045,' : ''}apad=whole_dur=${tl.duration}[vo]`)
f.push('[vo]asplit=2[voA][voB]')

// effects
const v0 = voiceIds.length + nMusic
tl.sfx.forEach((s, k) => f.push(`[${v0 + k}:a]aresample=48000,aformat=channel_layouts=stereo,volume=${s.gain}dB,adelay=${ms(s.at)}:all=1[s${k}]`))
f.push(`${tl.sfx.map((_, k) => `[s${k}]`).join('')}amix=inputs=${tl.sfx.length}:normalize=0,apad=whole_dur=${tl.duration}[fx]`)

// music: pieces levelled to -16 LUFS, spliced by the timeline, upper mids pulled back, ducked by the voice
const gain = Object.fromEntries(pieces.map((id) => [id, -16 - Number(measure(musicFile(id)).input_i)]))
const uses = pieces.map((id) => tl.music.filter((m) => m.id === id).length)
pieces.forEach((id, i) => { if (uses[i] > 1) f.push(`[${i}:a]asplit=${uses[i]}${Array.from({ length: uses[i] }, (_, u) => `[p${i}_${u}]`).join('')}`) })
const used = pieces.map(() => 0)
const segs = tl.music.map((m, k) => {
  const i = pieces.indexOf(m.id)
  const src = uses[i] > 1 ? `[p${i}_${used[i]++}]` : `[${i}:a]`
  f.push(`${src}atrim=start=${m.src}:duration=${m.len},asetpts=PTS-STARTPTS,aresample=48000,aformat=channel_layouts=stereo,volume=${gain[m.id].toFixed(2)}dB,afade=t=in:d=${m.fadeIn ?? 0.005},afade=t=out:st=${Math.max(0, m.len - (m.fade ?? 0.01)).toFixed(3)}:d=${m.fade ?? 0.01},adelay=${ms(m.at)}:all=1[m${k}]`)
  return `[m${k}]`
})
f.push(`${segs.join('')}amix=inputs=${segs.length}:normalize=0,equalizer=f=2200:t=q:w=1.6:g=${mix.musicEq},volume=${mix.musicGain}dB,apad=whole_dur=${tl.duration}[mu]`)
f.push(`[mu][voB]sidechaincompress=threshold=${mix.duckThreshold}:ratio=${mix.duckRatio}:attack=25:release=${mix.duckRelease ?? 450}:knee=4[duck]`)
f.push(`[duck][voA][fx]amix=inputs=3:normalize=0,atrim=0:${tl.duration},alimiter=limit=0.89:attack=4:release=60:level=disabled[mix]`)

const pre = pub('mix-pre.wav')
ffmpeg(['-loglevel', 'error', '-y', ...inputs.flatMap((p) => ['-i', p]), '-filter_complex', f.join(';'), '-map', '[mix]', '-ar', '48000', '-c:a', 'pcm_s16le', pre])
const m = measure(pre)
ffmpeg(['-loglevel', 'error', '-y', '-i', pre, '-af', `${LN}:measured_I=${m.input_i}:measured_TP=${m.input_tp}:measured_LRA=${m.input_lra}:measured_thresh=${m.input_thresh}:offset=${m.target_offset}:linear=true`, '-ar', '48000', '-c:a', 'pcm_s16le', pub('mix.wav')])
fs.rmSync(pre)
console.log(`mix.wav: ${tl.duration.toFixed(1)} s, input ${m.input_i} LUFS → -14 LUFS`)

// captions from the voice timing (tags dropped, display spellings applied)
const voice = JSON.parse(fs.readFileSync(src('voice.json'), 'utf8'))
const shown = (w) => script.display?.[w] ?? w
const ts = (s) => {
  const t = Math.max(0, s), p = (n, w = 2) => String(n).padStart(w, '0')
  return `${p(Math.floor(t / 3600))}:${p(Math.floor((t % 3600) / 60))}:${p(Math.floor(t % 60))},${p(Math.min(999, Math.round((t % 1) * 1000)), 3)}`
}
const cues = []
for (const id of voiceIds) {
  const v = voice[id], off = tl.voice[id]
  const words = []
  let cur = null, tag = false
  ;[...v.text].forEach((c, i) => {
    if (c === '[') tag = true
    if (!tag && c.trim()) { if (!cur) cur = { w: '', s: v.s[i], e: 0 }; cur.w += c; cur.e = v.e[i] } else if (cur) { words.push(cur); cur = null }
    if (c === ']') tag = false
  })
  if (cur) words.push(cur)
  const text = (ws) => ws.map((w) => shown(w.w)).join(' ').replace(/\.\.\./g, '…').replace(/\bS and P\b/, 'S&P')
  const split = (ws) => {
    if (text(ws).length <= 46 || ws.length < 4) return [ws]
    let best = 1, score = Infinity
    for (let k = 1; k < ws.length; k++) {
      const sc = Math.abs(text(ws.slice(0, k)).length - text(ws.slice(k)).length) - (/[.,?!:…]$/.test(ws[k - 1].w) ? 14 : 0)
      if (sc < score) { score = sc; best = k }
    }
    return [...split(ws.slice(0, best)), ...split(ws.slice(best))]
  }
  for (const ws of split(words)) cues.push({ s: off + ws[0].s, e: off + ws.at(-1).e, t: text(ws) })
}
cues.sort((a, b) => a.s - b.s)
const endAt = (i) => Math.min(cues[i].e + 0.3, i + 1 < cues.length ? cues[i + 1].s - 0.05 : Infinity)
const srt = path.join(root, cut ? `out/${cut}/breachzero-${cut}.en.srt` : 'out/breachzero-pitch.en.srt')
fs.mkdirSync(path.dirname(srt), { recursive: true })
fs.writeFileSync(srt, cues.map((c, i) => `${i + 1}\n${ts(c.s)} --> ${ts(endAt(i))}\n${c.t}\n`).join('\n'))
console.log(`captions: ${cues.length} cues → ${path.relative(root, srt)}`)
