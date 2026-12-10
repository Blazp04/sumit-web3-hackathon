// Lays the voice lines out in time and writes src/timeline.json and src/voice.json.
//   node scripts/layout.mjs
// - Voices play at `voiceTempo` (script.json): the mixer speeds the clips up, here every time is scaled.
// - The splash plays first (0 → 3.8 s, the app's own start-up timing); the first line follows on a beat.
// - Every section starts on a beat of the music's grid (c_main's tempo, measured by scripts/beats.mjs).
// - The drop: the dark beat ends, the music stops, "That's why we built…" is spoken into a reverse swell,
//   and the word "BreachZero" lands on the drop, where c_main's own opening hit is placed.
// - c_main is cut on beat lines: under "the real war begins" it jumps into its dark middle section, and
//   from the market on it runs so that its final chord lands on the closing "BreachZero."
// - Sound effects are placed on words and cuts (ids are files in public/sfx/).
import fs from 'node:fs'
import path from 'node:path'
import { spawnSync } from 'node:child_process'

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..')
const script = JSON.parse(fs.readFileSync(path.join(root, 'src/script.json'), 'utf8'))
const TEMPO = script.voiceTempo ?? 1
const FPS = 30
// c_main, measured: 123.05 BPM, its opening hit (beat 0) at 1.997 s, final chord on bar 84 (beat 336)
const MAIN = { beat: 60 / 123.05, hit: 1.997, chordBeat: 336, darkBeat: 148 }
const BEAT = MAIN.beat
const SPLASH = 3.8 // the app's splash: intro 2.5 s, cut 0.32 s, split ~1 s
const r3 = (t) => Math.round(t * 1000) / 1000
const snap = (t, anchor = 0) => anchor + Math.ceil((t - anchor - 1e-6) / BEAT) * BEAT

// voice timing, scaled to the playback tempo
const V = {}
for (const l of script.lines) {
  const f = path.join(root, 'public/voice', `${l.id}.json`)
  if (!fs.existsSync(f)) throw new Error(`missing voice ${l.id} (run scripts/tts.mjs)`)
  const j = JSON.parse(fs.readFileSync(f, 'utf8'))
  const a = j.alignment
  V[l.id] = {
    voice: l.voice, text: a.characters.join(''),
    speech: j.speech.map((t) => t / TEMPO), duration: j.duration / TEMPO,
    s: a.character_start_times_seconds.map((t) => t / TEMPO), e: a.character_end_times_seconds.map((t) => t / TEMPO),
  }
}
const wordAt = (id, phrase) => {
  if (!phrase) return V[id].speech[0]
  const k = V[id].text.toLowerCase().indexOf(phrase.toLowerCase())
  if (k < 0) throw new Error(`"${phrase}" not in ${id}: ${V[id].text}`)
  return V[id].s[k]
}

const voice = {}
const sections = []
let t = SPLASH + 0.15
let drop = null
const placeLines = (lines, start) => {
  let cur = start
  lines.forEach((id, i) => {
    if (!(id in voice)) voice[id] = cur - V[id].speech[0]
    const end = voice[id] + V[id].speech[1]
    const next = lines[i + 1]
    if (next) cur = end + (V[next].voice === V[id].voice ? 0.2 : 0.32)
    t = end
  })
}
for (const sec of script.sections) {
  let start
  if (sec.id === 'drop') {
    const first = sec.lines[0]
    const lead = wordAt(first, 'BreachZero') - V[first].speech[0]
    drop = snap(t + 0.85 + lead)
    start = drop - lead
    voice[first] = drop - wordAt(first, 'BreachZero')
  } else if (sec.id === 'end') {
    start = null // placed on the chord below
  } else {
    start = drop === null ? snap(t + (sections.length ? 0.3 : 0)) : snap(t + 0.3, drop)
  }
  if (start === null) { sections.push({ id: sec.id, from: null, lineStart: null }); continue }
  sections.push({ id: sec.id, from: r3(sections.length ? start - 0.1 : SPLASH - 1.0), lineStart: r3(start) })
  placeLines(sec.lines, start)
}
const sec = (id) => sections.find((s) => s.id === id)

// ---- music ---------------------------------------------------------------------------------------
const musicDir = path.join(root, 'public/music')
const dur = (f) => Number(spawnSync('ffprobe', ['-v', 'error', '-show_entries', 'format=duration', '-of', 'csv=p=0', f]).stdout.toString().trim())
const has = (id) => fs.existsSync(path.join(musicDir, `${id}.mp3`))
const srcBeat = (k) => MAIN.hit + k * BEAT
const beatsSinceDrop = (time) => Math.round((time - drop) / BEAT)
const W = sec('war').from + 0.1, M = sec('market').from + 0.1 // beat lines the sections were snapped to
// war: jump into the dark middle, keeping the bar phase
const w = beatsSinceDrop(W)
const jB = MAIN.darkBeat + (((w - MAIN.darkBeat) % 4) + 4) % 4
// market → end: start where the final chord lands on the closing name, at least a beat after the team
const m = beatsSinceDrop(M)
const teamEnd = t
let jC = MAIN.chordBeat - Math.ceil((teamEnd + 0.9 - M) / BEAT)
jC -= (((jC - m) % 4) + 4) % 4 // same bar phase as the film grid
const chord = M + (MAIN.chordBeat - jC) * BEAT
// the closing lines: the name on the chord, the tagline after it
const endSec = sec('end')
endSec.from = r3(chord - 1.2)
endSec.lineStart = r3(chord)
voice.name = chord - wordAt('name', 'BreachZero')
voice.tagline = voice.name + V.name.speech[1] + 0.55 - V.tagline.speech[0]
const duration = r3(voice.tagline + V.tagline.speech[1] + 2.3)
sections.forEach((s, i) => { s.to = i + 1 < sections.length ? sections[i + 1].from : duration })

const dark = sec('dark')
const silenceAt = voice.audit + V.audit.speech[1] + 0.25
const music = []
if (has('a_open')) music.push({ id: 'a_open', at: 0, src: 0, len: r3(Math.min(dur(path.join(musicDir, 'a_open.mp3')), dark.lineStart + 0.6)), fadeIn: 0.01, fade: 0.9 })
if (has('b_tension')) music.push({ id: 'b_tension', at: r3(dark.lineStart - 0.5), src: 0, len: r3(Math.min(30.5, silenceAt - dark.lineStart + 0.5)), fadeIn: 0.8, fade: 0.06 })
if (has('c_main')) {
  const X = 0.06 // crossfade at each cut
  music.push({ id: 'c_main', at: r3(drop), src: r3(MAIN.hit), len: r3(W - drop + X), fadeIn: 0.004, fade: X })
  music.push({ id: 'c_main', at: r3(W), src: r3(srcBeat(jB)), len: r3(M - W + X), fadeIn: X, fade: X })
  music.push({ id: 'c_main', at: r3(M), src: r3(srcBeat(jC)), len: r3(duration - M), fadeIn: X, fade: 1.5 })
}

// ---- sound effects -------------------------------------------------------------------------------
const at = (id, phrase) => voice[id] + wordAt(id, phrase)
const end = (id) => voice[id] + V[id].speech[1]
const S = []
const fx = (id, time, gain) => S.push({ id, at: r3(Math.max(0, time)), gain })
// splash (times from the app's CSS: B rises 0–0.67 s, Z cut 0.72–1.49 s, pulse 1.75 s, laser 2.5 s, split 2.82 s)
fx('hit_small', 0.62, -12); fx('scan', 0.72, -15); fx('click', 0.94, -14); fx('click', 1.27, -14)
fx('shimmer', 1.6, -14)
fx('whoosh_fast', 2.42, -10); fx('hit_small', 2.78, -9); fx('whoosh_air', 2.82, -12)
// open
fx('pop', at('dotnet', 'thirteen'), -14); fx('click', at('dotnet', 'dot-net'), -15); fx('notify', at('dotnet', 'crypto'), -18)
fx('whoosh_fast', at('patch', 'patch') - 0.15, -16); fx('pop', at('patch', 'update'), -16); fx('click', at('patch', 'move on'), -14)
// dark beat
fx('whoosh_fast', dark.from - 0.05, -11); fx('sub_drop', dark.from, -10)
fx('hit_small', at('permanent', 'permanent'), -12); fx('hit_small', at('permanent', 'real money'), -10)
fx('notify', at('ai', 'Hugging Face'), -15); fx('scan', at('ai', "Anthropic's") - 0.1, -17)
for (let k = 0; k < 6; k++) fx('tick', at('ai', 'exploited') + k * 0.16, -19)
fx('hit_small', at('audit', 'had one'), -9); fx('tapestop', silenceAt - 0.2, -8)
// the drop
fx('reverse', drop - 1.9, -9); fx('impact', drop, -4); fx('sub_drop', drop, -8); fx('shimmer', drop + 0.1, -14)
// how it works
const cut = (id, g = -15) => { fx('whoosh_fast', sec(id).from - 0.08, g); fx('scan', sec(id).from, g - 6) }
cut('sandbox'); fx('click', at('upload', 'upload'), -13); fx('hit_small', at('upload', 'locks'), -12)
for (const x of ['Slither', 'Echidna', 'Foundry']) fx('pop', at('attack', x), -15)
for (const x of ['reentrancy', 'flash loans', 'access control', 'multi-step']) fx('hit_small', at('attack', x), -15)
cut('proof'); fx('hit_small', at('faith', 'faith'), -10)
for (let k = 0; k < 4; k++) fx('click', at('exploit', 'breaks') + k * 0.2, -13)
cut('fix'); fx('scan', at('fix', 'fixes'), -15); fx('click', at('fix', 'never the tests'), -12)
fx('whoosh_air', at('again', 'fresh sandbox') - 0.2, -16); fx('notify', at('again', 'passes'), -12)
fx('pop', at('result', 'Four'), -12); fx('pop', at('result', 'Three'), -12); fx('hit_small', at('result', 'All proven'), -11)
// the war
cut('war', -12); fx('sub_drop', sec('war').from + 0.05, -11)
for (const x of ['flash loans', 're-entry', 'admin calls', 'sudden outflows']) fx('tick', at('monitor', x), -14)
fx('notify', at('monitor', 'spots an attack'), -10); fx('hit_small', at('monitor', 'brake'), -8)
// business
cut('market'); fx('riser', at('market', 'two hundred') - 2.2, -20); fx('hit_small', at('market', 'stablecoins'), -11)
fx('pop', at('contracts', 'Fifty-two'), -14); fx('pop', at('contracts', 'Three-month'), -14); fx('pop', at('contracts', 'hundred thousand'), -14)
fx('hit_small', at('sp', 'OpenZeppelin'), -10); fx('shimmer', at('sp', 'OpenZeppelin') + 0.1, -18)
cut('model'); fx('pop', at('single', 'Single Pass'), -13); fx('pop', at('subscribe', 'subscribe'), -13)
cut('loop'); for (const x of ['Audit firms', 'scanners', 'Monitoring']) fx('click', at('others', x), -14)
for (const x of ['Prove it', 'Fix it', 'Attack again', 'keep guarding']) fx('hit_small', at('close', x), -12)
cut('team'); for (const id of ['antonija', 'oliver', 'blaz']) fx('pop', at(id) - 0.1, -13)
// the end: laser cut and the name on the final chord
fx('whoosh_fast', endSec.from + 0.1, -11); fx('scan', endSec.from + 0.2, -14)
fx('impact', chord, -8); fx('shimmer', chord + 0.1, -13); fx('hit_small', at('tagline', 'production'), -13)
S.sort((a, b) => a.at - b.at)

const placed = new Set(script.sections.flatMap((s) => s.lines))
const timeline = {
  fps: FPS, beat: r3(BEAT), voiceTempo: TEMPO, duration,
  marks: { splash: SPLASH, drop: r3(drop), silence: r3(silenceAt), war: r3(W), market: r3(M), chord: r3(chord) },
  mix: { voiceLufs: -16, trimLead: true, deess: true, musicGain: -4, duckRatio: 6 },
  sections, music,
  voice: Object.fromEntries(Object.entries(voice).filter(([k]) => placed.has(k)).map(([k, v]) => [k, r3(v)])),
  sfx: S,
}
fs.writeFileSync(path.join(root, 'src/timeline.json'), JSON.stringify(timeline, null, 1) + '\n')
const vb = Object.fromEntries([...placed].map((id) => [id, { text: V[id].text, voice: V[id].voice, s: V[id].s.map(r3), e: V[id].e.map(r3) }]))
fs.writeFileSync(path.join(root, 'src/voice.json'), JSON.stringify(vb))
console.log(`timeline: ${duration.toFixed(1)} s · drop ${drop.toFixed(2)} · war ${W.toFixed(2)} (src beat ${jB}) · market ${M.toFixed(2)} (src beat ${jC}) · chord ${chord.toFixed(2)} · ${S.length} effects`)
for (const s of sections) console.log(`  ${s.id.padEnd(8)} ${s.from.toFixed(2)} → ${s.to.toFixed(2)}`)
