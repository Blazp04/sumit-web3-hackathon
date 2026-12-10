// Lays out the launch film in time: writes src/launch/timeline.json and src/launch/voice.json.
//   node scripts/launch-layout.mjs
// The music decides the big moments, the voice is placed around them:
// - Cold open: a_cold_1 (120 BPM) runs under a twelve-second clock; its bar-4 hit lands on the clock's +00:04
//   and its bar-8 bass drop on +00:12, the moment the attack's single transaction is done.
// - The AI agents: b_dark_3 comes in under "what's really alarming" and is placed so that it stops (and rings
//   out) right after "autonomous AI agents". Silence, then "That's why we're introducing…".
// - c_main_2 (120 BPM, measured: beat 0 at 0.115 s, so bar n starts at 0.115 + 2n) starts on its opening hit
//   on the word "BreachZero". It is played in its own order as long as the story allows:
//     bar 8  the groove drops in       → "Fuzzing." (the attack fleet starts)
//     bar 23 a bar of near silence      → "But then comes the second problem."
//     bar 24 the cold breakdown         → the web, Cloudflare, "we're on our own"
//   then cut on bar lines: → bar 41 (a hush) and bar 43 (the riser) under "At least… we were."
//                          → bar 44 the second section's hit on the Guard
//                          → bar 80 the outro, so that the final chord (bar 84) lands on the closing "BreachZero."
import fs from 'node:fs'
import path from 'node:path'

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..')
const script = JSON.parse(fs.readFileSync(path.join(root, 'src/launch/script.json'), 'utf8'))
const TEMPO = script.voiceTempo ?? 1
const FPS = 30
const r3 = (t) => Math.round(t * 1000) / 1000

// measured music (librosa beat tracking, see README)
const COLD = { id: 'a_cold_1', beat: 0.5, bar4: 7.963, bar8: 15.963, len: 30.69 }
const DARK = { id: 'b_dark_3', stop: 28.33, len: 30.77 }
const MAIN = { id: 'c_main_2', beat: 0.5, t0: 0.115, len: 179.04 }
const mbar = (n) => MAIN.t0 + 2 * n // source time of c_main bar n

// ---- voice timing at playback tempo ---------------------------------------------------------------
const V = {}
for (const l of script.lines) {
  const f = path.join(root, 'public/launch/voice', `${l.id}.json`)
  if (!fs.existsSync(f)) throw new Error(`missing voice ${l.id} (run scripts/tts.mjs --cut=launch)`)
  const j = JSON.parse(fs.readFileSync(f, 'utf8'))
  const a = j.alignment
  V[l.id] = {
    voice: l.voice, text: a.characters.join(''),
    speech: [l.speechStart ?? j.speech[0], j.speech[1]].map((t) => t / TEMPO), duration: j.duration / TEMPO,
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
/** Speech of line `id` starts at `t`; returns the time its speech ends. */
const put = (id, t) => { voice[id] = t - V[id].speech[0]; return voice[id] + V[id].speech[1] }
/** Line `id` placed so that `phrase` is spoken at `t`. */
const putWord = (id, phrase, t) => { voice[id] = t - wordAt(id, phrase); return voice[id] + V[id].speech[1] }
const at = (id, phrase) => voice[id] + wordAt(id, phrase)
const end = (id) => voice[id] + V[id].speech[1]
const sections = []
const section = (id, from) => sections.push({ id, from: r3(from) })

// ---- cold open: the clock ------------------------------------------------------------------------
const CLOCK0 = 0.6 // the clock's +00:00 (it reads +00:12 twelve seconds later)
section('clock', 0)
let t = put('clock', 1.05)
t = put('drained', t + 1.6)
// ---- the money -----------------------------------------------------------------------------------
const STOLEN = CLOCK0 + 14.9 // the jackpot ("Stolen.", $4.75M, confetti) plays out after +00:12
section('stolen', STOLEN)
t = put('stolen', Math.max(STOLEN + 0.55, t + 0.8))
t = put('euros', t + 0.35)
// ---- the agents ----------------------------------------------------------------------------------
const AGENTS = t + 0.75
section('agents', AGENTS)
t = put('human', AGENTS + 0.35)
t = put('agents', t + 0.35)
const darkStop = t + 0.45 // "agents." stays on screen a moment before the cut
// ---- the drop ------------------------------------------------------------------------------------
const introStart = darkStop + 1.15
const D = introStart + (wordAt('intro', 'BreachZero') - V.intro.speech[0])
section('drop', introStart - 0.4)
put('intro', introStart)
const fb = (n) => D + 2 * n // film time of main bar n (first stretch)
t = put('what', end('intro') + 0.35)
// ---- before deploy: the attack fleet starts on bar 8 ---------------------------------------------
const fleetAt = fb(8)
const sandboxStart = fleetAt - 0.45 - (V.sandbox.speech[1] - V.sandbox.speech[0])
if (sandboxStart < t + 0.5) throw new Error(`sandbox does not fit before bar 8 (${(t + 0.5 - sandboxStart).toFixed(2)} s short)`)
section('sandbox', Math.min(sandboxStart - 0.5, t + 0.9))
put('sandbox', sandboxStart)
t = putWord('fleet', 'Fuzzing', fleetAt)
t = put('glm', t + 0.15)
t = put('hunt', t + 0.9)
section('fix', t + 0.35)
t = put('find', t + 0.85)
t = put('ship', t + 0.45)
// ---- the turn: on bar 23's silence, the breakdown from bar 24 -------------------------------------
const turnAt = fb(23)
if (t > turnAt - 1.2) throw new Error(`the product part runs into bar 23 by ${(t - turnAt + 1.2).toFixed(2)} s`)
section('shipped', t + 0.7)
section('turn', turnAt)
t = put('second', turnAt + 0.2)
section('web', t + 0.3)
t = put('web', t + 0.5)
section('alone', t + 0.2)
t = put('alone', t + 0.4)
// jump to bar 41 (hush) on the next bar line
const nHush = Math.ceil((t + 0.35 - D) / 2)
const HUSH = fb(nHush)
section('were', HUSH)
put('were', HUSH + 0.3)
const G = HUSH + 4 // bar 41 (hush) then bar 43 (the riser's second half), then bar 44's hit
// ---- the guard -----------------------------------------------------------------------------------
section('guard', G)
t = put('guard', G + 0.15)
t = put('stop', t + 0.4)
section('keep', t + 0.9)
t = put('keep', t + 1.25)
section('team', t + 1.4)
t = put('team', t + 1.1)
// final chord: a bar line of this stretch, at least 4 bars after the second drop
const gb = (n) => G + 2 * (n - 44) // film time of main bar n in the guard stretch
let nOut = Math.max(48 + 4, 44 + Math.ceil((t + 1.1 - 8 - G) / 2)) // the bar that jumps to bar 80
const C = gb(nOut) + 8
section('end', Math.max(C - 1.6, t + 0.25))
putWord('name', 'BreachZero', C)
put('tagline', end('name') + 0.55)
const duration = r3(end('tagline') + 3.6)
sections.forEach((s, i) => { s.to = i + 1 < sections.length ? sections[i + 1].from : duration })

// ---- music ---------------------------------------------------------------------------------------
const X = 0.05
const coldSrc0 = COLD.bar8 - (CLOCK0 + 12) // a_cold source time at film 0
const music = [
  { id: COLD.id, at: 0, src: r3(coldSrc0), len: r3(Math.min(COLD.len - coldSrc0, AGENTS + 0.6)), fadeIn: 0.02, fade: 1.2 },
  { id: DARK.id, at: r3(AGENTS - 0.25), src: r3(DARK.stop - (darkStop - (AGENTS - 0.25))), len: r3(darkStop - AGENTS + 0.25 + 2.4), fadeIn: 0.5, fade: 2.0 },
  // c_main: bar 0 → the bar line before the hush; bar 41 → 44 (hush, riser); bar 44 → nOut; bar 80 → end
  { id: MAIN.id, at: r3(D), src: r3(mbar(0)), len: r3(HUSH - D + X), fadeIn: 0.004, fade: X },
  { id: MAIN.id, at: r3(HUSH), src: r3(mbar(41)), len: r3(2 + X), fadeIn: X, fade: X },
  { id: MAIN.id, at: r3(HUSH + 2), src: r3(mbar(43)), len: r3(2 + X), fadeIn: 0.12, fade: X },
  { id: MAIN.id, at: r3(G), src: r3(mbar(44)), len: r3(gb(nOut) - G + X), fadeIn: X, fade: X },
  { id: MAIN.id, at: r3(gb(nOut)), src: r3(mbar(80)), len: r3(Math.min(MAIN.len - mbar(80), duration - gb(nOut))), fadeIn: X, fade: 1.2 },
]

// ---- sound effects -------------------------------------------------------------------------------
const S = []
const fx = (id, time, gain) => S.push({ id, at: r3(Math.max(0, time)), gain })
// clock: a sub hit as it starts, a tick each second, a hit when the loan is repaid at +00:12
fx('sub_drop', CLOCK0 - 0.05, -13); fx('hit_small', CLOCK0, -15)
for (let k = 1; k <= 12; k++) fx('tick', CLOCK0 + k, k === 12 ? -15 : -23)
const STEP = (k) => CLOCK0 + 1.6 + k * 2.05 // the attack's five steps
for (let k = 0; k < 5; k++) fx('click', STEP(k), -20)
fx('notify', at('drained', 'drained'), -17)
// the jackpot: a hit, two confetti cannons, the loss counting up
fx('impact', CLOCK0 + 12, -11); fx('pop', CLOCK0 + 12, -9); fx('pop', CLOCK0 + 12.04, -10); fx('shimmer', CLOCK0 + 12.1, -11)
for (let k = 0; k < 9; k++) fx('tick', CLOCK0 + 12.05 + k * 0.12, -21)
fx('whoosh_fast', STOLEN - 0.25, -14)
// money
fx('scan', at('stolen', 'ten thousand') - 0.2, -18); fx('hit_small', at('stolen', 'stolen'), -11)
fx('whoosh_air', at('euros', 'twenty') - 0.3, -15); fx('hit_small', at('euros', 'euros'), -10)
// agents
fx('whoosh_fast', AGENTS - 0.15, -12); fx('sub_drop', AGENTS, -11)
fx('hit_small', at('human', 'human'), -11)
for (let k = 0; k < 8; k++) fx('tick', at('agents', 'autonomous') + k * 0.13, -20)
fx('scan', at('agents', 'agents') - 0.3, -15)
// drop
fx('reverse', D - 1.6, -13); fx('impact', D, -4); fx('sub_drop', D, -7); fx('shimmer', D + 0.1, -13)
fx('whoosh_air', at('what') - 0.2, -18)
// before deploy
fx('whoosh_fast', voice.sandbox + V.sandbox.speech[0] - 0.3, -15)
fx('pop', at('sandbox', 'virtual blockchain'), -15); fx('click', at('sandbox', 'deploy a copy'), -14)
fx('scan', at('sandbox', 'fleet'), -15)
fx('hit_small', at('fleet', 'Fuzzing'), -11); fx('hit_small', at('fleet', 'Simulated'), -12); fx('hit_small', at('fleet', 'autonomous'), -12)
fx('notify', at('glm', 'GLM'), -15); fx('scan', at('glm', 'read the logs') - 0.2, -18); fx('hit_small', at('glm', 'stopped'), -11); fx('notify', at('glm', 'stopped') + 0.1, -16)
for (let k = 0; k < 4; k++) fx('pop', at('hunt', 'break') + k * 0.32, -13)
fx('scan', at('find', 'fix them') - 0.15, -19); fx('hit_small', at('find', 'them') + 0.22, -15)
fx('whoosh_air', at('ship', 'again') - 0.2, -17); fx('notify', at('ship', 'ship'), -12)
// turn
fx('tapestop', turnAt - 0.25, -13); fx('sub_drop', turnAt, -11); fx('hit_small', turnAt + 0.05, -11)
fx('impact', at('second', 'What happens') - 0.05, -12)
// web → alone
fx('whoosh_fast', voice.web + V.web.speech[0] - 0.25, -16)
fx('pop', at('web', 'Cloudflare'), -14); fx('pop', at('web', 'FortiGate'), -14)
for (let k = 0; k < 3; k++) fx('click', at('web', 'stop attacks') + k * 0.25, -15)
fx('sub_drop', at('alone', 'blockchain') - 0.1, -12); fx('hit_small', at('alone', 'own'), -12)
// were → guard
fx('reverse', G - 2.0, -11); fx('whoosh_air', HUSH + 1.85, -17)
fx('impact', G, -5); fx('sub_drop', G, -9); fx('shimmer', G + 0.1, -13)
fx('scan', at('guard', 'analyzes'), -15)
fx('notify', at('stop', 'spots'), -11); fx('hit_small', at('stop', 'stops'), -7); fx('whoosh_fast', at('stop', 'stops') - 0.2, -14)
// keep, team
fx('whoosh_fast', voice.keep + V.keep.speech[0] - 0.3, -15); fx('hit_small', at('keep', 'maintain'), -12)
fx('whoosh_air', voice.team + V.team.speech[0] - 0.3, -16)
fx('pop', at('team', 'Oliver'), -13); fx('pop', at('team', 'Blazh'), -13)
// end
fx('whoosh_fast', C - 1.5, -13); fx('reverse', C - 2.0, -12); fx('impact', C, -4); fx('sub_drop', C, -8); fx('shimmer', C + 0.1, -11)
fx('hit_small', at('tagline', 'Protect'), -14)
S.sort((a, b) => a.at - b.at)

const marks = { clock0: CLOCK0, stolen: STOLEN, agents: r3(AGENTS), darkStop: r3(darkStop), drop: r3(D), fleet: r3(fleetAt), turn: r3(turnAt), breakdown: r3(fb(24)), hush: r3(HUSH), guard: r3(G), drop2: r3(gb(48)), outro: r3(gb(nOut)), chord: r3(C) }
const timeline = {
  fps: FPS, beat: 0.5, voiceTempo: TEMPO, duration, marks,
  mix: { voiceLufs: -16, trimLead: true, deess: true, deessI: 0.5, musicGain: -3, duckRatio: 4, duckRelease: 650, room: true },
  sections, music,
  voice: Object.fromEntries(Object.entries(voice).map(([k, v]) => [k, r3(v)])),
  sfx: S,
}
fs.writeFileSync(path.join(root, 'src/launch/timeline.json'), JSON.stringify(timeline, null, 1) + '\n')
const vb = Object.fromEntries(Object.keys(voice).map((id) => [id, { text: V[id].text, voice: V[id].voice, s: V[id].s.map(r3), e: V[id].e.map(r3) }]))
fs.writeFileSync(path.join(root, 'src/launch/voice.json'), JSON.stringify(vb))
console.log(`launch: ${duration.toFixed(1)} s · drop ${D.toFixed(2)} · turn ${turnAt.toFixed(2)} · hush ${HUSH.toFixed(2)} (bar ${nHush}) · guard ${G.toFixed(2)} · outro jump bar ${nOut}→80 at ${gb(nOut).toFixed(2)} · chord ${C.toFixed(2)} · ${S.length} effects`)
for (const s of sections) console.log(`  ${s.id.padEnd(8)} ${s.from.toFixed(2)} → ${s.to.toFixed(2)}`)
for (const id of Object.keys(voice)) console.log(`    ${id.padEnd(8)} ${(voice[id] + V[id].speech[0]).toFixed(2)} → ${end(id).toFixed(2)}`)
