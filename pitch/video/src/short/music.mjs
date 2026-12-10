// Builds the soundtrack for the vertical short (BreachZeroShort) from a licensed music track plus synthesized sound effects.
//
// The track is "Hype" by alex-morgan (Pixabay, Pixabay Content License: free for commercial use, no attribution required),
// saved as public/short/hype.mp3. It runs at 94 BPM in two-bar phrases: hits on beats 1–3 of the first bar, a gap,
// then a fill at the end of the second bar. Whole bars of it are laid out to fit the scenes (see MAP below), and
// whooshes, beeps, booms and a tape stop are synthesized on top so the on-screen actions are heard too.
//
// Reads  src/short/track-grid.json   bar grid and low-end hits (from src/short/analyze_track.py)
// Writes public/short/music.wav      the mix
//        src/short/beats.json        tempo, kick and impact times (in beats) that drive the video's pulses and flashes
//
// Run from pitch/video: node src/short/music.mjs
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { spawnSync } from "node:child_process";

const SR = 44100;
const grid = JSON.parse(readFileSync("src/short/track-grid.json", "utf8"));
const BEAT = grid.period;
const BAR = 4 * BEAT;
const srcBar = (k) => grid.offset + k * BAR;

// Video bar → source bar. Bars 0–3 hook (track intro) · 4 build (a fill) · 5–13 logo and steps 01–05 (first full section)
// · 14 deployed (breakdown) · 15–18 guard, pause (the track's stop bar), recap, tagline · 19 logo on the track's last hit.
const MAP = [0, 1, 2, 3, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 28, 36, 37, 38, 39];
const FINAL_BAR = MAP.length;
const FINAL = { src: 44, len: 3.3 };
const LENGTH = FINAL_BAR * BAR + FINAL.len;
const N = Math.ceil(LENGTH * SR);
const T = (bar, beat = 0) => (bar * 4 + beat) * BEAT;
const idx = (t) => Math.round(t * SR);
const mtof = (m) => 440 * Math.pow(2, (m - 69) / 12);

// ---- deterministic noise ------------------------------------------------------------------------
let seed = 20261125;
const rnd = () => {
  seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};
const noise = () => rnd() * 2 - 1;

// ---- buses --------------------------------------------------------------------------------------
const bus = () => [new Float32Array(N), new Float32Array(N)];
const B = { fx: bus(), verb: bus() };
const add = (b, i, l, r) => {
  if (i < 0 || i >= N) return;
  b[0][i] += l;
  b[1][i] += r;
};
const panLR = (p) => [Math.cos(((p + 1) * Math.PI) / 4), Math.sin(((p + 1) * Math.PI) / 4)];

// ---- DSP pieces ---------------------------------------------------------------------------------
class BQ {
  constructor() { this.z1 = 0; this.z2 = 0; this.b0 = 1; this.b1 = 0; this.b2 = 0; this.a1 = 0; this.a2 = 0; }
  set(type, f, q = 0.707) {
    f = Math.max(10, Math.min(f, SR * 0.45));
    const w = (2 * Math.PI * f) / SR, c = Math.cos(w), s = Math.sin(w), al = s / (2 * q);
    let b0, b1, b2;
    if (type === "lp") { b0 = (1 - c) / 2; b1 = 1 - c; b2 = (1 - c) / 2; }
    else if (type === "hp") { b0 = (1 + c) / 2; b1 = -(1 + c); b2 = (1 + c) / 2; }
    else { b0 = al; b1 = 0; b2 = -al; }
    const a0 = 1 + al;
    this.b0 = b0 / a0; this.b1 = b1 / a0; this.b2 = b2 / a0; this.a1 = (-2 * c) / a0; this.a2 = (1 - al) / a0;
    return this;
  }
  run(x) {
    const y = this.b0 * x + this.z1;
    this.z1 = this.b1 * x - this.a1 * y + this.z2;
    this.z2 = this.b2 * x - this.a2 * y;
    return y;
  }
}
const polyblep = (t, dt) => {
  if (t < dt) { t /= dt; return t + t - t * t - 1; }
  if (t > 1 - dt) { t = (t - 1) / dt; return t * t + t + t + 1; }
  return 0;
};

// ---- timing log for the video -------------------------------------------------------------------
const log = { kicks: [], impacts: [], stabs: [] };
const beatOf = (t) => Math.round((t / BEAT) * 1000) / 1000;

// ---- drums used as effects ----------------------------------------------------------------------
function snare(t, g = 1) {
  const i0 = idx(t), len = Math.floor(0.2 * SR);
  const hp = new BQ().set("hp", 900, 0.7);
  for (let i = 0; i < len; i++) {
    const tt = i / SR;
    const tone = Math.sin(2 * Math.PI * 195 * tt) * Math.exp(-tt * 32) * 0.7;
    const v = (tone + hp.run(noise()) * Math.exp(-tt * 24)) * g;
    add(B.fx, i0 + i, v, v);
    add(B.verb, i0 + i, v * 0.25, v * 0.25);
  }
}
function crash(t, g = 1, len = 2.4) {
  const i0 = idx(t), n = Math.floor(len * SR);
  const hpL = new BQ().set("hp", 4200, 0.7), hpR = new BQ().set("hp", 4200, 0.7);
  const bpL = new BQ().set("bp", 7500, 0.6), bpR = new BQ().set("bp", 7900, 0.6);
  for (let i = 0; i < n; i++) {
    const tt = i / SR;
    const env = Math.min(1, tt / 0.002) * Math.exp(-tt * 1.9);
    const l = (hpL.run(noise()) + bpL.run(noise()) * 0.8) * env * g;
    const r = (hpR.run(noise()) + bpR.run(noise()) * 0.8) * env * g;
    add(B.fx, i0 + i, l, r);
    add(B.verb, i0 + i, l * 0.2, r * 0.2);
  }
}

// ---- effects ------------------------------------------------------------------------------------
function impact(t, g = 1, logged = true) {
  if (logged) log.impacts.push(beatOf(t));
  const i0 = idx(t), len = Math.floor(2.2 * SR);
  const lp = new BQ().set("lp", 900, 0.7);
  let ph = 0;
  for (let i = 0; i < len; i++) {
    const tt = i / SR;
    ph += (2 * Math.PI * (32 + 40 * Math.exp(-tt * 4))) / SR;
    const sub = Math.sin(ph) * Math.exp(-tt * 1.8) * Math.min(1, tt / 0.004);
    const rumble = lp.run(noise()) * Math.exp(-tt * 6) * 1.6;
    const v = Math.tanh(1.3 * (sub + rumble)) * g;
    add(B.fx, i0 + i, v, v);
    add(B.verb, i0 + i, rumble * 0.3 * g, rumble * 0.3 * g);
  }
}
function riser(t0, dur, g = 1) {
  const i0 = idx(t0), len = Math.floor(dur * SR);
  const bpL = new BQ(), bpR = new BQ(), lp = new BQ();
  let p = 0;
  for (let i = 0; i < len; i++) {
    const x = i / len;
    if (i % 32 === 0) {
      const f = 300 * Math.pow(9000 / 300, x);
      bpL.set("bp", f, 2.2); bpR.set("bp", f * 1.05, 2.2); lp.set("lp", 400 + 5000 * x * x, 1.5);
    }
    const fsaw = 110 * Math.pow(8, x);
    p += fsaw / SR; if (p >= 1) p -= 1;
    const amp = x * x * g;
    const saw = lp.run(2 * p - 1) * 0.35;
    add(B.fx, i0 + i, (bpL.run(noise()) * 1.8 + saw) * amp, (bpR.run(noise()) * 1.8 + saw) * amp);
  }
}
function reverseCrash(tEnd, dur, g = 1) {
  const i0 = idx(tEnd - dur), len = Math.floor(dur * SR);
  const hpL = new BQ().set("hp", 3500, 0.7), hpR = new BQ().set("hp", 3500, 0.7);
  for (let i = 0; i < len; i++) {
    const back = (len - i) / SR;
    const env = Math.exp(-back * 3.2) * g;
    add(B.fx, i0 + i, hpL.run(noise()) * env, hpR.run(noise()) * env);
  }
}
function downlifter(t0, dur, g = 1) {
  const i0 = idx(t0), len = Math.floor(dur * SR);
  const bpL = new BQ(), bpR = new BQ();
  for (let i = 0; i < len; i++) {
    const x = i / len;
    if (i % 32 === 0) { const f = 7000 * Math.pow(250 / 7000, x); bpL.set("bp", f, 1.6); bpR.set("bp", f * 0.95, 1.6); }
    const amp = Math.pow(1 - x, 1.6) * g;
    add(B.fx, i0 + i, bpL.run(noise()) * amp * 1.6, bpR.run(noise()) * amp * 1.6);
  }
}
function whoosh(tc, g = 0.5, dur = 0.34) {
  const i0 = idx(tc - dur * 0.7), len = Math.floor(dur * SR);
  const bp = new BQ();
  for (let i = 0; i < len; i++) {
    const x = i / len;
    if (i % 16 === 0) bp.set("bp", 700 + 4200 * Math.sin(Math.PI * Math.min(1, x * 1.15)), 1.4);
    const amp = Math.pow(Math.sin(Math.PI * x), 2) * g;
    const [gl, gr] = panLR(-0.7 + 1.4 * x);
    const v = bp.run(noise()) * amp * 2;
    add(B.fx, i0 + i, v * gl, v * gr);
  }
}
function beep(t, f, dur, g = 0.25) {
  const i0 = idx(t), len = Math.floor((dur + 0.02) * SR);
  const lp = new BQ().set("lp", 4500, 0.7);
  let p = 0;
  for (let i = 0; i < len; i++) {
    const tt = i / SR;
    p += f / SR; if (p >= 1) p -= 1;
    const env = Math.min(1, tt / 0.003) * (tt < dur ? 1 : Math.exp(-(tt - dur) * 300));
    const v = lp.run(p < 0.5 ? 1 : -1) * env * g;
    add(B.fx, i0 + i, v, v);
    add(B.verb, i0 + i, v * 0.2, v * 0.2);
  }
}
function buzz(t, dur = 0.32, g = 0.5) {
  const i0 = idx(t), len = Math.floor((dur + 0.03) * SR);
  const lp = new BQ().set("lp", 1600, 1.0);
  let p1 = 0, p2 = 0;
  for (let i = 0; i < len; i++) {
    const tt = i / SR;
    p1 += 98 / SR; if (p1 >= 1) p1 -= 1;
    p2 += 103.5 / SR; if (p2 >= 1) p2 -= 1;
    const env = Math.min(1, tt / 0.004) * (tt < dur ? 1 : Math.exp(-(tt - dur) * 120));
    const v = Math.tanh(2 * lp.run((p1 < 0.5 ? 1 : -1) + (p2 < 0.5 ? 1 : -1))) * env * g;
    add(B.fx, i0 + i, v, v);
  }
}
function chime(t, notes, g = 0.35, gap = 0.055) {
  notes.forEach((m, k) => {
    const i0 = idx(t + k * gap), len = Math.floor(1.3 * SR), f = mtof(m);
    for (let i = 0; i < len; i++) {
      const tt = i / SR;
      const v = (Math.sin(2 * Math.PI * f * tt) + 0.3 * Math.sin(4 * Math.PI * f * tt) * Math.exp(-tt * 6)) * Math.exp(-tt * 3.2) * Math.min(1, tt / 0.002) * g;
      add(B.fx, i0 + i, v, v);
      add(B.verb, i0 + i, v * 0.4, v * 0.4);
    }
  });
}
function blip(t, m, g = 0.18, dur = 0.05) {
  const i0 = idx(t), len = Math.floor(dur * SR), f = mtof(m);
  for (let i = 0; i < len; i++) {
    const tt = i / SR;
    const v = (Math.sin(2 * Math.PI * f * tt) > 0 ? 1 : -1) * Math.exp(-tt * 40) * g;
    add(B.fx, i0 + i, v, v);
  }
}
function glitch(t, dur, g = 0.25) {
  const i0 = idx(t), len = Math.floor(dur * SR);
  const step = Math.floor(SR * BEAT / 8);
  let hold = 0, f = 400;
  for (let i = 0; i < len; i++) {
    if (i % step === 0) { f = 200 + rnd() * 2400; hold = rnd() > 0.35 ? 1 : 0; }
    const tt = (i % step) / SR;
    const crushed = Math.round(Math.sin(2 * Math.PI * f * tt) * 4) / 4;
    const v = crushed * hold * Math.exp(-tt * 30) * g;
    add(B.fx, i0 + i, v, -v);
  }
}

// ---- reverb (Freeverb) ----------------------------------------------------------------------------
function freeverb(inL, inR, { room = 0.86, damp = 0.25, spread = 23 } = {}) {
  const combs = [1116, 1188, 1277, 1356, 1422, 1491, 1557, 1617];
  const alls = [556, 441, 341, 225];
  const mk = (off) => ({
    c: combs.map((d) => ({ buf: new Float32Array(d + off), i: 0, s: 0 })),
    a: alls.map((d) => ({ buf: new Float32Array(d + off), i: 0 })),
  });
  const ch = [mk(0), mk(spread)];
  const out = [new Float32Array(N), new Float32Array(N)];
  [inL, inR].forEach((input, c) => {
    const { c: cs, a: as } = ch[c];
    const o = out[c];
    for (let n = 0; n < N; n++) {
      const x = input[n] * 0.015;
      let y = 0;
      for (const cb of cs) {
        const v = cb.buf[cb.i];
        cb.s = v * (1 - damp) + cb.s * damp;
        cb.buf[cb.i] = x + cb.s * room;
        if (++cb.i >= cb.buf.length) cb.i = 0;
        y += v;
      }
      for (const ap of as) {
        const v = ap.buf[ap.i];
        ap.buf[ap.i] = y + v * 0.5;
        if (++ap.i >= ap.buf.length) ap.i = 0;
        y = v - y;
      }
      o[n] = y;
    }
  });
  return out;
}
// ---- the track, laid out bar by bar ---------------------------------------------------------------
const dec = spawnSync("ffmpeg", ["-v", "error", "-i", "public/short/hype.mp3", "-f", "f32le", "-ac", "2", "-ar", String(SR), "-"], { maxBuffer: 1 << 30 });
if (dec.status !== 0) throw new Error(String(dec.stderr));
const NS = dec.stdout.length / 8;
const SRC = [new Float32Array(NS), new Float32Array(NS)];
for (let i = 0; i < NS; i++) { SRC[0][i] = dec.stdout.readFloatLE(i * 8); SRC[1][i] = dec.stdout.readFloatLE(i * 8 + 4); }

// Runs of consecutive source bars are copied in one piece; runs meet with a 6 ms equal-power crossfade.
const runs = [];
MAP.forEach((s, v) => {
  const last = runs[runs.length - 1];
  if (last && s === last.s0 + (v - last.v0)) last.bars++;
  else runs.push({ v0: v, s0: s, bars: 1 });
});
runs.push({ v0: FINAL_BAR, s0: FINAL.src, bars: FINAL.len / BAR });
const TRACK = [new Float32Array(N), new Float32Array(N)];
const XF = Math.round(0.006 * SR);
runs.forEach((run, k) => {
  const o0 = idx(T(run.v0)), s0 = idx(srcBar(run.s0));
  const len = (k === runs.length - 1 ? N : idx(T(run.v0 + run.bars))) - o0;
  const tail = k === runs.length - 1 ? 0 : XF;
  for (let i = -(k === 0 ? 0 : XF); i < len + tail; i++) {
    const o = o0 + i, s = s0 + i;
    if (o < 0 || o >= N || s < 0 || s >= NS) continue;
    let g = 1;
    if (i < 0) g = Math.sin(((i + XF) / XF) * Math.PI / 2);
    else if (i >= len) g = Math.cos(((i - len) / XF) * Math.PI / 2);
    TRACK[0][o] += SRC[0][s] * g; TRACK[1][o] += SRC[1][s] * g;
  }
  // the track's own hits become kicks for the video (the intro is soft, so it gets a lower bar)
  const t0 = srcBar(run.s0), t1 = t0 + run.bars * BAR;
  for (const h of grid.hits) if (h.t >= t0 - 0.01 && h.t < t1 - 0.01 && h.s >= (run.v0 === 0 ? 0.18 : 0.35)) log.kicks.push(beatOf(T(run.v0) + h.t - t0));
});

// =================================================================================================
// SOUND EFFECTS (video bar, beat)
// =================================================================================================
const tick = (t, g = 0.12) => blip(t, 100, g, 0.025);
// 0 · $284B counter
[3, 3.25, 3.5, 3.75].forEach((b, k) => blip(T(0, b), 84 + k * 3, 0.13, 0.05));
// 1 · ONE BUG. ALL GONE.
impact(T(1, 2), 0.55, false);
glitch(T(1, 3), BEAT, 0.24);
// 2 · the patch bounces off
whoosh(T(2, 3) + 0.12, 0.45, 0.28);
buzz(T(2, 3) + 5 / 30, 0.22, 0.4);
// 3 · bots multiply
for (let k = 0; k < 8; k++) blip(T(3, 2 + k * 0.25), 84 + (k % 4) * 3, 0.12);
// 4 · build into the drop
riser(T(4), BAR, 0.35);
reverseCrash(T(5), BAR * 0.6, 0.35);
// 5 · logo
impact(T(5), 0.9);
crash(T(5), 0.5);
[3, 3.25, 3.5, 3.75].forEach((b) => tick(T(5, b), 0.1));
// 6–11 · the steps
for (const bar of [6, 7, 9, 10, 11, 12]) whoosh(T(bar), 0.4);
impact(T(6, 1) + 0.23, 0.35, false); // the file lands in the sandbox
[0.5, 1, 1.5, 2, 2.5].forEach((b, k) => blip(T(7, b), 76 + k * 2, 0.1, 0.05)); // tools join
[0, 1, 2, 3, 3.25].forEach((b) => whoosh(T(8, b) + 0.1, 0.3, 0.2)); // attack vectors
impact(T(8, 3.5), 0.4, false);
buzz(T(9, 2), 0.36, 0.45); // the exploit test fails on the original contract
for (let k = 0; k < 7; k++) blip(T(10, 0.5 + k * 0.25), 96, 0.07, 0.03); // the patch is typed
[0.5, 1, 1.5, 2, 2.5].forEach((b, k) => blip(T(11, b), 79 + k * 2, 0.13, 0.06)); // checks tick
chime(T(11, 3), [77, 80, 84, 89], 0.22);
chime(T(12), [72, 77, 80], 0.2);
// 14 · deployed, the real war starts
downlifter(T(14), BAR, 0.4);
impact(T(14, 2), 0.6, false);
// 15 · guard: alert, then the tape stop
whoosh(T(15), 0.4);
[2, 2.5].forEach((b) => { beep(T(15, b), 1318, 0.11, 0.18); beep(T(15, b + 0.125), 1318, 0.09, 0.15); });
// 16 · pause: one hit in the track's silent bar, then a fill into the recap
impact(T(16), 1.1);
crash(T(16), 0.6, 3);
for (let s = 0; s < 4; s++) snare(T(16, 3 + s / 4), 0.35 + s * 0.15);
// 18–19 · tagline wipes, final hit
whoosh(T(18, 3) + 0.1, 0.4);
impact(T(FINAL_BAR), 0.8);
crash(T(FINAL_BAR), 0.5, 3);

// =================================================================================================
// MIX
// =================================================================================================
const rmsActive = ([L, R]) => {
  let s = 0, n = 0;
  for (let i = 0; i < N; i++) { const v = (Math.abs(L[i]) + Math.abs(R[i])) / 2; if (v > 1e-3) { s += v * v; n++; } }
  return n ? Math.sqrt(s / n) : 0;
};
const trackRms = rmsActive(TRACK);
const scaleTo = (b, db) => { const k = (trackRms * Math.pow(10, db / 20)) / (rmsActive(b) || 1); for (const ch of b) for (let i = 0; i < N; i++) ch[i] *= k; };
scaleTo(B.fx, -9); // effects sit under the track
const [vL, vR] = freeverb(B.verb[0], B.verb[1]);
const verbBus = [vL, vR];
scaleTo(verbBus, -16);

const L = new Float32Array(N), R = new Float32Array(N);
for (const b of [TRACK, B.fx, verbBus]) for (let i = 0; i < N; i++) { L[i] += b[0][i]; R[i] += b[1][i]; }

// Tape stop on the last beat of bar 15: the track slows to a halt as the alert fires.
{
  const t0 = idx(T(15, 3)), len = idx(T(16)) - t0;
  const srcL = L.slice(t0, t0 + len), srcR = R.slice(t0, t0 + len);
  let pos = 0;
  for (let i = 0; i < len; i++) {
    const x = i / len;
    const j = Math.floor(pos), fr = pos - j;
    const l = (srcL[j] ?? 0) * (1 - fr) + (srcL[j + 1] ?? 0) * fr;
    const r = (srcR[j] ?? 0) * (1 - fr) + (srcR[j + 1] ?? 0) * fr;
    const g = Math.pow(1 - x, 0.6);
    L[t0 + i] = l * g; R[t0 + i] = r * g;
    pos += Math.pow(1 - x, 1.5);
  }
}

// Master: the track stays at its own level; a soft knee above -1.4 dBFS catches effect peaks; sample peak at -1 dBFS.
{
  const knee = 0.85;
  const soft = (x) => { const a = Math.abs(x); return a < knee ? x : Math.sign(x) * (knee + (1 - knee) * Math.tanh((a - knee) / (1 - knee))); };
  let peak = 0;
  const pre = 1;
  const fadeStart = N - Math.floor(0.5 * SR);
  peak = 0;
  for (let i = 0; i < N; i++) {
    const fade = i > fadeStart ? 1 - (i - fadeStart) / (N - fadeStart) : 1;
    L[i] = soft(L[i] * pre) * fade; R[i] = soft(R[i] * pre) * fade;
    peak = Math.max(peak, Math.abs(L[i]), Math.abs(R[i]));
  }
  const k = Math.pow(10, -1 / 20) / peak;
  for (let i = 0; i < N; i++) { L[i] *= k; R[i] *= k; }
}

// ---- write ---------------------------------------------------------------------------------------
function wav16(path, l, r) {
  const data = Buffer.alloc(N * 4);
  for (let i = 0; i < N; i++) {
    data.writeInt16LE(Math.max(-32768, Math.min(32767, Math.round(l[i] * 32767))), i * 4);
    data.writeInt16LE(Math.max(-32768, Math.min(32767, Math.round(r[i] * 32767))), i * 4 + 2);
  }
  const h = Buffer.alloc(44);
  h.write("RIFF", 0); h.writeUInt32LE(36 + data.length, 4); h.write("WAVE", 8); h.write("fmt ", 12);
  h.writeUInt32LE(16, 16); h.writeUInt16LE(1, 20); h.writeUInt16LE(2, 22); h.writeUInt32LE(SR, 24);
  h.writeUInt32LE(SR * 4, 28); h.writeUInt16LE(4, 32); h.writeUInt16LE(16, 34); h.write("data", 36); h.writeUInt32LE(data.length, 40);
  writeFileSync(path, Buffer.concat([h, data]));
}
mkdirSync("public/short", { recursive: true });
wav16("public/short/music.wav", L, R);

const r = spawnSync("ffmpeg", ["-hide_banner", "-nostats", "-i", "public/short/music.wav", "-af", "ebur128=peak=true", "-f", "null", "-"], { encoding: "utf8" });
const summary = r.stderr.slice(r.stderr.lastIndexOf("Summary:"));
const lufs = (summary.match(/I:\s*(-?[\d.]+) LUFS/) ?? [])[1];
const tp = (summary.match(/Peak:\s*(-?[\d.]+) dBFS/) ?? [])[1];

log.kicks = [...new Set(log.kicks)].sort((a, b) => a - b);
writeFileSync("src/short/beats.json", JSON.stringify({ bpm: 60 / BEAT, finalBar: FINAL_BAR, lengthSeconds: LENGTH, ...log }, null, 1));
console.log(`public/short/music.wav: ${LENGTH.toFixed(2)} s at ${(60 / BEAT).toFixed(2)} BPM, ${lufs} LUFS integrated, true peak ${tp} dBFS`);
console.log(`runs ${runs.map((r) => `V${r.v0}←T${r.s0}×${+r.bars.toFixed(2)}`).join(" ")}; kicks ${log.kicks.length}, impacts ${log.impacts.length}`);
