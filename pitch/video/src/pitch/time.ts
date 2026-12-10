import tl from "../timeline.json";
import voice from "../voice.json";
import script from "../script.json";

// The picture follows the real voice: every cue is the frame at which a word is spoken, taken from the
// line's character timing (src/voice.json, already at the film's voice tempo) plus the line's offset in
// timeline.json. Phrases are looked up in the spoken text (as written for the voice, e.g. "Kozhul,");
// `shown` maps such words back to how they are spelled on screen.

export const FPS = tl.fps;
export const F = (s: number) => Math.round(s * FPS);
export const TOTAL = F(tl.duration);
export const BEAT_F = tl.beat * FPS;
export const M = tl.marks as Record<string, number>;
export const mark = (id: string) => {
  if (!(id in M)) throw new Error(`no mark ${id}`);
  return F(M[id]);
};
export const SECTIONS = tl.sections.map((s) => ({ id: s.id, from: F(s.from as number), to: F(s.to as number) }));
export const sec = (id: string) => {
  const s = SECTIONS.find((x) => x.id === id);
  if (!s) throw new Error(`no section ${id}`);
  return s;
};

type Ch = { c: string; s: number; e: number };
const VO = voice as unknown as Record<string, { text: string; s: number[]; e: number[] }>;
const OFF = tl.voice as Record<string, number>;
const CLEAN: Record<string, { text: string; ch: Ch[] }> = {};
for (const id of Object.keys(OFF)) {
  const a = VO[id];
  if (!a) continue;
  const ch: Ch[] = [];
  let tag = false;
  [...a.text].forEach((c, i) => {
    if (c === "[") tag = true;
    if (!tag) ch.push({ c, s: OFF[id] + a.s[i], e: OFF[id] + a.e[i] });
    if (c === "]") tag = false;
  });
  while (ch.length && ch[0].c === " ") ch.shift();
  CLEAN[id] = { text: ch.map((x) => x.c).join(""), ch };
}

const DISPLAY = (script as { display?: Record<string, string> }).display ?? {};
export const shown = (w: string) => DISPLAY[w] ?? w;

const find = (id: string, phrase: string) => {
  const L = CLEAN[id];
  if (!L) throw new Error(`no voice line ${id}`);
  const k = L.text.toLowerCase().indexOf(phrase.toLowerCase());
  if (k < 0) throw new Error(`"${phrase}" not found in line ${id}: ${L.text}`);
  return k;
};
/** Frame at which `phrase` starts being spoken in line `id` (or the line's first word). */
export const at = (id: string, phrase?: string) => F(CLEAN[id].ch[phrase ? find(id, phrase) : 0].s);
/** Frame at which `phrase` (or the whole line) has been spoken. */
export const end = (id: string, phrase?: string) => {
  const L = CLEAN[id];
  if (!phrase) return F(L.ch[L.ch.length - 1].e);
  return F(L.ch[find(id, phrase) + phrase.length - 1].e);
};
/** Words of `phrase` (a substring of line `id`, any case) with the frame each one is spoken. */
export const wordsOf = (id: string, phrase: string) => {
  const L = CLEAN[id];
  const k0 = find(id, phrase);
  const out: { w: string; f: number; e: number }[] = [];
  let i = k0;
  for (const w of phrase.split(" ")) {
    if (!w) { i++; continue; }
    const k = L.text.toLowerCase().indexOf(w.toLowerCase(), i);
    out.push({ w: shown(w), f: F(L.ch[k].s), e: F(L.ch[k + w.length - 1].e) });
    i = k + w.length;
  }
  return out;
};
