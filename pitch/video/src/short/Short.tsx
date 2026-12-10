// The vertical short: 1080×1920, about 38 s, music only. Scenes sit on the bar grid of music.mjs.
import React from "react";
import { AbsoluteFill, Audio, Sequence, staticFile, useCurrentFrame } from "remotion";
import { C, MONO } from "./theme";
import { COPY, type Lang } from "./copy";
import { ease, rand } from "./fx";
import { FINAL_BAR, IMPACTS, KICKS, TOTAL_FRAMES, barF, since } from "./timing";
import * as S from "./scenes";

type Placed = { bar: number; bars: number; C: React.FC<S.SceneP>; red?: boolean; step?: number };
const SCENES: Placed[] = [
  { bar: 0, bars: 1, C: S.Hook1, red: true },
  { bar: 1, bars: 1, C: S.Hook2, red: true },
  { bar: 2, bars: 1, C: S.Hook3, red: true },
  { bar: 3, bars: 1, C: S.Hook4, red: true },
  { bar: 4, bars: 1, C: S.Build },
  { bar: 5, bars: 1, C: S.Drop },
  { bar: 6, bars: 1, C: S.Upload, step: 0 },
  { bar: 7, bars: 2, C: S.Attack, step: 1, red: true },
  { bar: 9, bars: 1, C: S.Prove, step: 2 },
  { bar: 10, bars: 1, C: S.Fix, step: 3 },
  { bar: 11, bars: 1, C: S.ReAttack, step: 4 },
  { bar: 12, bars: 2, C: S.Result, step: 5 },
  { bar: 14, bars: 1, C: S.Break, step: 5, red: true },
  { bar: 15, bars: 1, C: S.Guard, step: 5.5, red: true },
  { bar: 16, bars: 1, C: S.Pause, step: 5.5 },
  { bar: 17, bars: 1, C: S.Recap },
  { bar: 18, bars: 1, C: S.Tagline },
  { bar: FINAL_BAR, bars: 0, C: S.Final },
];
const span = (s: Placed) => [barF(s.bar), s.bars ? barF(s.bar + s.bars) : TOTAL_FRAMES] as const;
const sceneAt = (f: number) => SCENES.find((s) => { const [a, z] = span(s); return f >= a && f < z; }) ?? SCENES[SCENES.length - 1];

/** Near-black, a drifting grid, and a glow from below that breathes with the kick. */
const Backdrop: React.FC<{ pulse: number; red: boolean }> = ({ pulse, red }) => {
  const f = useCurrentFrame();
  const glow = red ? C.red : C.lime;
  const drift = (f * 1.4) % 90;
  return (
    <AbsoluteFill style={{ background: C.bg }}>
      <AbsoluteFill style={{
        backgroundImage: `linear-gradient(${C.line}66 2px, transparent 2px), linear-gradient(90deg, ${C.line}66 2px, transparent 2px)`,
        backgroundSize: "90px 90px", backgroundPosition: `0px ${drift}px`, opacity: 0.55 + 0.45 * pulse,
        maskImage: "radial-gradient(ellipse at 50% 45%, black 15%, transparent 70%)", WebkitMaskImage: "radial-gradient(ellipse at 50% 45%, black 15%, transparent 70%)",
      }} />
      <AbsoluteFill style={{ background: `radial-gradient(ellipse 90% 55% at 50% 105%, ${glow}${Math.round(40 + 50 * pulse).toString(16)}, transparent 70%)` }} />
      <AbsoluteFill style={{ background: `radial-gradient(ellipse 70% 40% at 50% -5%, ${glow}18, transparent 70%)` }} />
    </AbsoluteFill>
  );
};

/** Six-step progress bar shown while the product loop is explained. */
const Steps: React.FC<{ labels: string[] }> = ({ labels }) => {
  const f = useCurrentFrame();
  const vis = ease(f, barF(6) - 4, barF(6) + 4) * ease(f, barF(17) - 6, barF(17), 1, 0);
  if (vis <= 0) return null;
  const cur = sceneAt(f);
  const step = cur.step ?? 5;
  const [a, z] = span(cur);
  const within = (f - a) / (z - a);
  const segW = 128, gap = 16, total = 6 * segW + 5 * gap;
  return (
    <div style={{ position: "absolute", top: 120, left: (1080 - total) / 2, width: total, opacity: vis, display: "flex", gap }}>
      {labels.map((_, i) => {
        const done = i < Math.floor(step) || (step === 5 && i < 5);
        const active = i === Math.floor(step) && step !== 5;
        const fill = done ? 1 : active ? Math.min(1, 0.15 + within) : 0;
        return (
          <div key={i} style={{ width: segW }}>
            <div style={{ height: 10, borderRadius: 5, background: "#24262b", overflow: "hidden" }}>
              <div style={{ height: "100%", width: `${fill * 100}%`, background: C.lime, boxShadow: active ? `0 0 16px ${C.lime}` : undefined }} />
            </div>
            <div style={{ fontFamily: MONO, fontWeight: 700, fontSize: 22, marginTop: 10, color: active ? C.ink : done ? C.lime : C.faint }}>{String(i + 1).padStart(2, "0")}</div>
          </div>
        );
      })}
    </div>
  );
};

export const ShortVideo: React.FC<{ lang: Lang }> = ({ lang }) => {
  const f = useCurrentFrame();
  const copy = COPY[lang];
  const k = since(KICKS, f);
  const pulse = k < 14 ? Math.exp(-k / 2.6) : 0;
  const im = since(IMPACTS, f);
  const impact = im < 24 ? Math.exp(-im / 5) : 0;
  const shake = 28 * impact + 5 * pulse;
  const cur = sceneAt(f);
  const finalBar = barF(FINAL_BAR);
  const flashColor = Math.abs(f - finalBar) < 2 ? C.lime : "#ffffff";
  return (
    <AbsoluteFill style={{ background: C.bg, color: C.ink, overflow: "hidden", fontVariantLigatures: "none" }}>
      <Backdrop pulse={pulse} red={!!cur.red} />
      <AbsoluteFill style={{ transform: `translate(${shake * rand(f, 1)}px, ${shake * rand(f, 2)}px) scale(${1 + 0.02 * pulse + 0.06 * impact})` }}>
        {SCENES.map((s) => {
          const [a, z] = span(s);
          return (
            <Sequence key={s.bar} from={a} durationInFrames={z - a} name={`bar ${s.bar}`}>
              <s.C copy={copy} bar={s.bar} dur={z - a} />
            </Sequence>
          );
        })}
      </AbsoluteFill>
      <Steps labels={copy.steps} />
      <AbsoluteFill style={{ background: flashColor, opacity: im < 8 ? 0.75 * Math.exp(-im / 2) : 0, mixBlendMode: "screen", pointerEvents: "none" }} />
      <AbsoluteFill style={{ background: "radial-gradient(ellipse at 50% 50%, transparent 55%, rgba(0,0,0,0.6) 100%)", pointerEvents: "none" }} />
      <Audio src={staticFile("short/music.wav")} />
    </AbsoluteFill>
  );
};

export { TOTAL_FRAMES };
