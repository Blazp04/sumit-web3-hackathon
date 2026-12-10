import React from "react";
import { AbsoluteFill, Easing, Img, staticFile, useCurrentFrame } from "remotion";
import { K, DISPLAY, MONO, SANS, W, H, Said, DotGrid, Vignette, Flash, Micro, tw, keys, lerp, clamp01, easeIO, easeIn, easeOut, expo, abs, shake, punch } from "../lkit";
import { at, end, sec, mark, F } from "../time";
import { AnimatedMark, LIME } from "../../pitch/Splash";

// ─── 10 · The team: the deck's person cards (photo, name, role, lime pill), on the dark stage ────────
const PEOPLE = [
  { img: "launch/team/oliver.jpg", name: "Oliver Vujica", role: "DevOps engineer", org: "Sportradar", cue: "Oliver" },
  { img: "launch/team/blaz.jpg", name: "Blaž Perić", role: "Team lead, enterprise systems", org: "IT.O", cue: "Blazh" },
];
const PANEL = "#141518", BRAND = "#c5f82a";
export const Team: React.FC = () => {
  const f = useCurrentFrame();
  const tB = at("team", "Blazh");
  return (
    <AbsoluteFill style={{ background: K.dark, overflow: "hidden" }}>
      <DotGrid opacity={0.35} cy={45} />
      <div style={{ ...abs(100, 76) }}>
        <Said line="team" phrase="Behind BreachZero:" size={72} color="#fff" weight={700} />
      </div>
      {PEOPLE.map((p, i) => {
        const t = at("team", p.cue);
        const x = 100 + i * 872, y = 196, w = 848, ph = Math.round(w / 1.23);
        const enter = tw(f, (i === 0 ? t : at("team", "Oliver")) - 14 + i * 5, 18, Easing.bezier(0.2, 0.7, 0.2, 1));
        // focus: Oliver first, then Blaž; the other card goes grey and dark
        const off = i === 0 ? tw(f, tB - 4, 27, Easing.bezier(0.2, 0.7, 0.2, 1)) : 1 - tw(f, tB - 6, 20, Easing.bezier(0.2, 0.7, 0.2, 1));
        const zoom = lerp(1.03, 1.0, off) + 0.03 * clamp01((f - t) / 240);
        return (
          <div key={i} style={{ ...abs(x, y, w), borderRadius: 22, background: PANEL, overflow: "hidden", border: "1px solid #222326", opacity: enter, transform: `translateY(${(1 - enter) * 40}px)` }}>
            <div style={{ position: "relative", width: w, height: ph, overflow: "hidden" }}>
              <Img src={staticFile(p.img)} style={{ position: "absolute", inset: 0, width: "100%", height: "100%", objectFit: "cover", objectPosition: "50% 20%", transformOrigin: "50% 30%", transform: `scale(${zoom})`, filter: `grayscale(${off}) brightness(${lerp(i === 1 ? 0.94 : 1, 0.45, off)})` }} />
              <div style={{ position: "absolute", inset: 0, background: `linear-gradient(180deg, transparent 55%, rgb(20 21 24 / 0.75) 82%, ${PANEL} 100%)` }} />
            </div>
            <div style={{ position: "relative", marginTop: -58, padding: "0 44px 42px", opacity: lerp(1, 0.35, off) }}>
              <div style={{ fontFamily: DISPLAY, fontWeight: 700, fontSize: 64, letterSpacing: "-0.04em", lineHeight: 1, color: "#fff" }}>
                {p.name.split("").map((ch, k) => { const q = tw(f, t + k * 0.8, 10, expo); return <span key={k} style={{ display: "inline-block", whiteSpace: "pre", transform: `translateY(${(1 - q) * 30}px)`, opacity: q }}>{ch}</span>; })}
              </div>
              <div style={{ marginTop: 18, display: "flex", alignItems: "center", gap: 16, fontFamily: SANS, fontSize: 26, lineHeight: 1.3, fontWeight: 500, color: "#c9ccd1", opacity: tw(f, t + 12, 12) }}>
                <span>{p.role}</span>
                <span style={{ display: "inline-flex", alignItems: "center", height: 34, padding: "0 12px", borderRadius: 8, border: `1px solid rgb(197 248 42 / 0.4)`, background: "rgb(197 248 42 / 0.1)", color: BRAND, fontFamily: MONO, fontSize: 15, letterSpacing: "0.08em", textTransform: "uppercase", filter: `grayscale(${off})` }}>{p.org}</span>
              </div>
            </div>
          </div>
        );
      })}
    </AbsoluteFill>
  );
};

// ─── 11 · The end: the mark builds, "BreachZero." on the final chord, the tagline ─────────────────
export const End: React.FC = () => {
  const f = useCurrentFrame();
  const C = mark("chord");
  const tm = (f - (C - F(1.62))) / 30;
  const hit = punch(f, [C], 0.06, 6);
  const word = tw(f, C, 16, expo);
  const out = tw(f, F(0) + sec("end").to - 26, 24, easeIn);
  const glow = keys(f, [C - 10, C + 4, C + 60], [0, 1, 0.55]);
  return (
    <AbsoluteFill style={{ background: K.dark, overflow: "hidden" }}>
      <DotGrid opacity={0.5} cy={44} />
      <div style={{ ...abs(W / 2 - 520, 400 - 520, 1040, 1040), borderRadius: "50%", background: `radial-gradient(circle, ${LIME}24 0%, transparent 60%)`, opacity: glow }} />
      <AbsoluteFill style={{ transform: `scale(${hit})`, opacity: 1 - out }}>
        <div style={{ ...abs(W / 2 - 115, 170) }}>
          {tm > -0.1 && <AnimatedMark size={230} t={tm} id="lend" />}
        </div>
        <div style={{ ...abs(0, 440, W), display: "flex", justifyContent: "center", fontFamily: DISPLAY, fontWeight: 800, fontSize: 196, letterSpacing: "-0.055em", lineHeight: 1, color: "#fff" }}>
          {"BreachZero.".split("").map((c, i) => {
            const p = tw(f, C + i * 0.9, 14, expo);
            return <span key={i} style={{ display: "inline-block", transform: `translateY(${(1 - p) * 70}px)`, opacity: p, color: i >= 6 && i < 10 ? LIME : undefined, filter: p < 0.7 ? `blur(${(0.7 - p) * 10}px)` : undefined }}>{c}</span>;
          })}
        </div>
        <div style={{ ...abs(0, 700, W), display: "flex", justifyContent: "center", gap: 26 }}>
          <Said line="tagline" phrase="Test before deployment." size={66} color="#fff" weight={740} />
          <div style={{ position: "relative" }}>
            <div style={{ position: "absolute", left: -10, right: -10, top: 6, bottom: 2, background: LIME, transformOrigin: "left center", transform: `scaleX(${tw(f, at("tagline", "Protect") + 1, 12, easeOut)})` }} />
            <div style={{ position: "relative" }}><Said line="tagline" phrase="Protect at runtime." size={66} color={K.ink} weight={740} /></div>
          </div>
        </div>
        <div style={{ ...abs(0, 900, W), display: "flex", justifyContent: "center", opacity: tw(f, end("tagline") + 10, 16) * word }}>
          <Micro size={20} color="#a3a8b0">AI attack testing before deploy · on-chain guard after</Micro>
        </div>
      </AbsoluteFill>
      <Flash at={C} color={LIME} dur={8} peak={0.25} />
    </AbsoluteFill>
  );
};
