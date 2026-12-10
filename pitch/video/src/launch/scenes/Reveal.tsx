import React from "react";
import { AbsoluteFill, useCurrentFrame } from "remotion";
import { K, DISPLAY, MONO, W, H, Said, DotGrid, Vignette, Flash, Mark, tw, keys, lerp, clamp01, easeIO, easeOut, expo, abs, shake, punch } from "../lkit";
import { at, sec, mark, F } from "../time";
import { AnimatedMark } from "../../pitch/Splash";

// ─── 4 · The drop: silence, the mark builds itself in the dark, and on "BreachZero" the frame floods lime ──
export const Drop: React.FC = () => {
  const f = useCurrentFrame();
  const s = sec("drop");
  const D = mark("drop");
  const tm = (f - (D - F(1.5))) / 30; // the mark's own clock: B rises, the laser cuts the Z right before the drop
  const lime = f >= D;
  const settle = tw(f, at("what") - 8, 22, easeIO); // logo moves up for the line
  const hit = punch(f, [D], 0.12, 6);
  const ring = clamp01((f - D) / 22);
  const glow = keys(f, [D - F(1.6), D - 2], [0, 1], easeIO);
  return (
    <AbsoluteFill style={{ background: lime ? K.lime : "#000", overflow: "hidden" }}>
      {!lime && (
        <>
          <DotGrid opacity={0.35 + 0.4 * glow} />
          <div style={{ ...abs(W / 2 - 500, H / 2 - 500, 1000, 1000), borderRadius: "50%", background: `radial-gradient(circle, ${K.lime}26 0%, transparent 60%)`, opacity: glow, transform: `scale(${0.7 + 0.3 * glow})` }} />
          <div style={{ ...abs(W / 2 - 150, H / 2 - 150) }}>
            {tm > -0.1 && <AnimatedMark size={300} t={tm} id="lnd" />}
          </div>
          <Vignette strength={0.7} />
        </>
      )}
      {lime && (
        <AbsoluteFill style={{ transform: `${shake(f, [{ f: D, amp: 26, dur: 18 }])}` }}>
          {/* shockwave */}
          {ring < 1 && <div style={{ ...abs(W / 2 - 400, H / 2 - 400, 800, 800), borderRadius: "50%", border: `${lerp(40, 2, ring)}px solid ${K.ink}`, opacity: 0.25 * (1 - ring), transform: `scale(${0.3 + ring * 2.2})` }} />}
          <AbsoluteFill style={{ transform: `translateY(${-settle * 150}px) scale(${hit * lerp(1, 0.78, settle)})` }}>
            <div style={{ ...abs(0, H / 2 - 245, W), display: "flex", justifyContent: "center" }}>
              <Mark size={250} color={K.ink} />
            </div>
            <div style={{ ...abs(0, H / 2 + 40, W), display: "flex", justifyContent: "center", fontFamily: DISPLAY, fontWeight: 800, fontSize: 210, letterSpacing: "-0.055em", lineHeight: 1, color: K.ink }}>
              {"BreachZero".split("").map((c, i) => {
                const p = tw(f, D + i * 0.8, 12, expo);
                return <span key={i} style={{ display: "inline-block", transform: `translateY(${(1 - p) * 60}px)`, opacity: p }}>{c}</span>;
              })}
            </div>
          </AbsoluteFill>
          <div style={{ ...abs(0, 760, W), display: "flex", justifyContent: "center" }}>
            <Said line="what" phrase="An A.I.-powered security testing platform" size={64} color={K.ink} weight={720} />
          </div>
          <div style={{ ...abs(0, 846, W), display: "flex", justifyContent: "center" }}>
            <Said line="what" phrase="for smart contracts." size={64} color={K.ink} weight={720} accent={["smart", "contracts"]} accentColor={K.lime} markColor={K.ink} />
          </div>
          <div style={{ ...abs(0, 60, W), display: "flex", justifyContent: "center", opacity: tw(f, D + 20, 14) * (1 - tw(f, at("what") - 8, 10)) }}>
            <span style={{ fontFamily: MONO, fontSize: 18, fontWeight: 600, letterSpacing: "0.32em", color: K.ink, textTransform: "uppercase" }}>Introducing</span>
          </div>
        </AbsoluteFill>
      )}
      <Flash at={D} color="#fff" dur={7} peak={1} />
    </AbsoluteFill>
  );
};
