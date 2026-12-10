import React from "react";
import { AbsoluteFill, useCurrentFrame } from "remotion";
import { K, DISPLAY, MONO, SANS, W, H, Spoken, Tag, Corners, DotGrid, PaperGrid, AppWindow, tw, keys, lerp, easeIO, easeIn, easeOut, abs, type Cam } from "../kit";
import { at, end, sec, F } from "../time";

// ─── 4–6. How it works, on the real app: upload → sandbox → attack → proof → fix → attack again ───
// Recordings in public/app/ (rec/record.mjs): newaudit.mp4, run.mp4 (the audit's Replay, then Changes).
const run = "app/run.mp4", na = "app/newaudit.mp4";

/** A left-column caption block that comes in at `a` and leaves at `b`. */
const Col: React.FC<{ a: number; b: number; children: React.ReactNode }> = ({ a, b, children }) => {
  const f = useCurrentFrame();
  const i = tw(f, a, 12), o = tw(f, b - 8, 8, easeIn);
  if (f < a - 2 || f > b + 2) return null;
  return <div style={{ ...abs(110, 150, 540), opacity: i * (1 - o), transform: `translateY(${(1 - i) * 24 - o * 24}px)` }}>{children}</div>;
};
const Chip: React.FC<{ at: number; color?: string; children: React.ReactNode; solid?: boolean }> = ({ at: a, color = K.ink, children, solid }) => {
  const f = useCurrentFrame();
  const p = tw(f, a - 2, 10);
  return (
    <div style={{ display: "inline-flex", alignItems: "center", gap: 12, padding: "12px 18px", border: `1.5px solid ${color}`, background: solid ? color : K.surface, color: solid ? K.surface : color, fontFamily: MONO, fontSize: 20, fontWeight: 600, letterSpacing: "0.04em", opacity: p, transform: `translateX(${(1 - p) * -24}px)` }}>
      {children}
    </div>
  );
};
const Sq: React.FC<{ c: string }> = ({ c }) => <span style={{ width: 10, height: 10, background: c, flex: "none" }} />;

export const App: React.FC = () => {
  const f = useCurrentFrame();
  const s0 = sec("sandbox").from, s1 = sec("proof").from, s2 = sec("fix").from, s3 = sec("war").from;
  const lk = at("upload", "locks") + 4;
  const fixClipEnd = at("again") - 6;
  const againEnd = at("result") - 4;
  const clips = [
    { from: s0 - 14, to: lk, src: na, srcAt: 0.3, rate: 1.25 },
    { from: lk, to: s1, src: run, srcAt: 0.3, rate: 0.72 },
    { from: s1, to: s2, src: run, srcAt: 0.3 + (s1 - lk) / 30 * 0.72, rate: 0.62 },
    { from: s2, to: fixClipEnd, src: run, srcAt: 24.4, rate: 0.66 },
    { from: fixClipEnd, to: againEnd, src: run, srcAt: 15.6, rate: 1.0 },
    { from: againEnd, to: s3 + 40, src: run, srcAt: 22.3, rate: 0.32 },
  ];
  const cams: Cam[] = [
    { f: s0, x: 1250, y: 640, z: 1.12 }, { f: lk - 2, x: 1020, y: 600, z: 1.3 },
    { f: lk, x: 1200, y: 660, z: 1.02 }, { f: lk + 30, x: 1060, y: 700, z: 1.3 }, { f: at("attack", "Slither") - 6, x: 860, y: 700, z: 1.5 }, { f: at("attack", "every way") , x: 1080, y: 700, z: 1.45 },
    { f: s1 - 6, x: 1080, y: 700, z: 1.45 }, { f: s1 + 12, x: 2060, y: 520, z: 1.75 }, { f: at("exploit", "exploit test") - 4, x: 2060, y: 560, z: 1.75 }, { f: at("exploit", "exploit test") + 14, x: 2060, y: 1060, z: 1.8 },
    { f: s2 - 2, x: 2060, y: 1060, z: 1.8 }, { f: s2 + 10, x: 1070, y: 760, z: 1.45 }, { f: fixClipEnd - 10, x: 1070, y: 950, z: 1.45 },
    { f: fixClipEnd, x: 1080, y: 700, z: 1.3 }, { f: againEnd - 6, x: 1100, y: 720, z: 1.25 },
    { f: againEnd, x: 1100, y: 330, z: 1.15 }, { f: againEnd + 40, x: 985, y: 300, z: 1.45 },
  ];
  const winIn = tw(f, s0 - 14, 18, easeOut);
  return (
    <AbsoluteFill style={{ background: K.paper, overflow: "hidden" }}>
      <PaperGrid />
      <Corners color={K.ink} opacity={0.35} />
      <div style={{ opacity: winIn, transform: `translateY(${(1 - winIn) * 60}px)` }}>
        <AppWindow x={700} y={110} w={1120} h={860} clips={clips} cams={cams} />
      </div>
      {/* upload */}
      <Col a={s0} b={at("attack") - 2}>
        <Tag at={s0}>01 · Upload</Tag>
        <div style={{ marginTop: 26 }}><Spoken line="upload" phrase="You upload your contract." size={62} wrap /></div>
        <div style={{ marginTop: 22 }}><Spoken line="upload" phrase="BreachZero locks it in an isolated sandbox." size={62} wrap accent={["sandbox"]} /></div>
        <div style={{ marginTop: 34, display: "flex", flexDirection: "column", gap: 12, alignItems: "flex-start" }}>
          <Chip at={at("upload", "isolated")}><Sq c={K.ink} />LOCAL CHAIN 31337</Chip>
          <Chip at={at("upload", "isolated") + 5}><Sq c={K.ink} />NO NETWORK · NO KEYS</Chip>
        </div>
      </Col>
      {/* attack */}
      <Col a={at("attack") - 2} b={s1}>
        <Tag at={at("attack") - 2}>02 · Attack</Tag>
        <div style={{ marginTop: 26 }}><Spoken line="attack" phrase="attacks it every way we know:" size={58} wrap accent={["attacks"]} /></div>
        <div style={{ marginTop: 24, display: "flex", gap: 10, flexWrap: "wrap" }}>
          {["Slither", "Echidna", "Foundry"].map((t) => <Chip key={t} at={at("attack", t)}>{t}</Chip>)}
        </div>
        <div style={{ marginTop: 30, display: "flex", flexDirection: "column", gap: 10, alignItems: "flex-start" }}>
          {[["reentrancy", "Reentrancy"], ["flash loans", "Flash loans"], ["access control", "Access control"], ["multi-step", "Multi-step attacks"]].map(([p, t]) => (
            <Chip key={p} at={at("attack", p)} color={K.red}><Sq c={K.red} />{t}</Chip>
          ))}
        </div>
      </Col>
      {/* proof */}
      <Col a={s1} b={s2}>
        <Tag at={s1}>03 · Proof</Tag>
        <div style={{ marginTop: 26 }}><Spoken line="faith" phrase="And no finding is taken on faith." size={66} wrap accent={["faith."]} /></div>
        <div style={{ marginTop: 30 }}><Spoken line="exploit" phrase="Every vulnerability needs an exploit test that actually breaks the contract," size={36} weight={650} wrap color={K.ink2} tracking={-0.025} /></div>
        <div style={{ marginTop: 26, display: "flex", flexDirection: "column", gap: 10, alignItems: "flex-start" }}>
          <Chip at={at("exploit", "breaks")} color={K.red}>[FAIL] exploit reproduced</Chip>
          <Chip at={at("exploit", "harness")}>RE-RUN BY THE HARNESS</Chip>
        </div>
      </Col>
      {/* fix */}
      <Col a={s2} b={at("again") - 2}>
        <Tag at={s2}>04 · Fix</Tag>
        <div style={{ marginTop: 26 }}><Spoken line="fix" phrase="Then a second agent" size={62} wrap /></div>
        <div style={{ marginTop: 6 }}><Spoken line="fix" phrase="fixes the code." size={62} wrap accent={["fixes"]} /></div>
        <div style={{ marginTop: 26 }}><Chip at={at("fix", "Claude")}><Sq c={K.lime} />CLAUDE OPUS 5.5</Chip></div>
        <div style={{ marginTop: 26, display: "flex", flexDirection: "column", gap: 10, alignItems: "flex-start" }}>
          <Chip at={at("fix", "change the code")} color={K.green}>src/  ✎ editable</Chip>
          <Chip at={at("fix", "never the tests")} color={K.red}>test/  🔒 locked</Chip>
        </div>
        <div style={{ marginTop: 20, fontFamily: MONO, fontSize: 18, color: K.muted, opacity: tw(f, at("fix", "cheat"), 10) }}>SO IT CAN'T CHEAT</div>
      </Col>
      {/* attack again */}
      <Col a={at("again") - 2} b={at("result") - 2}>
        <Tag at={at("again") - 2}>05 · Attack again</Tag>
        <div style={{ marginTop: 26 }}><Spoken line="again" phrase="The fix goes into a fresh sandbox," size={54} wrap /></div>
        <div style={{ marginTop: 12 }}><Spoken line="again" phrase="and we attack it again," size={54} wrap accent={["again,"]} /></div>
        <div style={{ marginTop: 12 }}><Spoken line="again" phrase="until every acceptance criterion passes." size={40} weight={650} wrap color={K.ink2} tracking={-0.025} /></div>
      </Col>
      {/* result */}
      <Col a={at("result") - 2} b={s3 + 30}>
        <Tag at={at("result") - 2}>Result · CommunityVault.sol</Tag>
        <div style={{ marginTop: 30, display: "grid", gridTemplateColumns: "1fr 1fr", gap: "26px 30px" }}>
          {[["4", "vulnerabilities", "Four"], ["3", "serious", "Three"], ["4/4", "proven & fixed", "All proven"], ["2", "rounds", "two rounds"]].map(([n, l, p]) => {
            const q = tw(f, at("result", p) - 3, 12);
            return (
              <div key={l} style={{ opacity: q, transform: `translateY(${(1 - q) * 20}px)`, borderTop: `1.5px solid ${K.ink}`, paddingTop: 12 }}>
                <div style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 96, lineHeight: 1, letterSpacing: "-0.05em", color: p === "All proven" ? K.green : K.ink }}>{n}</div>
                <div style={{ fontFamily: MONO, fontSize: 18, color: K.muted, marginTop: 6, textTransform: "uppercase", letterSpacing: "0.1em" }}>{l}</div>
              </div>
            );
          })}
        </div>
      </Col>
    </AbsoluteFill>
  );
};

// ─── 7. The war: after deployment, the monitor watches every transaction ─────────────────────────
export const War: React.FC = () => {
  const f = useCurrentFrame();
  const s = sec("war");
  const mon = at("monitor");
  const titleUp = tw(f, mon - 10, 18, easeIO);
  const winIn = tw(f, mon - 6, 18, easeOut);
  const spots = at("monitor", "spots"), brake = at("monitor", "brake");
  const stamp = tw(f, brake - 2, 8, easeOut);
  const clips = [
    { from: mon - 10, to: spots - 4, src: "app/monitor.mp4", srcAt: 1.8, rate: 0.5 },
    { from: spots - 4, to: s.to + 40, src: "app/monitor.mp4", srcAt: 6.0, rate: 0.85 },
  ];
  const cams: Cam[] = [
    { f: mon - 10, x: 1200, y: 640, z: 1.0 }, { f: mon + 20, x: 1100, y: 760, z: 1.4 },
    { f: spots - 6, x: 1100, y: 800, z: 1.45 }, { f: spots + 8, x: 1650, y: 600, z: 1.45 },
  ];
  return (
    <AbsoluteFill style={{ background: K.dark, overflow: "hidden" }}>
      <DotGrid opacity={0.55} cy={45} />
      <Corners color="#ffffff" opacity={0.18} />
      <div style={{ position: "absolute", left: 140, top: lerp(330, 70, titleUp), transform: `scale(${lerp(1, 0.6, titleUp)})`, transformOrigin: "0 0" }}>
        <Spoken line="war" phrase="After deployment..." size={110} color="#ffffff" />
        <Spoken line="war" phrase="the real war begins." size={110} color="#ffffff" accent={["war"]} accentColor={K.lime} />
      </div>
      <div style={{ ...abs(140, 260), opacity: tw(f, mon, 10) }}>
        <Tag at={mon} color={K.darkMuted}>Runtime monitor · every transaction</Tag>
      </div>
      <div style={{ ...abs(140, 320, 380), display: "flex", flexDirection: "column", gap: 12 }}>
        {[["flash loans", "flash_loan"], ["re-entry", "reentrancy_pattern"], ["admin calls", "privileged_call"], ["sudden outflows", "value_outflow"]].map(([p, d]) => {
          const q = tw(f, at("monitor", p) - 2, 10);
          return (
            <div key={d} style={{ opacity: q, transform: `translateX(${(1 - q) * -24}px)`, display: "flex", alignItems: "center", gap: 12, padding: "12px 16px", border: `1.5px solid ${K.red}`, color: "#ffffff", fontFamily: MONO, fontSize: 19 }}>
              <span style={{ width: 10, height: 10, background: K.red }} />{d}
            </div>
          );
        })}
      </div>
      <div style={{ opacity: winIn, transform: `translateY(${(1 - winIn) * 80}px)` }}>
        <AppWindow x={600} y={240} w={1180} h={760} clips={clips} cams={cams} dark />
      </div>
      {/* the brake */}
      <div style={{ ...abs(760, 560, 860, 150), opacity: stamp, transform: `scale(${lerp(1.25, 1, stamp)}) rotate(-3deg)`, background: K.lime, display: "flex", alignItems: "center", gap: 26, padding: "0 34px", boxShadow: `0 0 80px ${K.lime}66` }}>
        <svg width="70" height="70" viewBox="0 0 24 24" fill="none" stroke={K.ink} strokeWidth="2.4"><rect x="6" y="5" width="4" height="14" rx="1" /><rect x="14" y="5" width="4" height="14" rx="1" /></svg>
        <div>
          <div style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 62, color: K.ink, letterSpacing: "-0.04em", lineHeight: 1 }}>CONTRACT PAUSED</div>
          <div style={{ fontFamily: MONO, fontSize: 18, color: K.ink, marginTop: 8, letterSpacing: "0.06em", opacity: tw(f, at("monitor", "authorization") - 4, 10) }}>pause() · WITH YOUR PRIOR AUTHORIZATION</div>
        </div>
      </div>
    </AbsoluteFill>
  );
};
