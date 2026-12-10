import React from "react";
import { AbsoluteFill, useCurrentFrame } from "remotion";
import { K, DISPLAY, MONO, SANS, W, H, Spoken, Reveal, Tag, Corners, DotGrid, PaperGrid, Draw, tw, keys, lerp, clamp01, easeIO, easeIn, easeOut, abs, fmt } from "../kit";
import { at, end, sec, mark } from "../time";
import { AnimatedMark, SplashWord, LIME } from "../Splash";

const MARK = "M 46 36 L 132 36 L 141.38 45.38 L 132.04 58 L 68 58 L 68 76 L 103.72 76 L 46 154 Z M 145.63 49.63 L 152 56 L 152 85 L 137 100 L 152 115 L 152 144 L 132 164 L 46 164 L 62.28 142 L 130 142 L 130 124 L 90.6 124 Z";

// ─── 8. Market: three figures, then S&P Global × OpenZeppelin ─────────────────────────────────────
const Tiles: React.FC<{ f: number; from: number }> = ({ f, from }) => {
  // a tilted plane of contract tiles; new ones keep landing (≈52,000 a month), a few in lime
  const cols = 11, rows = 10;
  return (
    <div style={{ ...abs(980, 160, 900, 860), perspective: 1600 }}>
      <div style={{ position: "absolute", left: 60, top: 40, width: cols * 70, height: rows * 70, transform: "rotateX(55deg) rotateZ(-28deg)", transformOrigin: "50% 50%" }}>
        {Array.from({ length: cols * rows }).map((_, i) => {
          const c = i % cols, r = Math.floor(i / cols);
          const seed = Math.sin(i * 91.7) * 43758.5453 - Math.floor(Math.sin(i * 91.7) * 43758.5453);
          const t0 = from + 4 + seed * 150;
          const p = tw(f, t0, 10, easeOut);
          const lime = seed > 0.86;
          return <div key={i} style={{ position: "absolute", left: c * 70, top: r * 70, width: 58, height: 58, background: lime ? K.lime : K.surface, border: `1.5px solid ${lime ? K.ink : K.lineStrong}`, opacity: p, transform: `translateZ(${(1 - p) * 120}px)` }} />;
        })}
      </div>
    </div>
  );
};
export const Market: React.FC = () => {
  const f = useCurrentFrame();
  const s = sec("market");
  const sp = at("sp");
  const out = tw(f, sp - 6, 12, easeIn);
  const spIn = tw(f, sp - 2, 14, easeOut);
  const rows = [
    { p: ["market", "two hundred"], big: `$${fmt(keys(f, [at("market", "two hundred"), at("market", "stablecoins")], [0, 284]))}B`, label: "in stablecoins alone, on smart contracts", src: "DEFILLAMA · 25 NOV 2026", accent: true },
    { p: ["contracts", "Fifty-two"], big: `${fmt(keys(f, [at("contracts", "Fifty-two"), at("contracts", "every month")], [0, 52000]))}`, label: "new verified contracts every month", src: "ETHEREUM · BASE · ARBITRUM · BNB · 2026 AVG." },
    { p: ["contracts", "Three-month"], big: "3 mo · $100K+", label: "top audit firms: waitlist and price", src: "SHERLOCK · ZEALYNX · 2026" },
  ];
  return (
    <AbsoluteFill style={{ background: K.paper, overflow: "hidden" }}>
      <PaperGrid />
      <Corners color={K.ink} opacity={0.35} />
      <Tiles f={f} from={s.from} />
      <div style={{ ...abs(140, 120), opacity: 1 - out }}><Tag at={s.from + 4}>Market</Tag></div>
      <div style={{ ...abs(140, 175), opacity: 1 - out }}><Spoken line="market" phrase="And the market is huge." size={78} accent={["huge."]} /></div>
      {rows.map((r, i) => {
        const a = at(r.p[0], r.p[1]);
        const q = tw(f, a - 4, 12);
        return (
          <div key={i} style={{ ...abs(140, 320 + i * 220, 820), opacity: q * (1 - out), transform: `translateY(${(1 - q) * 30 - out * 30}px)`, borderTop: `1.5px solid ${K.ink}`, paddingTop: 16 }}>
            <div style={{ display: "flex", alignItems: "baseline", gap: 26 }}>
              <span style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 112, lineHeight: 0.95, letterSpacing: "-0.05em", background: r.accent ? K.lime : undefined, padding: r.accent ? "0 12px" : undefined }}>{r.big}</span>
            </div>
            <div style={{ marginTop: 10, fontFamily: SANS, fontSize: 26, fontWeight: 600, color: K.ink2 }}>{r.label}</div>
            <div style={{ marginTop: 4, fontFamily: MONO, fontSize: 14, color: K.faint, letterSpacing: "0.08em" }}>{r.src}</div>
          </div>
        );
      })}
      {/* S&P Global × OpenZeppelin */}
      <div style={{ ...abs(140, 300, 1640, 480), opacity: spIn, transform: `translateY(${(1 - spIn) * 40}px)` }}>
        <Tag at={sp}>Market signal</Tag>
        <div style={{ display: "flex", alignItems: "center", gap: 46, marginTop: 40 }}>
          <span style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 112, letterSpacing: "-0.05em", whiteSpace: "nowrap" }}>S&amp;P Global</span>
          <span style={{ fontFamily: DISPLAY, fontWeight: 300, fontSize: 112, background: K.lime, padding: "0 20px", lineHeight: 1 }}>×</span>
          <span style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 112, letterSpacing: "-0.05em", whiteSpace: "nowrap" }}>OpenZeppelin</span>
        </div>
        <div style={{ marginTop: 40 }}><Spoken line="sp" phrase="just bought OpenZeppelin." size={56} weight={700} color={K.ink2} /></div>
        <div style={{ fontFamily: MONO, fontSize: 16, color: K.faint, marginTop: 30, letterSpacing: "0.08em" }}>ACQUISITION CLOSED 26 OCT 2026 · S&amp;P GLOBAL 10-Q</div>
      </div>
    </AbsoluteFill>
  );
};

// ─── 9. Business model: two tiles in the app's own style (lime "criteria" tile, black "running" tile) ─
export const Model: React.FC = () => {
  const f = useCurrentFrame();
  const s = sec("model");
  const a = tw(f, at("single", "Single Pass") - 6, 16, easeOut);
  const b = tw(f, at("subscribe") - 4, 16, easeOut);
  return (
    <AbsoluteFill style={{ background: K.paper, overflow: "hidden" }}>
      <PaperGrid />
      <Corners color={K.ink} opacity={0.35} />
      <div style={abs(140, 120)}><Tag at={s.from + 4}>Business model</Tag></div>
      <div style={abs(140, 175)}><Spoken line="single" phrase="Our model is simple:" size={78} accent={["simple:"]} /></div>
      <div style={{ ...abs(140, 360, 800, 560), background: K.lime, borderRadius: 22, padding: "50px 56px", opacity: a, transform: `translateY(${(1 - a) * 60}px)` }}>
        <div style={{ fontFamily: SANS, fontSize: 26, fontWeight: 700 }}>Single Pass</div>
        <div style={{ display: "flex", alignItems: "baseline", gap: 18, marginTop: 30 }}>
          <span style={{ fontFamily: SANS, fontSize: 28, fontWeight: 600 }}>from</span>
          <span style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 190, letterSpacing: "-0.05em", lineHeight: 0.9 }}>$990</span>
        </div>
        <div style={{ display: "flex", gap: 8, marginTop: 40 }}>{Array.from({ length: 18 }).map((_, i) => <div key={i} style={{ width: 26, height: 40, borderRadius: 6, background: K.ink, opacity: tw(f, at("single", "Single Pass") + i * 1.2, 6) }} />)}</div>
        <div style={{ fontFamily: SANS, fontSize: 26, fontWeight: 600, marginTop: 30 }}>A full AI pentest, before you deploy.</div>
      </div>
      <div style={{ ...abs(980, 360, 800, 560), background: K.ink, color: "#ffffff", borderRadius: 22, padding: "50px 56px", opacity: b, transform: `translateY(${(1 - b) * 60}px)` }}>
        <div style={{ display: "flex", alignItems: "center", gap: 12, fontFamily: SANS, fontSize: 22, color: "#8d9199" }}><span style={{ width: 10, height: 10, borderRadius: 99, background: K.lime }} /> Live</div>
        <div style={{ fontFamily: SANS, fontSize: 26, fontWeight: 700, marginTop: 18 }}>Subscription</div>
        <div style={{ display: "flex", alignItems: "baseline", gap: 18, marginTop: 22 }}>
          <span style={{ fontFamily: SANS, fontSize: 28, fontWeight: 600 }}>from</span>
          <span style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 150, letterSpacing: "-0.05em", lineHeight: 0.9 }}>$490</span>
          <span style={{ fontFamily: SANS, fontSize: 28, color: "#8d9199" }}>/ month</span>
        </div>
        <div style={{ marginTop: 40, display: "flex", flexDirection: "column", gap: 14 }}>
          {[["every release", "Every release re-attacked"], ["real-time", "Real-time monitoring"]].map(([p, t]) => (
            <div key={p} style={{ display: "flex", alignItems: "center", gap: 14, fontFamily: SANS, fontSize: 28, fontWeight: 600, opacity: tw(f, at("subscribe", p) - 2, 10) }}>
              <span style={{ background: K.lime, color: K.ink, borderRadius: 99, padding: "6px 18px", fontSize: 20 }}>✓</span>{t}
            </div>
          ))}
        </div>
      </div>
    </AbsoluteFill>
  );
};

// ─── 10. The others, and the loop that closes it ────────────────────────────────────────────────────
export const Loop: React.FC = () => {
  const f = useCurrentFrame();
  const s = sec("loop");
  const cl = at("close");
  const out = tw(f, cl - 6, 12, easeIn);
  const ring = tw(f, cl, 30, easeIO);
  const cols = [
    { p: "Audit firms", t: "Audit firms", n: "slow · expensive", q: "expensive." },
    { p: "scanners", t: "AI scanners", n: "flag what might be wrong", q: "wrong." },
    { p: "Monitoring", t: "Monitoring", n: "only guards what's live", q: "live." },
  ];
  const nodes = [["Prove it", "Prove it."], ["Fix it", "Fix it."], ["Attack again", "Attack again..."], ["Keep guarding", "keep guarding."]];
  const R = 250, cx = W / 2 + 330, cy = 560;
  return (
    <AbsoluteFill style={{ background: K.paper, overflow: "hidden" }}>
      <PaperGrid />
      <Corners color={K.ink} opacity={0.35} />
      <div style={abs(140, 120)}><Tag at={s.from + 4}>Competition</Tag></div>
      <AbsoluteFill style={{ opacity: 1 - out, transform: `translateY(${-out * 40}px)` }}>
        {cols.map((c, i) => {
          const a = at("others", c.p);
          const q = tw(f, a - 4, 12);
          const strike = tw(f, at("others", c.q) - 2, 10);
          return (
            <div key={c.t} style={{ ...abs(140 + i * 560, 330, 500, 330), opacity: q, transform: `translateY(${(1 - q) * 40}px)`, background: K.surface, border: `1.5px solid ${K.line}`, borderRadius: 22, padding: "44px 40px" }}>
              <div style={{ fontFamily: MONO, fontSize: 18, color: K.muted, letterSpacing: "0.14em" }}>0{i + 1}</div>
              <div style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 64, letterSpacing: "-0.045em", marginTop: 30, lineHeight: 1 }}>{c.t}</div>
              <div style={{ position: "relative", display: "inline-block", fontFamily: SANS, fontSize: 30, fontWeight: 600, color: K.ink2, marginTop: 30 }}>
                {c.n}
                <span style={{ position: "absolute", left: 0, top: "55%", height: 3, width: `${strike * 100}%`, background: K.red }} />
              </div>
            </div>
          );
        })}
      </AbsoluteFill>
      {/* the loop */}
      <div style={{ ...abs(140, 300), opacity: tw(f, cl - 2, 10) }}>
        <Spoken line="close" phrase="We close the loop." size={110} accent={["loop."]} />
        <div style={{ marginTop: 40, fontFamily: MONO, fontSize: 20, color: K.muted, letterSpacing: "0.1em", opacity: tw(f, cl + 20, 12) }}>BEFORE DEPLOY · AND AFTER</div>
      </div>
      <svg width={W} height={H} style={{ position: "absolute", inset: 0, opacity: tw(f, cl - 2, 10) }}>
        <circle cx={cx} cy={cy} r={R} fill="none" stroke={K.lineStrong} strokeWidth={1.5} />
        <circle cx={cx} cy={cy} r={R} fill="none" stroke={K.ink} strokeWidth={6} pathLength={1} strokeDasharray="1 1" strokeDashoffset={1 - ring} transform={`rotate(-90 ${cx} ${cy})`} />
        <g transform={`translate(${cx - 70}, ${cy - 80}) scale(1.1)`}><path d={MARK} transform="translate(-34,-28)" fill={K.ink} opacity={tw(f, cl + 6, 12)} /></g>
      </svg>
      {nodes.map(([p, label], i) => {
        const ang = -Math.PI / 2 + (i * Math.PI) / 2;
        const x = cx + Math.cos(ang) * R, y = cy + Math.sin(ang) * R;
        const lit = tw(f, at("close", p) - 3, 8);
        return (
          <div key={p} style={{ ...abs(x, y), transform: `translate(-50%, -50%) scale(${lerp(0.9, 1, lit)})`, opacity: tw(f, cl, 10) }}>
            <div style={{ fontFamily: MONO, fontSize: 22, fontWeight: 700, padding: "14px 22px", background: lit > 0.5 ? K.lime : K.surface, border: `1.5px solid ${K.ink}`, whiteSpace: "nowrap", letterSpacing: "0.04em" }}>{p}</div>
          </div>
        );
      })}
    </AbsoluteFill>
  );
};

// ─── 11. Team ────────────────────────────────────────────────────────────────────────────────────
const PEOPLE = [
  { id: "antonija", init: "AK", name: "Antonija Kožul", role: "AI engineer", at: "Sportradar", does: "Builds the attack and fix agents" },
  { id: "oliver", init: "OV", name: "Oliver Vujica", role: "DevOps engineer", at: "Sportradar", does: "Keeps it secure and ready to scale" },
  { id: "blaz", init: "BP", name: "Blaž Perić", role: "Team lead", at: "IT.O", does: "Turns it all into a product" },
];
export const Team: React.FC = () => {
  const f = useCurrentFrame();
  const s = sec("team");
  return (
    <AbsoluteFill style={{ background: K.paper, overflow: "hidden" }}>
      <PaperGrid />
      <Corners color={K.ink} opacity={0.35} />
      <div style={abs(140, 120)}><Tag at={s.from + 4}>The team</Tag></div>
      <div style={{ ...abs(140, 175), fontFamily: DISPLAY, fontWeight: 760, fontSize: 78, letterSpacing: "-0.045em" }}>
        <Reveal text="Built by people who run real systems." at={s.from + 6} size={78} accent={["real"]} />
      </div>
      {PEOPLE.map((p, i) => {
        const a = at(p.id) - 6;
        const q = tw(f, a, 16, easeOut);
        return (
          <div key={p.id} style={{ ...abs(140 + i * 560, 360, 500, 480), opacity: q, transform: `translateY(${(1 - q) * 60}px)`, background: K.surface, border: `1.5px solid ${K.line}`, borderRadius: 22, padding: "44px 40px", display: "flex", flexDirection: "column" }}>
            <div style={{ width: 140, height: 140, borderRadius: 99, background: K.ink, color: K.lime, display: "flex", alignItems: "center", justifyContent: "center", fontFamily: DISPLAY, fontWeight: 800, fontSize: 56, letterSpacing: "-0.02em" }}>{p.init}</div>
            <div style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 54, letterSpacing: "-0.04em", marginTop: 34, lineHeight: 1 }}>{p.name}</div>
            <div style={{ fontFamily: SANS, fontSize: 28, fontWeight: 600, color: K.ink2, marginTop: 14 }}>{p.role} <span style={{ color: K.muted }}>· {p.at}</span></div>
            <div style={{ marginTop: "auto", fontFamily: MONO, fontSize: 17, color: K.muted, letterSpacing: "0.06em", textTransform: "uppercase", borderTop: `1.5px solid ${K.line}`, paddingTop: 18 }}>{p.does}</div>
          </div>
        );
      })}
    </AbsoluteFill>
  );
};

// ─── 12. End: the mark builds again, the name lands on the final chord ───────────────────────────
export const End: React.FC = () => {
  const f = useCurrentFrame();
  const s = sec("end");
  const chord = mark("chord");
  const t = (f - (chord - 72)) / 30; // the mark finishes building on the chord
  const flash = Math.max(0, 1 - Math.abs(f - chord) / 14);
  return (
    <AbsoluteFill style={{ background: K.dark, overflow: "hidden" }}>
      <DotGrid opacity={0.55} cy={42} />
      <div style={{ position: "absolute", left: W / 2, top: 400, width: 900, height: 900, borderRadius: "50%", transform: "translate(-50%, -50%)", background: `radial-gradient(circle, ${LIME}${flash > 0.05 ? "3a" : "1c"} 0%, transparent 62%)` }} />
      <div style={{ position: "absolute", left: W / 2, top: 380, transform: "translate(-50%, -50%)" }}>
        <AnimatedMark size={280} t={t} id="endmark" />
      </div>
      <div style={{ position: "absolute", left: 0, right: 0, top: 580, display: "flex", justifyContent: "center" }}>
        <SplashWord t={(f - chord) / 30 + 1.25} size={72} />
      </div>
      <div style={{ position: "absolute", left: 0, right: 0, top: 740, display: "flex", justifyContent: "center" }}>
        <Spoken line="tagline" phrase="The last attack before production." size={76} color="#ffffff" accent={["production."]} accentColor={K.lime} />
      </div>
      <div style={{ position: "absolute", left: 0, right: 0, bottom: 70, display: "flex", justifyContent: "center", fontFamily: MONO, fontSize: 15, letterSpacing: "0.32em", color: "#8d9199", opacity: tw(f, end("tagline") + 6, 15) }}>AUTONOMOUS SMART-CONTRACT SECURITY</div>
    </AbsoluteFill>
  );
};
