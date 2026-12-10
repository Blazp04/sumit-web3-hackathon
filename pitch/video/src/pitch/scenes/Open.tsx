import React from "react";
import { AbsoluteFill, useCurrentFrame } from "remotion";
import { K, DISPLAY, MONO, SANS, W, H, Spoken, Reveal, Tag, Draw, Corners, DotGrid, PaperGrid, MaskWord, tw, keys, lerp, clamp01, easeIO, easeIn, easeOut, abs, fmt } from "../kit";
import { at, end, sec, mark, F } from "../time";
import { SplashWord } from "../Splash";

const MARK = "M 46 36 L 132 36 L 141.38 45.38 L 132.04 58 L 68 58 L 68 76 L 103.72 76 L 46 154 Z M 145.63 49.63 L 152 56 L 152 85 L 137 100 L 152 115 L 152 144 L 132 164 L 46 164 L 62.28 142 L 130 142 L 130 124 L 90.6 124 Z";

// ─── 1. Open: a new attack every week, the .NET packages, "just patch it" ────────────────────────
const FEED: [string, string, string][] = [
  ["FEB–MAY 2026", "TeamPCP", "npm · PyPI · Docker Hub"],
  ["MAY 2026", "Mini Shai-Hulud", "320+ npm packages"],
  ["JUL 2026", "AsyncAPI", "npm org taken over"],
  ["AUG 2026", "ChainDrop", "400+ npm packages"],
  ["NOV 2026", "Fake job tests", "13 .NET packages"],
];
export const Open: React.FC = () => {
  const f = useCurrentFrame();
  const s = sec("open");
  const dn = at("dotnet"), pt = at("patch");
  const push = tw(f, dn - 6, 22, easeIO); // the .NET card takes the stage
  const whip = tw(f, pt - 4, 12, easeIO); // pan to "normal software"
  const prog = tw(f, at("patch", "patch") + 4, end("patch", "update") - at("patch", "patch"), easeIO);
  const done = tw(f, at("patch", "move on") - 2, 10);
  const n13 = Math.round(keys(f, [at("dotnet", "thirteen"), at("dotnet", "thirteen") + 18], [0, 13]));
  return (
    <AbsoluteFill style={{ background: K.paper, overflow: "hidden" }}>
      <PaperGrid />
      <Corners color={K.ink} opacity={0.35} />
      {/* panel A: the headline and the feed of 2026 supply-chain attacks */}
      <AbsoluteFill style={{ transform: `translateX(${-whip * W}px)` }}>
        <div style={{ ...abs(140, 150), opacity: 1 - push }}>
          <Tag at={s.from + 8}>Software supply chain · 2026</Tag>
        </div>
        <div style={{ ...abs(140, 230), opacity: 1 - push, transform: `translateY(${-push * 60}px)` }}>
          <Spoken line="week" phrase="Every week, someone finds" size={92} />
          <Spoken line="week" phrase="a new way to attack software." size={92} accent={["attack"]} />
        </div>
        {FEED.map(([when, name, what], i) => {
          const last = i === FEED.length - 1;
          const appear = tw(f, s.from + 12 + i * 9, 14);
          const y = 520 + i * 92;
          // the last card grows into the .NET feature; the others step back
          const lx = lerp(140, 760, push), ly = lerp(y, 300, push), lw = lerp(1000, 1020, push), lh = lerp(76, 480, push);
          if (last) {
            return (
              <div key={i} style={{ ...abs(lx, ly, lw, lh), opacity: appear, transform: `translateX(${(1 - appear) * 60}px)`, background: K.surface, border: `1.5px solid ${K.red}`, borderRadius: lerp(14, 22, push), overflow: "hidden" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 22, height: 76, padding: "0 26px", opacity: 1 - push }}>
                  <span style={{ width: 10, height: 10, background: K.red }} />
                  <span style={{ fontFamily: MONO, fontSize: 18, color: K.muted, width: 170 }}>{when}</span>
                  <span style={{ fontFamily: SANS, fontSize: 26, fontWeight: 700, flex: 1 }}>{name}</span>
                  <span style={{ fontFamily: MONO, fontSize: 18, color: K.red }}>{what}</span>
                </div>
                <div style={{ position: "absolute", inset: 0, padding: "44px 52px", opacity: tw(f, dn + 4, 12) }}>
                  <Tag at={dn + 4} color={K.red} dot={K.red}>Malware · just days ago</Tag>
                  <div style={{ display: "flex", alignItems: "baseline", gap: 26, marginTop: 26 }}>
                    <span style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 210, lineHeight: 0.9, letterSpacing: "-0.05em" }}>{n13}</span>
                    <div>
                      <div style={{ fontFamily: DISPLAY, fontWeight: 760, fontSize: 70, letterSpacing: "-0.04em", lineHeight: 1 }}>infected</div>
                      <div style={{ fontFamily: DISPLAY, fontWeight: 760, fontSize: 70, letterSpacing: "-0.04em", lineHeight: 1 }}><span style={{ background: K.ink, color: K.lime, padding: "0 10px" }}>.NET</span> packages</div>
                    </div>
                  </div>
                  <div style={{ display: "flex", gap: 10, marginTop: 34 }}>
                    {Array.from({ length: 13 }).map((_, k) => {
                      const p = tw(f, at("dotnet", "thirteen") + k * 1.4, 8);
                      return <div key={k} style={{ width: 46, height: 46, border: `1.5px solid ${K.red}`, background: p > 0.5 ? K.redSoft : "transparent", transform: `scale(${p})`, display: "flex", alignItems: "center", justifyContent: "center" }}><div style={{ width: 14, height: 14, background: K.red }} /></div>;
                    })}
                  </div>
                  <div style={{ marginTop: 34 }}>
                    <Spoken line="dotnet" phrase="aimed at crypto developers." size={48} weight={700} color={K.ink2} />
                  </div>
                </div>
              </div>
            );
          }
          return (
            <div key={i} style={{ ...abs(140, y, 1000, 76), opacity: appear * (1 - push), transform: `translate(${(1 - appear) * 60 - push * 80}px, ${-push * 40}px)`, display: "flex", alignItems: "center", gap: 22, padding: "0 26px", background: K.surface, border: `1.5px solid ${K.line}`, borderRadius: 14 }}>
              <span style={{ width: 10, height: 10, background: K.ink }} />
              <span style={{ fontFamily: MONO, fontSize: 18, color: K.muted, width: 170 }}>{when}</span>
              <span style={{ fontFamily: SANS, fontSize: 26, fontWeight: 700, flex: 1 }}>{name}</span>
              <span style={{ fontFamily: MONO, fontSize: 18, color: K.ink2 }}>{what}</span>
            </div>
          );
        })}
        <div style={{ ...abs(140, 1000), opacity: tw(f, s.from + 40, 15) * (1 - push) }}>
          <span style={{ fontFamily: MONO, fontSize: 15, color: K.faint, letterSpacing: "0.08em" }}>SOURCES: SOCKET · GITGUARDIAN · SECURITYWEEK · MICROSOFT (2026)</span>
        </div>
        <div style={{ ...abs(140, 300), opacity: push }}>
          <Tag at={dn} color={K.ink2}>Supply chain</Tag>
          <div style={{ marginTop: 20 }}>
            <Spoken line="dotnet" phrase="Just days ago:" size={72} />
          </div>
        </div>
      </AbsoluteFill>
      {/* panel B: normal software just updates */}
      <AbsoluteFill style={{ transform: `translateX(${(1 - whip) * W}px)` }}>
        <div style={{ ...abs(140, 160) }}>
          <Tag at={pt}>Normal software</Tag>
          <div style={{ marginTop: 26 }}>
            <Spoken line="patch" phrase="So you patch it," size={92} accent={["patch"]} />
            <Spoken line="patch" phrase="you update... and you move on." size={92} />
          </div>
        </div>
        <div style={{ ...abs(140, 560, 1100, 300), background: K.surface, border: `1.5px solid ${K.lineStrong}`, borderRadius: 18, opacity: tw(f, pt + 4, 12), transform: `translateY(${(1 - tw(f, pt + 4, 16)) * 40}px)` }}>
          <div style={{ display: "flex", gap: 9, padding: "16px 20px", borderBottom: `1.5px solid ${K.line}` }}>
            {[0, 1, 2].map((i) => <span key={i} style={{ width: 12, height: 12, borderRadius: 99, border: `1.5px solid ${K.lineStrong}` }} />)}
            <span style={{ fontFamily: MONO, fontSize: 15, color: K.muted, marginLeft: 14 }}>Software update</span>
          </div>
          <div style={{ padding: "38px 44px", display: "flex", flexDirection: "column", gap: 26 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
              <span style={{ fontFamily: SANS, fontSize: 34, fontWeight: 700 }}>{done > 0.5 ? "Security patch installed" : "Security patch available"}</span>
              <span style={{ fontFamily: MONO, fontSize: 20, color: K.muted }}>v2.4.1 → v2.4.2</span>
            </div>
            <div style={{ height: 14, borderRadius: 99, background: K.sunken, overflow: "hidden" }}>
              <div style={{ width: `${prog * 100}%`, height: "100%", background: done > 0.5 ? K.green : K.ink }} />
            </div>
            <div style={{ fontFamily: MONO, fontSize: 20, color: K.green, opacity: done }}>✓ UPDATED · MOVING ON</div>
          </div>
        </div>
      </AbsoluteFill>
    </AbsoluteFill>
  );
};

// ─── 2. Dark: a smart contract can't be patched; AI attackers; audits are no shield ─────────────
const Plane: React.FC<{ f: number; lockAt: number; dropAt: number }> = ({ f, lockAt, dropAt }) => {
  // a tilted plane of chain blocks drifting towards the camera; one slot takes the contract
  const drift = (f * 0.6) % 120;
  const cols = 13, rows = 9;
  const land = tw(f, dropAt, 16, easeIn);
  const lock = tw(f, lockAt, 8);
  return (
    <div style={{ ...abs(0, 330, W, 760), perspective: 1400, perspectiveOrigin: "50% 0%" }}>
      <div style={{ position: "absolute", left: W / 2 - (cols * 120) / 2, top: 40, width: cols * 120, height: rows * 120, transform: "rotateX(60deg)", transformOrigin: "50% 0%" }}>
        {Array.from({ length: cols * rows }).map((_, i) => {
          const c = i % cols, r = Math.floor(i / cols);
          const slot = c === 6 && r === 3;
          const shown = tw(f, at("permanent") + (c + r) * 0.8, 10);
          return (
            <div key={i} style={{ position: "absolute", left: c * 120 + 10, top: r * 120 + 10 + drift - 60, width: 100, height: 100, border: `1.5px solid ${slot ? K.lime : "#2a2c31"}`, opacity: shown * (slot ? 1 : 0.9), background: slot && land >= 1 ? `${K.lime}22` : "transparent" }} />
          );
        })}
      </div>
      {/* the contract dropping into its slot */}
      <div style={{ ...abs(W / 2 - 150, lerp(-300, 245, land), 300, 150), opacity: tw(f, dropAt - 12, 8), border: `1.5px solid ${land >= 1 ? K.lime : "#ffffff"}`, background: K.dark, display: "flex", flexDirection: "column", justifyContent: "center", padding: "0 26px" }}>
        <span style={{ fontFamily: MONO, fontSize: 17, color: K.darkMuted }}>CommunityVault.sol</span>
        <span style={{ fontFamily: MONO, fontSize: 17, color: "#ffffff", marginTop: 8 }}>0x5fb0…80a3 · deployed</span>
        <div style={{ position: "absolute", right: -30, top: -30, width: 64, height: 64, background: K.lime, display: "flex", alignItems: "center", justifyContent: "center", transform: `scale(${lock}) rotate(${(1 - lock) * -25}deg)` }}>
          <svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke={K.ink} strokeWidth="2.4" strokeLinecap="round"><rect x="4" y="11" width="16" height="10" rx="2" /><path d="M8 11V7a4 4 0 0 1 8 0v4" /></svg>
        </div>
      </div>
    </div>
  );
};

export const Dark: React.FC = () => {
  const f = useCurrentFrame();
  const s = sec("dark");
  const ai = at("ai"), hf = at("ai", "In July"), bench = at("ai", "In Anthropic"), au = at("audit");
  const silence = mark("silence");
  const p1out = tw(f, ai - 4, 12, easeIn); // the plane leaves for the AI part
  const hfIn = tw(f, hf - 4, 14), benchIn = tw(f, bench - 6, 14);
  const red = Math.round(keys(f, [at("ai", "exploited"), at("ai", "exploited") + 40], [0, 207], easeOut));
  const auIn = tw(f, au - 4, 12);
  const crack = tw(f, at("audit", "had one") - 2, 8);
  const collapse = tw(f, silence - 6, 14, easeIn);
  return (
    <AbsoluteFill style={{ background: K.dark, overflow: "hidden" }}>
      <DotGrid opacity={0.55} cy={40} />
      <Corners color="#ffffff" opacity={0.18} />
      <AbsoluteFill style={{ transform: `scale(${1 - collapse * 0.08})`, opacity: 1 - collapse, filter: collapse > 0 ? `blur(${collapse * 8}px)` : undefined }}>
        {/* part 1: permanent */}
        <AbsoluteFill style={{ opacity: 1 - p1out, transform: `translateY(${-p1out * 80}px)` }}>
          <div style={abs(140, 130)}>
            <Tag at={s.from + 6} color={K.darkMuted}>Smart contracts</Tag>
            <div style={{ marginTop: 24 }}>
              <Spoken line="permanent" phrase="Not with a smart contract." size={96} color="#ffffff" />
            </div>
            <div style={{ marginTop: 14 }}>
              <Spoken line="permanent" phrase="Once it's deployed, the code is permanent..." size={54} weight={700} color="#d7d9dd" accent={["permanent"]} accentColor={K.lime} />
            </div>
          </div>
          <Plane f={f} dropAt={at("permanent", "deployed") - 4} lockAt={at("permanent", "permanent")} />
          <div style={{ ...abs(1290, 720), opacity: tw(f, at("permanent", "real money"), 10) }}>
            <div style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 92, color: K.lime, letterSpacing: "-0.04em" }}>${fmt(keys(f, [at("permanent", "real money"), at("permanent", "real money") + 30], [0, 48_200_000], easeOut))}</div>
            <div style={{ fontFamily: MONO, fontSize: 16, color: K.darkMuted, letterSpacing: "0.14em" }}>VALUE LOCKED · ILLUSTRATION</div>
          </div>
        </AbsoluteFill>
        {/* part 2: attackers aren't only human */}
        <div style={{ ...abs(140, 130), opacity: tw(f, ai - 2, 10) }}>
          <Tag at={ai} color={K.darkMuted}>Attackers</Tag>
          <div style={{ marginTop: 24 }}>
            <Spoken line="ai" phrase="And attackers aren't only human anymore." size={84} color="#ffffff" accent={["human"]} accentColor={K.lime} />
          </div>
        </div>
        <div style={{ ...abs(140, 420, 760, 400), opacity: hfIn * (1 - benchIn * 0.0), transform: `translateY(${(1 - hfIn) * 40}px)`, border: `1.5px solid ${K.red}`, padding: "40px 44px", background: "#120b0c" }}>
          <Tag at={hf} color={K.red} dot={K.red}>July 2026 · Hugging Face</Tag>
          <div style={{ display: "flex", alignItems: "center", gap: 26, marginTop: 34 }}>
            <svg width="96" height="96" viewBox="0 0 24 24" fill="none" stroke={K.red} strokeWidth="1.4" strokeLinecap="round"><rect x="4" y="8" width="16" height="12" rx="3" /><path d="M12 4v4M9 14h.01M15 14h.01" /></svg>
            <div style={{ fontFamily: DISPLAY, fontWeight: 760, fontSize: 56, color: "#ffffff", lineHeight: 1.02, letterSpacing: "-0.04em" }}>An AI agent<br />broke in.</div>
          </div>
          <div style={{ fontFamily: MONO, fontSize: 16, color: K.darkMuted, marginTop: 40, letterSpacing: "0.08em" }}>HUGGING FACE SECURITY DISCLOSURE · 16 JUL 2026</div>
        </div>
        <div style={{ ...abs(980, 420, 800, 520), opacity: benchIn, transform: `translateY(${(1 - benchIn) * 40}px)` }}>
          <Tag at={bench} color={K.darkMuted}>Anthropic · SCONE-bench</Tag>
          <div style={{ display: "flex", alignItems: "baseline", gap: 18, marginTop: 18 }}>
            <span style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 130, color: "#ffffff", letterSpacing: "-0.05em", lineHeight: 0.95 }}>{red}</span>
            <span style={{ fontFamily: DISPLAY, fontWeight: 700, fontSize: 60, color: K.darkMuted }}>/ 405</span>
          </div>
          <div style={{ fontFamily: SANS, fontSize: 24, color: "#d7d9dd", marginTop: 6 }}>real hacked contracts: AI wrote a working exploit</div>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(27, 1fr)", gap: 5, marginTop: 26, width: 780 }}>
            {Array.from({ length: 405 }).map((_, i) => {
              const on = i < red;
              return <div key={i} style={{ height: 18, border: `1px solid ${on ? K.red : "#2a2c31"}`, background: on ? K.red : "transparent" }} />;
            })}
          </div>
        </div>
        {/* part 3: and the audit? */}
        <AbsoluteFill style={{ background: K.dark, opacity: auIn }}>
          <DotGrid opacity={0.55} cy={40} />
          <div style={abs(140, 130)}>
            <Tag at={au} color={K.darkMuted}>Audits</Tag>
            <div style={{ marginTop: 24 }}>
              <Spoken line="audit" phrase="And the audit?" size={110} color="#ffffff" />
            </div>
            <div style={{ marginTop: 18 }}>
              <Spoken line="audit" phrase="Most protocols hacked this year had one." size={64} weight={700} color="#d7d9dd" accent={["one"]} accentColor={K.red} />
            </div>
          </div>
          <svg width={560} height={600} viewBox="0 0 24 26" style={{ position: "absolute", left: 1220, top: 300 }}>
            <path d="M12 2l9 3.4v6.8c0 5.6-3.9 9-9 10.1-5.1-1.1-9-4.5-9-10.1V5.4z" fill="none" stroke="#ffffff" strokeWidth={0.22} opacity={tw(f, au, 12)} />
            <path d="M12.4 3.5 L10.6 9 L13.4 11.4 L10.2 15.6 L12.2 21.4" fill="none" stroke={K.red} strokeWidth={0.32} strokeLinecap="round" strokeLinejoin="round" pathLength={1} strokeDasharray="1 1" strokeDashoffset={1 - crack} />
          </svg>
          <div style={{ ...abs(1290, 560), fontFamily: MONO, fontSize: 30, fontWeight: 700, letterSpacing: "0.2em", color: K.lime, border: `2px solid ${K.lime}`, padding: "10px 18px", transform: `rotate(-8deg) scale(${tw(f, au + 8, 8)})`, opacity: 1 - crack * 0.6 }}>AUDITED ✓</div>
          <div style={{ ...abs(140, 990), fontFamily: MONO, fontSize: 15, color: K.darkMuted, letterSpacing: "0.08em", opacity: tw(f, at("audit", "had one"), 12) }}>SOURCES: ACK3 & CTU PRAGUE, H1 2026 (CRYPTOSLATE) · COINGECKO, AUG 2026</div>
        </AbsoluteFill>
      </AbsoluteFill>
    </AbsoluteFill>
  );
};

// ─── 3. The drop: "That's why we built" → lime flood on "BreachZero" ──────────────────────────────
export const Drop: React.FC = () => {
  const f = useCurrentFrame();
  const d = mark("drop");
  const flood = tw(f, d - 1, 7, easeOut);
  const logo = tw(f, d, 16, easeOut);
  const t = (f - d) / 30;
  // the flood: a lime band opening out from the Z's diagonal
  const SL = 0.8554, cx = W / 2;
  const half = flood * 2200;
  const poly = `polygon(${cx + SL * (H / 2) - half}px 0px, ${cx + SL * (H / 2) + half}px 0px, ${cx - SL * (H / 2) + half}px ${H}px, ${cx - SL * (H / 2) - half}px ${H}px)`;
  return (
    <AbsoluteFill style={{ background: K.dark, overflow: "hidden" }}>
      <DotGrid opacity={0.55} />
      <div style={{ ...abs(0, 430, W), display: "flex", justifyContent: "center", opacity: 1 - flood }}>
        <Spoken line="built" phrase="That's why we built" size={110} color="#ffffff" />
      </div>
      <AbsoluteFill style={{ background: K.lime, clipPath: poly }}>
        <div style={{ position: "absolute", left: W / 2, top: 360, transform: `translate(-50%, -50%) scale(${lerp(1.25, 1, logo)})`, opacity: logo }}>
          <svg viewBox="34 28 128 144" width={230 * (128 / 144)} height={230}><path d={MARK} fill={K.ink} /></svg>
        </div>
        <div style={{ position: "absolute", left: 0, right: 0, top: 520, display: "flex", justifyContent: "center" }}>
          <SplashWord t={t + 1.25} size={96} color={K.ink} accent={K.ink} delay={1.25} />
        </div>
        <div style={{ position: "absolute", left: 0, right: 0, top: 700, display: "flex", flexDirection: "column", alignItems: "center", gap: 6 }}>
          <Spoken line="before" phrase="attacks your smart contract..." size={64} weight={720} />
          <Spoken line="before" phrase="before anyone else does." size={64} weight={720} accent={["before"]} markColor={K.ink} accentColor={K.lime} />
        </div>
      </AbsoluteFill>
    </AbsoluteFill>
  );
};
