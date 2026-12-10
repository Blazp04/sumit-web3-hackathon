// Scenes of the vertical short. Every scene starts on a bar and times its hits with b(beat),
// which returns the scene-relative frame of a beat (beats 0–3 are the first bar, 4–7 the second).
import React from "react";
import { AbsoluteFill, Easing, interpolate, OffthreadVideo, staticFile, useCurrentFrame } from "remotion";
import { C, DISPLAY, MONO, SANS, Icon } from "./theme";
import type { Copy } from "./copy";
import { beatsFrom } from "./timing";
import { BIG, BODY, CW, Caption, Center, GlitchText, MONO_S, Mark, Pill, StepHeader, Tear, ease, fit, pop, punch, rand, rise, slam, whip } from "./fx";

export type SceneP = { copy: Copy; bar: number; dur: number };
const clamp = { extrapolateLeft: "clamp", extrapolateRight: "clamp" } as const;

/** A centered row at a fixed height. */
const Row: React.FC<{ top: number; children: React.ReactNode; gap?: number; style?: React.CSSProperties }> = ({ top, children, gap = 0, style }) => (
  <div style={{ position: "absolute", top, left: 0, right: 0, display: "flex", justifyContent: "center", alignItems: "center", gap, ...style }}>{children}</div>
);

// ─── 0 · SMART CONTRACTS HOLD $284B ───────────────────────────────────────────────────────────────
export const Hook1: React.FC<SceneP> = ({ copy, bar }) => {
  const f = useCurrentFrame();
  const b = beatsFrom(bar);
  const { words, money, note } = copy.hook1;
  const steps = [3, 3.25, 3.5, 3.75].map(b);
  const step = steps.filter((s) => f >= s).length;
  const size = Math.min(...words.map((w) => fit(w, CW, 185)));
  return (
    <Center>
      {words.map((w, i) => (
        <div key={i} style={{ ...BIG, fontSize: size, color: i === 2 ? C.muted : C.ink, ...slam(f, b(i)) }}>{w}</div>
      ))}
      <div style={{ ...BIG, fontSize: fit(money[3], CW, 260, 0.6), color: C.lime, marginTop: 26, opacity: step ? 1 : 0, transform: `scale(${punch(f, steps, 0.2)})`, textShadow: `0 0 70px ${C.lime}66` }}>
        {money[Math.max(0, step - 1)]}
      </div>
      <div style={{ ...MONO_S, fontSize: 25, color: C.muted, marginTop: 34, ...rise(f, b(3), 30) }}>{note}</div>
    </Center>
  );
};

// ─── 1 · ONE BUG. ALL GONE. ─────────────────────────────────────────────────────────────────────────
export const Hook2: React.FC<SceneP> = ({ copy, bar }) => {
  const f = useCurrentFrame();
  const b = beatsFrom(bar);
  const c = copy.hook2;
  const steps = [3, 3.25, 3.5, 3.75].map(b);
  const step = steps.filter((s) => f >= s).length;
  const tear = step ? Math.exp(-(f - steps[step - 1]) / 2.2) : 0;
  const gone = f >= b(2) ? Math.max(0.12, Math.exp(-(f - b(2)) / 5)) : 0;
  const money = step ? c.drain[step - 1] : copy.hook1.money[3];
  const lineSize = fit(`${c.one} ${c.bug}`, CW, 210);
  return (
    <AbsoluteFill>
      <Tear on={tear}>
        <Center>
          <div style={{ ...BIG, fontSize: fit(copy.hook1.money[3], 760, 150, 0.6), color: step === 4 ? C.red : C.lime, transform: `scale(${punch(f, steps, 0.16)})`, position: "relative" }}>
            {money}
            <div style={{ position: "absolute", left: -10, right: -10, top: "48%", height: 12, background: C.red, transformOrigin: "left", transform: `scaleX(${ease(f, b(2), b(2) + 6)})`, opacity: step === 4 ? 0 : 1 }} />
          </div>
          <div style={{ display: "flex", gap: lineSize * 0.28, marginTop: 50 }}>
            <div style={{ ...BIG, fontSize: lineSize, ...slam(f, b(0)) }}>{c.one}</div>
            <div style={{ ...BIG, fontSize: lineSize, ...slam(f, b(1)) }}>{c.bug}</div>
          </div>
          <div style={{ marginTop: 14, ...slam(f, b(2), { from: 2.4 }) }}>
            <GlitchText text={c.gone} on={gone + tear} color={C.red} style={{ ...BIG, fontSize: fit(c.gone, CW, 200) }} />
          </div>
        </Center>
      </Tear>
      <AbsoluteFill style={{ background: C.red, opacity: 0.22 * tear, mixBlendMode: "screen" }} />
    </AbsoluteFill>
  );
};

// ─── 2 · AND YOU CAN'T PATCH IT. ────────────────────────────────────────────────────────────────────
const VAULT_LINES = ["contract Vault {", "  mapping(address => uint) bal;", "  function withdraw(uint amt)", "    external { … }", "}"];
export const Hook3: React.FC<SceneP> = ({ copy, bar }) => {
  const f = useCurrentFrame();
  const b = beatsFrom(bar);
  const c = copy.hook3;
  const hit = b(3) + 5;
  const patchX = f < hit
    ? interpolate(f, [b(3), hit], [760, 300], { ...clamp, easing: Easing.in(Easing.quad) })
    : interpolate(f, [hit, hit + 10], [300, 820], { ...clamp, easing: Easing.out(Easing.cubic) });
  const patchRot = f < hit ? -6 : interpolate(f, [hit, hit + 10], [-6, 40], clamp);
  const shake = f >= hit ? 22 * Math.exp(-(f - hit) / 3) * rand(f, 5) : 0;
  return (
    <AbsoluteFill>
      <Row top={300}><div style={{ ...BIG, fontSize: fit(c.a, CW, 120), ...slam(f, b(0)) }}>{c.a}</div></Row>
      <Row top={440}><div style={{ ...BIG, fontSize: fit(c.b, CW, 210), color: C.red, ...slam(f, b(1)) }}>{c.b}</div></Row>
      <div style={{ position: "absolute", top: 760, left: 130, width: 820, ...pop(f, b(2)) }}>
        <div style={{ transform: `translateX(${shake}px)`, background: C.panel, border: `3px solid ${f >= hit ? C.red : C.lineStrong}`, borderRadius: 28, padding: "26px 34px", boxShadow: `0 40px 90px -30px #000, 0 0 ${f >= hit ? 80 : 0}px ${C.red}55` }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 16 }}>
            <span style={{ ...MONO_S, fontSize: 24, color: C.muted }}>Vault.sol · mainnet</span>
            <Icon name="lock" size={64} color={C.red} stroke={2.4} />
          </div>
          {VAULT_LINES.map((l, i) => (
            <div key={i} style={{ fontFamily: MONO, fontSize: 30, lineHeight: "50px", whiteSpace: "pre", color: C.ink2 }}>{l}</div>
          ))}
        </div>
      </div>
      <Row top={1220}><div style={pop(f, b(2) + 4)}><Pill color={C.red} size={32}>{c.label}</Pill></div></Row>
      <div style={{ position: "absolute", top: 940, left: patchX, opacity: f >= b(3) ? 1 : 0, transform: `rotate(${patchRot}deg)` }}>
        <Pill color={C.lime} solid size={30}><Icon name="file" size={30} color={C.bg} /> {c.patch}</Pill>
      </div>
      <Row top={1340}><div style={slam(f, hit, { from: 2.2, rot: -8 })}><Pill color={C.red} solid size={42}>✕ {c.nope}</Pill></div></Row>
    </AbsoluteFill>
  );
};

// ─── 3 · ATTACKERS NOW USE AI ──────────────────────────────────────────────────────────────────────
export const Hook4: React.FC<SceneP> = ({ copy, bar }) => {
  const f = useCurrentFrame();
  const b = beatsFrom(bar);
  const c = copy.hook4;
  const count = Math.round(207 * ease(f, b(2), b(3.5), 0, 1, Easing.out(Easing.quad)));
  return (
    <AbsoluteFill>
      <Row top={300}><div style={{ ...BIG, fontSize: fit(c.a, CW, 175), ...slam(f, b(0)) }}>{c.a}</div></Row>
      <Row top={480}>
        <div style={slam(f, b(1))}>
          <GlitchText text={c.b} on={f >= b(1) ? 0.15 + 0.5 * Math.exp(-(f - b(1)) / 4) : 0} color={C.red} style={{ ...BIG, fontSize: fit(c.b, CW, 150) }} />
        </div>
      </Row>
      <Row top={700} gap={18}>
        {Array.from({ length: 8 }, (_, k) => (
          <div key={k} style={pop(f, b(2 + k * 0.25), { damping: 9 })}><Icon name="bot" size={88} color={k % 3 === 0 ? C.red : C.ink2} stroke={2} /></div>
        ))}
      </Row>
      <Row top={860} style={{ alignItems: "baseline", opacity: f >= b(2) ? 1 : 0 }} gap={16}>
        <span style={{ ...BIG, fontSize: 230, color: C.red, textShadow: `0 0 60px ${C.red}66` }}>{count}</span>
        <span style={{ ...BIG, fontSize: 120, color: C.muted }}>/ {c.stat[1]}</span>
      </Row>
      <Caption text={c.label} at={b(2.5)} top={1130} size={46} />
      <Row top={1300}><div style={{ ...MONO_S, fontSize: 24, color: C.faint, ...rise(f, b(3), 20) }}>{c.source}</div></Row>
    </AbsoluteFill>
  );
};

// ─── 4 · SO WE ATTACK FIRST. (build) ────────────────────────────────────────────────────────────────
export const Build: React.FC<SceneP> = ({ copy, bar }) => {
  const f = useCurrentFrame();
  const b = beatsFrom(bar);
  const w = copy.build;
  const zoom = interpolate(f, [0, b(3.5)], [1, 1.12], { ...clamp, easing: Easing.in(Easing.quad) });
  const speed = ease(f, 0, b(3.5), 0, 1, Easing.in(Easing.quad));
  const shake = 10 * speed * speed;
  return (
    <AbsoluteFill>
      <AbsoluteFill style={{ opacity: 0.25 + 0.6 * speed }}>
        {Array.from({ length: 22 }, (_, i) => {
          const x = ((i * 397) % 1080);
          const len = 200 + ((i * 131) % 400);
          const y = ((f * (30 + 60 * speed) + i * 211) % (1920 + len)) - len;
          return <div key={i} style={{ position: "absolute", left: x, top: y, width: 3, height: len, background: `linear-gradient(transparent, ${i % 4 ? C.ink : C.lime})`, opacity: 0.35 }} />;
        })}
      </AbsoluteFill>
      <Center style={{ transform: `translate(${shake * rand(f, 3)}px, ${shake * rand(f, 4)}px) scale(${zoom})` }}>
        <div style={{ display: "flex", gap: 40 }}>
          <div style={{ ...BIG, fontSize: 170, ...slam(f, b(0)) }}>{w[0]}</div>
          <div style={{ ...BIG, fontSize: 170, ...slam(f, b(1)) }}>{w[1]}</div>
        </div>
        <div style={{ ...BIG, fontSize: fit(w[2], 820, 235, 0.68), color: C.lime, marginTop: 10, ...slam(f, b(2)) }}>{w[2]}</div>
        <div style={{ ...BIG, fontSize: fit(w[3], 820, 260, 0.68), color: C.lime, ...slam(f, b(3)) }}>{w[3]}</div>
      </Center>
      <AbsoluteFill style={{ background: "#000", opacity: f >= b(4) - 2 ? 1 : 0 }} />
    </AbsoluteFill>
  );
};

// ─── 5 · DROP: BreachZero ──────────────────────────────────────────────────────────────────────────
export const Drop: React.FC<SceneP> = ({ copy, bar }) => {
  const f = useCurrentFrame();
  const b = beatsFrom(bar);
  const glow = 0.4 + 0.6 * Math.exp(-f / 8);
  return (
    <AbsoluteFill>
      <Row top={430}><div style={slam(f, 0, { from: 3.4, rot: -25, blur: 30 })}><Mark size={330} glow={glow} /></div></Row>
      <Row top={830}>
        <div style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 158, letterSpacing: "-0.045em", ...slam(f, b(1), { from: 1.8 }) }}>
          <span style={{ color: C.ink }}>Breach</span><span style={{ color: C.lime }}>Zero</span>
        </div>
      </Row>
      <Row top={1060}><div style={{ fontFamily: DISPLAY, fontWeight: 700, fontSize: 62, color: C.ink, ...rise(f, b(2), 50) }}>{copy.drop.line}</div></Row>
      <Row top={1150} gap={20} style={{ flexWrap: "wrap", left: 70, right: 70 }}>
        {copy.drop.chunks.map((ch, k) => (
          <div key={k} style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 70, color: C.lime, ...slam(f, b(3 + k * 0.25), { from: 1.7, blur: 10 }) }}>{ch}</div>
        ))}
      </Row>
    </AbsoluteFill>
  );
};

// ─── 6 · 01 UPLOAD ─────────────────────────────────────────────────────────────────────────────────
export const Upload: React.FC<SceneP> = ({ copy, bar }) => {
  const f = useCurrentFrame();
  const b = beatsFrom(bar);
  const c = copy.upload;
  const drop = ease(f, b(1), b(1) + 7, 0, 1, Easing.out(Easing.back(1.6)));
  const draw = ease(f, b(1.5), b(2.5), 0, 1, Easing.inOut(Easing.cubic));
  const sealed = f >= b(2.5);
  return (
    <AbsoluteFill>
      <StepHeader n={1} title={copy.steps[0]} />
      <Caption text={c.caption} at={b(0.5)} top={480} size={50} />
      <svg width={1080} height={1920} style={{ position: "absolute", inset: 0 }}>
        <rect x={150} y={690} width={780} height={530} rx={44} fill={sealed ? `${C.lime}0d` : "none"} stroke={C.lime} strokeWidth={sealed ? 6 : 4}
          strokeDasharray={sealed ? undefined : "22 16"} pathLength={1000} style={sealed ? { filter: `drop-shadow(0 0 30px ${C.lime}88)` } : { strokeDasharray: `${1000 * draw} 1000` }} />
      </svg>
      <Row top={662}><div style={pop(f, b(2.5))}><Pill color={C.lime} solid size={28}><Icon name="shield" size={30} color={C.bg} /> {c.sandbox}</Pill></div></Row>
      <div style={{ position: "absolute", left: 290, top: interpolate(drop, [0, 1], [-420, 790]), width: 500, opacity: f >= b(1) ? 1 : 0 }}>
        <div style={{ background: C.panel2, border: `3px solid ${C.lineStrong}`, borderRadius: 26, padding: "28px 30px", boxShadow: "0 40px 80px -20px #000" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 14, marginBottom: 22 }}>
            <Icon name="file" size={44} color={C.lime} />
            <span style={{ fontFamily: MONO, fontSize: 30, fontWeight: 600, color: C.ink }}>CommunityVault.sol</span>
          </div>
          {[0.92, 0.7, 0.82, 0.55, 0.75].map((w, i) => (
            <div key={i} style={{ height: 14, width: `${w * 100}%`, borderRadius: 7, background: i === 2 ? `${C.lime}66` : C.line, marginBottom: 14 }} />
          ))}
        </div>
      </div>
      <Row top={1265} gap={16}>
        {c.chips.map((ch, k) => <div key={k} style={pop(f, b(3 + k * 0.25))}><Pill color={C.ink2} size={28}>{ch}</Pill></div>)}
      </Row>
    </AbsoluteFill>
  );
};

// ─── 7–8 · 02 ATTACK ───────────────────────────────────────────────────────────────────────────────
const TOOLS = [
  { name: "◆ AI agent", x: 540, y: 600, lime: true },
  { name: "Slither", x: 205, y: 760 },
  { name: "Echidna", x: 875, y: 760 },
  { name: "Mythril", x: 255, y: 1010 },
  { name: "Foundry", x: 825, y: 1010 },
];
const HUB = { x: 540, y: 880 };
const VECTOR_HIT = [true, false, true, true, true];
export const Attack: React.FC<SceneP> = ({ copy, bar }) => {
  const f = useCurrentFrame();
  const b = beatsFrom(bar);
  const c = copy.attack;
  const toolAt = TOOLS.map((_, i) => b(0.5 + i * 0.5));
  const arrive = toolAt.map((t) => t + 7);
  const hits = arrive.filter((a) => f >= a).length;
  const lastHit = hits ? arrive[hits - 1] : -99;
  const hubShake = f - lastHit < 10 ? 14 * Math.exp(-(f - lastHit) / 3) * rand(f, 7) : 0;
  const T2 = b(4);
  const shrink = ease(f, T2, T2 + 7, 0, 1, Easing.inOut(Easing.cubic));
  const vecAt = [4, 5, 6, 7, 7.25].map(b);
  const found = vecAt.filter((t, i) => VECTOR_HIT[i] && f >= t + 4).length;
  return (
    <AbsoluteFill>
      <StepHeader n={2} title={copy.steps[1]} color={C.red} />
      {/* stage: tools beam into the contract; it shrinks to the top in the second bar */}
      <AbsoluteFill style={{ transformOrigin: "540px 590px", transform: `scale(${1 - 0.45 * shrink})` }}>
        <svg width={1080} height={1920} style={{ position: "absolute", inset: 0, overflow: "visible" }}>
          {TOOLS.map((t, i) => {
            const p = ease(f, toolAt[i] + 1, arrive[i], 0, 1, Easing.in(Easing.quad));
            if (p <= 0) return null;
            return (
              <line key={i} x1={t.x} y1={t.y} x2={t.x + (HUB.x - t.x) * p} y2={t.y + (HUB.y - t.y) * p} stroke={t.lime ? C.lime : C.red} strokeWidth={7}
                strokeDasharray="18 14" strokeDashoffset={-f * 6} strokeLinecap="round" style={{ filter: `drop-shadow(0 0 12px ${t.lime ? C.lime : C.red})` }} />
            );
          })}
          {arrive.map((a, i) => {
            const t = f - a;
            if (t < 0 || t > 12) return null;
            return <circle key={i} cx={HUB.x} cy={HUB.y} r={140 + t * 12} fill="none" stroke={C.red} strokeWidth={6 * (1 - t / 12)} opacity={1 - t / 12} />;
          })}
        </svg>
        <div style={{ position: "absolute", left: HUB.x - 140, top: HUB.y - 140, width: 280, height: 280, transform: `translateX(${hubShake}px)` }}>
          <div style={{
            width: 280, height: 280, borderRadius: "50%", background: C.panel, border: `6px solid ${hits ? C.red : C.lineStrong}`,
            boxShadow: `0 0 ${30 + hits * 14}px ${C.red}${hits ? "88" : "00"}`, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", gap: 10, ...pop(f, 0),
          }}>
            <Icon name="file" size={64} color={hits ? C.red : C.ink2} />
            <span style={{ fontFamily: MONO, fontSize: 22, color: C.ink2 }}>CommunityVault</span>
          </div>
        </div>
        {TOOLS.map((t, i) => (
          <div key={t.name} style={{ position: "absolute", left: t.x, top: t.y, transform: "translate(-50%, -50%)" }}>
            <div style={pop(f, toolAt[i])}><Pill color={t.lime ? C.lime : C.ink2} solid={t.lime} size={30}>{t.name}</Pill></div>
          </div>
        ))}
      </AbsoluteFill>
      <Caption text={c.caption} at={b(1)} top={1190} size={48} out={T2 - 2} />
      {/* second bar: the attack vectors land on the motif hits */}
      {VECTOR_HIT.map((hit, i) => {
        const at = vecAt[i];
        const res = f >= at + 4;
        return (
          <div key={i} style={{ position: "absolute", top: 940 + i * 112, left: 100, right: 100, ...whip(f, at, i % 2 ? -1 : 1) }}>
            <div style={{ display: "flex", alignItems: "center", gap: 20, height: 96, padding: "0 30px", borderRadius: 20, background: C.panel, border: `3px solid ${res ? (hit ? C.red : C.green) : C.line}` }}>
              <Icon name="bolt" size={40} color={C.red} />
              <span style={{ fontFamily: SANS, fontWeight: 700, fontSize: 40, color: C.ink, flex: 1, whiteSpace: "nowrap" }}>{c.vectors[i]}</span>
              <span style={{ ...MONO_S, fontSize: 26, color: hit ? C.red : C.green, opacity: res ? 1 : 0 }}>{hit ? c.finding : c.held}</span>
            </div>
          </div>
        );
      })}
      <Row top={1520}>
        <div style={{ ...slam(f, b(7.5), { from: 1.6 }) }}>
          <div style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 68, color: C.red, transform: `scale(${punch(f, [b(7.75)], 0.12)})` }}>⚠ {c.summary.replace(/^\d+/, String(Math.max(found, 4)))}</div>
        </div>
      </Row>
    </AbsoluteFill>
  );
};

// ─── 9 · 03 PROVE ──────────────────────────────────────────────────────────────────────────────────
export const Prove: React.FC<SceneP> = ({ copy, bar }) => {
  const f = useCurrentFrame();
  const b = beatsFrom(bar);
  const c = copy.prove;
  const failed = f >= b(2);
  const shake = failed ? 20 * Math.exp(-(f - b(2)) / 3) * rand(f, 9) : 0;
  const cmd = "$ forge test";
  const test = "▸ test_withdrawCannotBeReentered";
  const typed = (s: string, a: number, z: number) => s.slice(0, Math.round(s.length * ease(f, a, z, 0, 1, Easing.linear)));
  return (
    <AbsoluteFill>
      <StepHeader n={3} title={copy.steps[2]} />
      <Row top={490}><div style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: fit(c.line, CW, 92, 0.5), color: C.ink, ...slam(f, b(0.5), { from: 1.5 }) }}>{c.line}</div></Row>
      <div style={{ position: "absolute", top: 680, left: 90, width: 900, ...pop(f, b(1)) }}>
        <div style={{ transform: `translateX(${shake}px)`, background: "#08090a", border: `3px solid ${failed ? C.red : C.lineStrong}`, borderRadius: 26, padding: "24px 34px 34px", boxShadow: `0 0 ${failed ? 90 : 0}px ${C.red}55` }}>
          <div style={{ display: "flex", gap: 12, marginBottom: 24 }}>
            {[C.red, C.amber, C.green].map((col) => <div key={col} style={{ width: 18, height: 18, borderRadius: 9, background: col, opacity: 0.8 }} />)}
          </div>
          <div style={{ fontFamily: MONO, fontSize: 32, lineHeight: "54px", color: C.muted, whiteSpace: "pre" }}>{typed(cmd, b(1), b(1.4))}</div>
          <div style={{ fontFamily: MONO, fontSize: 32, lineHeight: "54px", color: C.ink, whiteSpace: "pre" }}>{typed(test, b(1.4), b(1.9))}</div>
          <div style={{ fontFamily: MONO, fontSize: 32, lineHeight: "54px", color: failed ? C.red : C.faint, whiteSpace: "pre", opacity: f >= b(1.7) ? 1 : 0 }}>
            {failed ? `  ✕ ${c.fail}  exploit succeeded` : "  running exploit…"}
          </div>
        </div>
      </div>
      <Row top={1010}>
        <div style={slam(f, b(2), { from: 2.8, rot: -14, blur: 12 })}>
          <div style={{ ...BIG, fontSize: 190, color: C.red, border: `10px solid ${C.red}`, borderRadius: 24, padding: "4px 40px 14px", transform: "rotate(-7deg)", background: `${C.bg}cc`, textShadow: `0 0 40px ${C.red}88` }}>{c.fail}</div>
        </div>
      </Row>
      <Row top={1290}><div style={{ ...MONO_S, fontSize: 32, color: C.ink2, ...rise(f, b(2.4), 30) }}>{c.broken}</div></Row>
      <Row top={1380}><div style={pop(f, b(3))}><Pill color={C.lime} solid size={42}>✓ {c.proven}</Pill></div></Row>
    </AbsoluteFill>
  );
};

// ─── 10 · 04 FIX ───────────────────────────────────────────────────────────────────────────────────
const DIFF: [string, string, number, number][] = [
  ["-", 'require(tx.origin == owner, "not owner");', 0.25, 0.25],
  ["+", "transferOwnership(address) onlyOwner", 0.5, 1.25],
  ["+", "withdraw(uint256) nonReentrant", 1.25, 2],
];
export const Fix: React.FC<SceneP> = ({ copy, bar }) => {
  const f = useCurrentFrame();
  const b = beatsFrom(bar);
  const c = copy.fix;
  return (
    <AbsoluteFill>
      <StepHeader n={4} title={copy.steps[3]} />
      <div style={{ position: "absolute", top: 480, left: 70, width: 940, ...pop(f, b(0) + 2) }}>
        <div style={{ background: C.panel, border: `3px solid ${C.line}`, borderRadius: 26, padding: "24px 0 22px", overflow: "hidden" }}>
          <div style={{ ...MONO_S, fontSize: 24, color: C.muted, padding: "0 32px 16px", borderBottom: `2px solid ${C.line}`, marginBottom: 12 }}>CommunityVault.sol</div>
          {DIFF.map(([sign, text, a, z], i) => {
            const add = sign === "+";
            const shown = add ? text.slice(0, Math.round(text.length * ease(f, b(a), b(z), 0, 1, Easing.linear))) : text;
            const vis = f >= b(a);
            return (
              <div key={i} style={{ fontFamily: MONO, fontSize: 28, lineHeight: "62px", whiteSpace: "pre", padding: "0 32px", opacity: vis ? 1 : 0,
                background: add ? `${C.green}22` : `${C.red}22`, borderLeft: `6px solid ${add ? C.green : C.red}`, color: add ? C.ink : C.ink2,
                textDecoration: !add && f >= b(1.25) ? "line-through" : undefined }}>
                <span style={{ color: add ? C.green : C.red }}>{sign} </span>{shown}
              </div>
            );
          })}
        </div>
      </div>
      <Row top={850}><div style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: fit(c.a, CW, 92, 0.52), color: C.ink, ...slam(f, b(2)) }}>{c.a}</div></Row>
      <Row top={960}><div style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: fit(c.b, CW, 92, 0.52), color: C.lime, ...slam(f, b(2.5)) }}>{c.b}</div></Row>
      <Row top={1110}><div style={pop(f, b(3))}><Pill color={C.red} size={32}><Icon name="lock" size={34} color={C.red} /> {c.locked}</Pill></div></Row>
      <Row top={1215}><div style={pop(f, b(3.25))}><Pill color={C.lime} size={32}>◆ Claude Opus 5.5</Pill></div></Row>
    </AbsoluteFill>
  );
};

// ─── 11 · 05 RE-ATTACK ─────────────────────────────────────────────────────────────────────────────
export const ReAttack: React.FC<SceneP> = ({ copy, bar }) => {
  const f = useCurrentFrame();
  const b = beatsFrom(bar);
  const c = copy.reattack;
  const spin = f * 7;
  return (
    <AbsoluteFill>
      <svg width={1080} height={1920} style={{ position: "absolute", inset: 0, opacity: 0.22 }}>
        <g transform={`rotate(${spin} 540 900)`}>
          <circle cx={540} cy={900} r={400} fill="none" stroke={C.lime} strokeWidth={10} strokeDasharray="520 108" strokeLinecap="round" />
          {[0, 1, 2, 3].map((k) => {
            const a = (k / 4) * Math.PI * 2;
            const x = 540 + 400 * Math.cos(a), y = 900 + 400 * Math.sin(a);
            return <path key={k} d="M -26 -22 L 22 0 L -26 22 Z" fill={C.lime} transform={`translate(${x} ${y}) rotate(${(a * 180) / Math.PI + 90})`} />;
          })}
        </g>
      </svg>
      <StepHeader n={5} title={copy.steps[4]} />
      <Row top={480}><div style={{ fontFamily: DISPLAY, fontWeight: 750, fontSize: fit(c.line, CW, 70, 0.5), color: C.ink2, ...rise(f, b(0.25), 40) }}>{c.line}</div></Row>
      {c.checks.map((txt, i) => {
        const at = b(0.5 + i * 0.5);
        const on = f >= at + 2;
        return (
          <div key={i} style={{ position: "absolute", top: 600 + i * 104, left: 120, right: 120, ...whip(f, at, -1, 5) }}>
            <div style={{ display: "flex", alignItems: "center", gap: 24, height: 88, padding: "0 28px", borderRadius: 20, background: `${C.panel}ee`, border: `3px solid ${on ? C.lime + "88" : C.line}` }}>
              <div style={{ width: 50, height: 50, borderRadius: 25, background: on ? C.lime : "transparent", border: `4px solid ${on ? C.lime : C.lineStrong}`, display: "flex", alignItems: "center", justifyContent: "center", transform: `scale(${punch(f, [at + 2], 0.35)})` }}>
                {on && <Icon name="check" size={34} color={C.bg} stroke={3.4} />}
              </div>
              <span style={{ fontFamily: SANS, fontWeight: 700, fontSize: 38, color: C.ink, whiteSpace: "nowrap" }}>{txt}</span>
            </div>
          </div>
        );
      })}
      <Row top={1170}><div style={{ ...BIG, fontSize: fit("✓ " + c.all, CW, 120), color: C.lime, textShadow: `0 0 50px ${C.lime}66`, ...slam(f, b(3), { from: 2 }) }}>✓ {c.all}</div></Row>
    </AbsoluteFill>
  );
};

// ─── 12–13 · RESULT, in the app ────────────────────────────────────────────────────────────────────
// The run page of the real app (public/app/run.mp4), from just before the findings turn green to the verdict banner.
// short/run-result.mp4 is run.mp4 from 16.3 s to 23.9 s (cut by hand with ffmpeg), sped up to fill the scene.
// Camera keyframes are in seconds of that clip: findings turn green at ~1.2 s, the verdict banner appears at ~6.2 s.
const CLIP_S = 7.5;
const CAM_S_T = [0, 1.33, 3.67, 4.8, 6.0, 6.9];
const CAM_X = [1080, 1080, 1080, 2000, 2000, 1200];
const CAM_Y = [690, 690, 690, 610, 610, 675];
const CAM_S = [0.74, 0.74, 0.76, 1.2, 1.2, 0.4];
const VIEW = { w: 960, h: 540 };
export const Result: React.FC<SceneP> = ({ copy, bar, dur }) => {
  const f = useCurrentFrame();
  const rate = (CLIP_S * 30) / dur;
  const CAM_T = CAM_S_T.map((s) => (s * 30) / rate);
  const b = beatsFrom(bar);
  const c = copy.result;
  const cam = (vals: number[]) => interpolate(f, CAM_T, vals, { ...clamp, easing: Easing.inOut(Easing.cubic) });
  const s = cam(CAM_S), cx = cam(CAM_X), cy = cam(CAM_Y);
  const tilt = ease(f, 0, 14, 18, 0, Easing.out(Easing.cubic));
  const stats: [string, string, string][] = [["4", c.found, C.red], ["4", c.proven, C.ink], ["4", c.fixed, C.lime]];
  return (
    <AbsoluteFill>
      <Row top={250}><div style={pop(f, 0)}><Pill color={C.lime} size={26}>{c.chip}</Pill></div></Row>
      <Row top={345} gap={20}>
        {stats.map(([n, label, col], i) => (
          <div key={i} style={{ width: 300, display: "flex", flexDirection: "column", alignItems: "center", ...slam(f, b(i * 0.5), { from: 2 }) }}>
            <div style={{ ...BIG, fontSize: 190, color: col, lineHeight: 0.9, textShadow: col === C.ink ? undefined : `0 0 50px ${col}55` }}>{n}</div>
            <div style={{ ...MONO_S, fontSize: fit(label, 290, 30, 0.62), color: C.ink2, marginTop: 8 }}>{label}</div>
          </div>
        ))}
      </Row>
      <div style={{ position: "absolute", top: 640, left: 60, width: VIEW.w, height: VIEW.h, perspective: 1600, ...rise(f, b(0.25), 120, 9) }}>
        <div style={{ width: "100%", height: "100%", borderRadius: 26, overflow: "hidden", border: `4px solid ${C.lime}66`, background: "#fff", transform: `rotateX(${tilt}deg)`, boxShadow: `0 50px 120px -30px #000, 0 0 70px ${C.lime}22` }}>
          <div style={{ position: "absolute", left: 0, top: 0, width: 2400, height: 1350, transformOrigin: "0 0", transform: `translate(${VIEW.w / 2 - cx * s}px, ${VIEW.h / 2 - cy * s}px) scale(${s})` }}>
            <OffthreadVideo src={staticFile("short/run-result.mp4")} playbackRate={rate} muted style={{ width: 2400, height: 1350 }} />
          </div>
        </div>
      </div>
      <Row top={1225}><div style={slam(f, b(4), { from: 2 })}><Pill color={C.lime} solid size={42}>✓ {c.criteria}</Pill></div></Row>
      <Row top={1345} gap={16} style={{ left: 80, right: 80 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 16, ...rise(f, b(5.5), 40) }}>
          <Icon name="file" size={46} color={C.lime} />
          <span style={{ ...BODY, fontSize: fit(c.report, 820, 42, 0.5), color: C.ink }}>{c.report}</span>
        </div>
      </Row>
    </AbsoluteFill>
  );
};

// ─── 14 · DEPLOYED. NOW THE REAL WAR STARTS. ─────────────────────────────────────────────────────────
export const Break: React.FC<SceneP> = ({ copy, bar }) => {
  const f = useCurrentFrame();
  const b = beatsFrom(bar);
  const c = copy.brk;
  const war = f >= b(2) ? 0.15 + 0.6 * Math.exp(-(f - b(2)) / 5) : 0;
  return (
    <AbsoluteFill>
      <div style={{ position: "absolute", top: 600, left: 0, right: 0, height: 90, overflow: "hidden", opacity: ease(f, 0, 6) }}>
        <div style={{ display: "flex", gap: 22, transform: `translateX(${-((f * 7) % 112)}px)` }}>
          {Array.from({ length: 12 }, (_, i) => (
            <div key={i} style={{ flex: "none", width: 90, height: 90, borderRadius: 16, border: `4px solid ${i === 5 ? C.lime : C.lineStrong}`, background: i === 5 ? `${C.lime}22` : C.panel }} />
          ))}
        </div>
      </div>
      <Row top={760}><div style={{ ...BIG, fontSize: fit(c.a, CW, 190), ...slam(f, 0) }}>{c.a}</div></Row>
      {c.b.map((line, i) => (
        <Row key={i} top={1000 + i * 130}>
          <div style={slam(f, b(2) + i * 2, { from: 2.2 })}>
            <GlitchText text={line} on={war} color={C.red} style={{ ...BIG, fontSize: Math.min(...c.b.map((l) => fit(l, CW, 140))) }} />
          </div>
        </Row>
      ))}
    </AbsoluteFill>
  );
};

// ─── 15 · 06 GUARD ─────────────────────────────────────────────────────────────────────────────────
const TX_TYPES = ["deposit", "swap", "withdraw", "transfer", "deposit", "claim", "approve", "withdraw", "deposit", "swap"];
const TX_VAL = ["0.8 ETH", "1.2 ETH", "5.0 ETH", "0.3 ETH", "2.4 ETH", "12 USDC", "—", "0.9 ETH", "3.1 ETH", "0.5 ETH"];
export const Guard: React.FC<SceneP> = ({ copy, bar }) => {
  const f = useCurrentFrame();
  const b = beatsFrom(bar);
  const c = copy.guard;
  const stopA = b(3), stopB = b(4);
  // scroll position: constant speed, then the tape stop decelerates it to zero
  let off = 0;
  for (let i = 0; i < f; i++) off += 11 * (i < stopA ? 1 : Math.pow(Math.max(0, 1 - (i - stopA) / (stopB - stopA)), 1.5));
  const stop = ease(f, stopA, stopB, 0, 1, Easing.linear);
  const alertAt = b(2);
  const beeps = [2, 2.125, 2.5, 2.625].map(b);
  const flash = beeps.some((t) => f >= t && f < t + 3);
  const rowH = 84;
  return (
    <AbsoluteFill style={{ filter: stop > 0 ? `saturate(${1 - 0.9 * stop}) brightness(${1 - 0.35 * stop})` : undefined, transform: `scale(${1 - 0.05 * stop}) translateY(${30 * stop}px)` }}>
      <StepHeader n={6} title={copy.steps[5]} />
      <Caption text={c.caption} at={b(0.25)} top={480} size={50} />
      <Row top={575} gap={12} style={{ flexWrap: "wrap", left: 60, right: 60 }}>
        {c.detectors.map((d, k) => <div key={k} style={pop(f, b(0.5 + k * 0.25))}><Pill color={C.ink2} size={23}>{d}</Pill></div>)}
      </Row>
      <div style={{ position: "absolute", top: 700, left: 90, right: 90, height: 560, overflow: "hidden", maskImage: "linear-gradient(transparent, black 18%, black 82%, transparent)", WebkitMaskImage: "linear-gradient(transparent, black 18%, black 82%, transparent)" }}>
        {Array.from({ length: 12 }, (_, k) => {
          const n = Math.floor(off / rowH) + k;
          const y = k * rowH - (off % rowH);
          const hash = `0x${((n * 2654435761) >>> 0).toString(16).padStart(8, "0").slice(0, 4)}…${((n * 40503) & 0xffff).toString(16).padStart(4, "0")}`;
          return (
            <div key={k} style={{ position: "absolute", top: y, left: 0, right: 0, height: rowH - 12, display: "flex", alignItems: "center", gap: 24, padding: "0 26px", borderRadius: 16, background: C.panel, border: `2px solid ${C.line}` }}>
              <span style={{ fontFamily: MONO, fontSize: 24, color: C.faint, width: 190 }}>{hash}</span>
              <span style={{ fontFamily: SANS, fontWeight: 700, fontSize: 32, color: C.ink, flex: 1 }}>{TX_TYPES[n % TX_TYPES.length]}</span>
              <span style={{ fontFamily: MONO, fontSize: 24, color: C.muted }}>{TX_VAL[n % TX_VAL.length]}</span>
              <Icon name="check" size={32} color={C.green} stroke={3} />
            </div>
          );
        })}
      </div>
      <div style={{ position: "absolute", top: 820, left: 80, right: 80, ...slam(f, alertAt, { from: 1.7 }) }}>
        <div style={{ borderRadius: 30, padding: "34px 40px", background: flash ? "#3a0c0e" : "#1d0b0c", border: `5px solid ${C.red}`, boxShadow: `0 0 ${flash ? 140 : 70}px ${C.red}${flash ? "aa" : "66"}`, display: "flex", flexDirection: "column", alignItems: "center", gap: 14 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 22 }}>
            <Icon name="alert" size={96} color={C.red} stroke={2.4} />
            <span style={{ ...BIG, fontSize: fit(c.alert, 640, 120), color: C.red }}>{c.alert}</span>
          </div>
          <span style={{ ...MONO_S, fontSize: 32, color: C.ink }}>{c.alertSub}</span>
        </div>
      </div>
    </AbsoluteFill>
  );
};

// ─── 16 · PAUSED. ──────────────────────────────────────────────────────────────────────────────────
export const Pause: React.FC<SceneP> = ({ copy, bar }) => {
  const f = useCurrentFrame();
  const b = beatsFrom(bar);
  const c = copy.pause;
  const creep = ease(f, b(3), b(4), 0, 1, Easing.in(Easing.quad));
  return (
    <AbsoluteFill style={{ transform: `scale(${1 + 0.07 * creep})` }}>
      <Row top={470} gap={56}>
        <div style={{ display: "flex", gap: 56, ...slam(f, 0, { from: 3.4, blur: 26 }) }}>
          {[0, 1].map((k) => <div key={k} style={{ width: 84, height: 290, borderRadius: 24, background: C.lime, boxShadow: `0 0 80px ${C.lime}88` }} />)}
        </div>
      </Row>
      <Row top={830}><div style={{ ...BIG, fontSize: fit(c.word, CW, 190), ...slam(f, 3, { from: 1.8 }) }}>{c.word}</div></Row>
      <Row top={1060}><div style={pop(f, b(1))}><Pill color={C.lime} size={32}><Icon name="pause" size={32} color={C.lime} /> {c.status}</Pill></div></Row>
      <Caption text={c.caption} at={b(1.5)} top={1180} size={50} />
      <AbsoluteFill style={{ background: "#fff", opacity: [3, 3.25, 3.5, 3.75].map(b).some((t) => f >= t && f < t + 2) ? 0.08 : 0 }} />
    </AbsoluteFill>
  );
};

// ─── 17 · PROVE. FIX. RE-ATTACK. GUARD. ─────────────────────────────────────────────────────────────
export const Recap: React.FC<SceneP> = ({ copy, bar }) => {
  const f = useCurrentFrame();
  const b = beatsFrom(bar);
  return (
    <Center gap={24}>
      {copy.recap.map((w, i) => (
        <div key={i} style={{ ...BIG, fontSize: fit(w, CW, 185), color: i % 2 ? C.lime : C.ink, ...slam(f, b(i), { from: 2.2, x: i % 2 ? 260 : -260 }) }}>{w}</div>
      ))}
    </Center>
  );
};

// ─── 18 · THE LAST ATTACK BEFORE PRODUCTION. ────────────────────────────────────────────────────────
export const Tagline: React.FC<SceneP> = ({ copy, bar }) => {
  const f = useCurrentFrame();
  const b = beatsFrom(bar);
  const t = copy.tagline;
  const wipes = [3, 3.25, 3.5, 3.75].map(b);
  const lastSize = Math.min(fit(t[2], CW, 200), fit(t[3], CW, 200));
  return (
    <AbsoluteFill>
      <Center>
        <div style={{ ...BIG, fontSize: fit(t[0], CW, 150), color: C.ink2, ...slam(f, b(0)) }}>{t[0]}</div>
        <div style={{ ...BIG, fontSize: fit(t[1], CW, 230), ...slam(f, b(1)) }}>{t[1]}</div>
        <div style={{ ...BIG, fontSize: lastSize, color: C.lime, marginTop: 10, ...slam(f, b(2)) }}>{t[2]}</div>
        <div style={{ ...BIG, fontSize: lastSize, color: C.lime, ...slam(f, b(2) + 2) }}>{t[3]}</div>
      </Center>
      {wipes.map((w, k) => {
        const p = ease(f, w, w + 3, 0, 1, Easing.out(Easing.cubic));
        const dir = k % 2 ? 1 : -1;
        return <div key={k} style={{ position: "absolute", left: 0, right: 0, top: `${k * 25}%`, height: "25.2%", background: C.lime, transform: `translateX(${(1 - p) * 110 * dir}%)` }} />;
      })}
    </AbsoluteFill>
  );
};

// ─── 19 · logo ─────────────────────────────────────────────────────────────────────────────────────
export const Final: React.FC<SceneP> = ({ copy, dur }) => {
  const f = useCurrentFrame();
  const out = ease(f, dur - 12, dur, 0, 1, Easing.in(Easing.quad));
  const breathe = 0.5 + 0.25 * Math.sin(f / 7);
  return (
    <AbsoluteFill>
      <AbsoluteFill style={{ background: C.lime, opacity: ease(f, 0, 7, 1, 0) }} />
      <Row top={470}><div style={slam(f, 1, { from: 3, rot: 20, blur: 26 })}><Mark size={340} glow={breathe} /></div></Row>
      <Row top={870}>
        <div style={{ fontFamily: DISPLAY, fontWeight: 800, fontSize: 160, letterSpacing: "-0.045em", ...slam(f, 4, { from: 1.7 }) }}>
          <span style={{ color: C.ink }}>Breach</span><span style={{ color: C.lime }}>Zero</span>
        </div>
      </Row>
      <Row top={1090}><div style={{ fontFamily: DISPLAY, fontWeight: 700, fontSize: fit(copy.taglineFull, CW, 60, 0.5), color: C.ink2, ...rise(f, 10, 40) }}>{copy.taglineFull}</div></Row>
      <Row top={1200}><div style={{ ...MONO_S, fontSize: 26, color: C.muted, ...rise(f, 16, 30) }}>{copy.recap.map((w) => w.replace(".", "")).join("  ·  ")}</div></Row>
      <AbsoluteFill style={{ background: "#000", opacity: out }} />
    </AbsoluteFill>
  );
};
