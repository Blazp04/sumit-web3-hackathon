import React from "react";
import { AbsoluteFill, useCurrentFrame } from "remotion";
import { K, DISPLAY, MONO, Said, Reveal, Tag, Micro, Flash, Mark, tw, keys, lerp, easeIO, easeIn, easeOut, abs, shake } from "../lkit";
import { at, sec } from "../time";
import { AppStage, PANEL_W, PANEL_H, type StageCues } from "./AppStage";

// ─── 5 · Before deploy: the app's own run view on the right, the voice's words on the left ─────────
// The panel is the real UI (see AppStage.tsx). Left: one headline per beat of the voice, and for GLM-5.3 a log
// window in which the model reads the logs and stops the attack, the way it defended Hugging Face.

const S = 1.3, PX = 664, PY = 34; // the panel's scale and place in the frame
const LX = 100, LW = 520; // the left column

export const Lab: React.FC = () => {
  const f = useCurrentFrame();
  const s = sec("sandbox");
  const tBreak = at("hunt", "break");
  const tFix = at("find", "fix them");
  const c: StageCues = {
    start: s.from, spin: at("sandbox", "spin up"), copy: at("sandbox", "deploy a copy"), deployed: at("sandbox", "your contract") + 10,
    launch: at("sandbox", "and launch"), fire: at("fleet", "Fuzzing"), sim: at("fleet", "Simulated"), auto: at("fleet", "autonomous"), glm: at("glm", "GLM"),
    hunt: at("hunt"), found: [0, 1, 2, 3].map((k) => tBreak + Math.round(k * 0.32 * 30)), score0: at("find") + 4, fix: tFix,
    fixed: [0, 1, 2, 3].map((k) => tFix + 6 + k * 6), again1: at("ship", "again"), again2: at("ship", "and again"), ready: at("ship", "and again") + 26,
  };
  const tShip = at("ship", "ready") + 4; // the stamp lands on "ready to ship"
  const tLogs = at("glm", "defended"), tRead = at("glm", "read the logs"), tStopped = at("glm", "stopped");
  // a slow camera inside the panel: on the sources while they fire, on the findings while they are found and fixed
  const focus = keys(f, [c.start, c.fire - 10, c.fire + 20, c.hunt - 10, c.hunt + 10, c.again1 - 10, c.again1 + 10], [0, 0, 1, 1, 2, 2, 0], easeIO);
  const fx = focus <= 1 ? lerp(470, 240, focus) : lerp(240, 760, focus - 1);
  const fy = focus <= 1 ? lerp(400, 420, focus) : lerp(420, 380, focus - 1);
  const z = keys(f, [c.start, c.launch, c.fire, c.ready, c.ready + 30], [1, 1, 1.05, 1.05, 1], easeIO);
  const enter = tw(f, s.from, 22, easeOut);
  const shk = shake(f, [{ f: c.fire, amp: 8 }, { f: tFix, amp: 5 }, { f: tShip, amp: 8 }, ...c.found.map((t) => ({ f: t, amp: 4, dur: 8 }))]);
  const glmOn = tw(f, c.glm - 4, 12) * (1 - tw(f, c.hunt - 14, 12));
  return (
    <AbsoluteFill style={{ background: K.paper, overflow: "hidden" }}>
      <AbsoluteFill style={{ transform: shk }}>
        {/* ── the app ── */}
        <div style={{ ...abs(PX, PY, PANEL_W * S, PANEL_H * S), opacity: enter, transform: `translateX(${(1 - enter) * 120}px)` }}>
          <div style={{ width: PANEL_W, height: PANEL_H, transformOrigin: "0 0", transform: `scale(${S})` }}>
            <div style={{ width: PANEL_W, height: PANEL_H, transformOrigin: `${fx}px ${fy}px`, transform: `scale(${z})` }}>
              <AppStage c={c} />
            </div>
          </div>
        </div>
        {/* the stamp */}
        {f >= tShip - 2 && (
          <div style={{ ...abs(PX + PANEL_W * S * 0.29, PY + PANEL_H * S * 0.5, 520), display: "flex", justifyContent: "center" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 14, fontFamily: DISPLAY, fontWeight: 800, fontSize: 50, letterSpacing: "-0.02em", color: K.ink, background: K.lime, borderRadius: 16, padding: "14px 30px", border: `3px solid ${K.ink}`, transform: `scale(${lerp(2.2, 1, tw(f, tShip - 2, 8, easeIn))}) rotate(-3deg)`, opacity: tw(f, tShip - 2, 4), boxShadow: "0 24px 60px -20px rgb(11 11 12 / 0.45)", whiteSpace: "nowrap" }}>
              <svg width={40} height={40} viewBox="0 0 24 24" fill="none" stroke={K.ink} strokeWidth={3.4} strokeLinecap="round" strokeLinejoin="round"><path d="M4.5 12.5l5 5L19.5 7" /></svg>
              READY TO DEPLOY
            </div>
          </div>
        )}

        {/* ── the left column ── */}
        <div style={{ ...abs(LX, 104) }}><Tag at={at("sandbox") - 2} out={c.fire - 8}>01 · Before you deploy</Tag></div>
        <div style={{ ...abs(LX, 104) }}><Tag at={c.fire - 2} out={c.hunt - 8} color={K.red} dot={K.red}>02 · Attack</Tag></div>
        <div style={{ ...abs(LX, 104) }}><Tag at={c.hunt - 2} out={tFix - 30} color={K.red} dot={K.red}>03 · Prove</Tag></div>
        <div style={{ ...abs(LX, 104) }}><Tag at={tFix - 24} out={c.again1 - 8} color={K.green} dot={K.green}>04 · Fix</Tag></div>
        <div style={{ ...abs(LX, 104) }}><Tag at={c.again1 - 2}>05 · Attack again</Tag></div>
        <Col><Said line="sandbox" phrase="Before you deploy," size={44} color={K.muted} weight={700} out={c.copy - 16} /></Col>
        <Col y={222}><Said line="sandbox" phrase="we spin up a virtual blockchain," size={66} wrap accent={["blockchain"]} out={c.copy - 15} /></Col>
        <Col><Said line="sandbox" phrase="deploy a copy of your contract," size={66} wrap accent={["copy"]} out={c.launch - 15} /></Col>
        <Col><Said line="sandbox" phrase="and launch an entire fleet of attacks against it." size={66} wrap accent={["attacks"]} accentColor="#fff" markColor={K.red} out={at("glm", "including") - 28} /></Col>
        {/* the fleet, one by one under the headline */}
        <Fleet f={f} out={at("glm", "including") - 18} items={[
          { y: 480, at: c.fire, text: "Fuzzing" },
          { y: 548, at: c.sim, text: "Simulated flash-loan attacks" },
          { y: 616, at: c.auto, text: "Autonomous AI agents", hot: true },
        ]} />
        {/* GLM-5.3: the defender */}
        <Col>
          {f >= at("glm", "including") - 4 && <Reveal text="including GLM-5.3," at={at("glm", "including") - 3} size={72} stagger={3} accent={["GLM-5.3"]} out={c.hunt - 30} />}
        </Col>
        <Col y={262}><Said line="glm" phrase="the same model that defended Hugging Face when it got hacked." size={30} wrap color={K.ink2} weight={700} out={c.hunt - 34} /></Col>
        {glmOn > 0.01 && <LogWindow f={f} show={glmOn} t0={tLogs} tRead={tRead} tStop={tStopped} />}
        <Col><Said line="hunt" phrase="They hunt for ways to break your contract," size={66} wrap accent={["break"]} accentColor="#fff" markColor={K.red} out={at("find") - 16} /></Col>
        <Col y={420}><Said line="hunt" phrase="on their own." size={66} color={K.muted} out={at("find") - 15} /></Col>
        <Col><Said line="find" phrase="And we don't just find the vulnerabilities." size={44} wrap color={K.muted} weight={700} out={at("ship") - 16} /></Col>
        <Col y={300}><Said line="find" phrase="We fix them." size={96} accent={["fix"]} out={at("ship") - 15} /></Col>
        <Col><Said line="ship" phrase="Then we test again, and again," size={66} wrap out={tShip + 40} /></Col>
        <Col y={330}><Said line="ship" phrase="until your contract is ready to ship." size={66} wrap accent={["ship"]} /></Col>
      </AbsoluteFill>
      <Flash at={c.fire} color={K.red} dur={6} peak={0.1} />
    </AbsoluteFill>
  );
};

/** The attack fleet as a roster: each line slides in with a red tick when the voice names it. */
const Fleet: React.FC<{ f: number; out: number; items: { y: number; at: number; text: string; hot?: boolean }[] }> = ({ f, out, items }) => (
  <>
    {items.map((it, i) => {
      const p = tw(f, it.at - 3, 12, easeOut), q = tw(f, out + i * 2, 10, easeIn);
      if (p <= 0) return null;
      return (
        <div key={i} style={{ ...abs(LX, it.y, LW, 56), display: "flex", alignItems: "center", gap: 18, opacity: p * (1 - q), transform: `translateX(${(1 - p) * -40 - q * 30}px)` }}>
          <span style={{ width: 40, height: 40, borderRadius: 10, background: it.hot ? K.red : K.ink, display: "flex", alignItems: "center", justifyContent: "center", fontFamily: "'JetBrains', monospace", fontSize: 15, fontWeight: 700, color: "#fff", flex: "none" }}>{String(i + 1).padStart(2, "0")}</span>
          <span style={{ fontFamily: DISPLAY, fontWeight: 760, fontSize: 40, letterSpacing: "-0.035em", color: K.ink, whiteSpace: "nowrap" }}>{it.text}</span>
        </div>
      );
    })}
  </>
);

const Col: React.FC<{ y?: number; children: React.ReactNode }> = ({ y = 160, children }) => <div style={{ ...abs(LX, y, LW) }}>{children}</div>;

// ─── the log window: GLM-5.3 reads the logs line by line and stops the attack (an illustration) ─────
const LOG: [string, string, string, boolean?][] = [
  ["12:04:27", "GET  /api/models/meta-llama", "200"],
  ["12:04:27", "GET  /api/spaces/trending", "200"],
  ["12:04:28", "POST /api/repos/create", "201"],
  ["12:04:28", "GET  /api/datasets/squad", "200"],
  ["12:04:29", "GET  /api/whoami-v2", "200"],
  ["12:04:29", "GET  /api/models/mistral-7b", "200"],
  ["12:04:30", "POST /api/spaces/…/secrets", "token reuse", true],
  ["12:04:30", "GET  /api/models/qwen2", "200"],
  ["12:04:31", "GET  /api/spaces/…/logs", "200"],
];
const LogWindow: React.FC<{ f: number; show: number; t0: number; tRead: number; tStop: number }> = ({ f, show, t0, tRead, tStop }) => {
  const ROW = 34, VIS = 8;
  // the reading head moves down the lines; it reaches the attack (line 6) as the voice says "read the logs"
  const head = keys(f, [t0, tRead + 10], [0, 6], easeIO);
  const caught = f >= tStop - 2;
  const stop = tw(f, tStop - 2, 10, (t) => 1 - Math.pow(1 - t, 3) * Math.cos(t * 4.5));
  const scroll = Math.max(0, head - 4.5) * ROW;
  return (
    <div style={{ ...abs(LX, 380, LW, 56 + VIS * ROW + 52), opacity: show, transform: `translateY(${(1 - show) * 24}px)`, background: "#121316", borderRadius: 18, border: `1.5px solid ${caught ? K.lime : "#2a2c31"}`, overflow: "hidden", boxShadow: "0 30px 70px -30px rgb(11 11 12 / 0.6)" }}>
      <div style={{ height: 56, display: "flex", alignItems: "center", gap: 12, padding: "0 20px", borderBottom: "1px solid #222326" }}>
        <span style={{ display: "flex", gap: 7 }}>{[0, 1, 2].map((i) => <span key={i} style={{ width: 10, height: 10, borderRadius: 99, border: "1.5px solid #3a3d44" }} />)}</span>
        <span style={{ fontFamily: MONO, fontSize: 15, color: "#d7d9dd" }}>huggingface · access.log</span>
        <span style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: 8, fontFamily: MONO, fontSize: 13, fontWeight: 700, letterSpacing: "0.08em", color: K.ink, background: K.lime, borderRadius: 7, padding: "5px 10px" }}>
          <Mark size={14} color={K.ink} /> GLM-5.3 · {caught ? "STOPPED" : "READING"}
        </span>
      </div>
      <div style={{ position: "relative", height: VIS * ROW, overflow: "hidden" }}>
        <div style={{ position: "absolute", left: 0, top: 8 - scroll, width: "100%" }}>
          {LOG.map(([t, req, st, bad], i) => {
            const read = head >= i;
            const isHead = Math.round(head) === i && !caught;
            const flagged = bad && caught;
            return (
              <div key={i} style={{ position: "relative", height: ROW, display: "flex", alignItems: "center", gap: 16, padding: "0 20px", fontFamily: MONO, fontSize: 15, color: flagged ? "#fff" : read ? "#8d9199" : "#4b4f56", background: flagged ? "rgb(229 56 59 / 0.85)" : isHead ? "rgb(197 248 42 / 0.12)" : "transparent" }}>
                {isHead && <span style={{ position: "absolute", left: 0, top: 0, bottom: 0, width: 3, background: K.lime }} />}
                <span>{t}</span>
                <span style={{ flex: 1, color: flagged ? "#fff" : bad && read ? K.red : read ? "#d7d9dd" : "#4b4f56", whiteSpace: "nowrap" }}>{req}</span>
                <span style={{ color: flagged ? "#fff" : bad && read ? K.red : read ? K.lime : "#4b4f56" }}>{st}</span>
              </div>
            );
          })}
        </div>
        {f >= tStop - 2 && (
          <div style={{ position: "absolute", right: 18, top: 8 + 6 * ROW - scroll - 50, transform: `scale(${stop}) rotate(-4deg)`, transformOrigin: "100% 100%", fontFamily: DISPLAY, fontWeight: 800, fontSize: 30, color: K.ink, background: K.lime, borderRadius: 10, padding: "6px 16px", border: `2.5px solid ${K.ink}`, whiteSpace: "nowrap" }}>ATTACK STOPPED</div>
        )}
      </div>
      <div style={{ height: 52, display: "flex", alignItems: "center", justifyContent: "space-between", padding: "0 20px", borderTop: "1px solid #222326" }}>
        <span style={{ fontFamily: MONO, fontSize: 13, color: "#8d9199" }}>{caught ? "1 request blocked · 0 secrets leaked" : `${Math.min(9, Math.round(head) + 1)} / 9 lines read`}</span>
        <Micro size={11} color="#5a5e66">Illustration</Micro>
      </div>
    </div>
  );
};
