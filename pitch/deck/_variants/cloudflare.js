/* dev-only: variants of slide 8 "Web ima Cloudflare." in pitch-2min.html, loaded only on localhost with ?variant=<id>.
   Remove together with cloudflare.css and the loader in pitch-2min.html once one is chosen.

   shield  · requests fan out of the users and funnel into Cloudflare. An orange shield arc stands in front of it: the red ones
             hit it (the arc lights up and ripples where they hit, 403) and bounce off, falling away; the green ones pass through
             the cloud and leave as one clean stream to the app, which pulses with each one.
   scanner · one request at a time docks inside Cloudflare, a scanning ring spins around it and gives a verdict: green flash and
             it goes on to the app (200 tally), or red flash, the cloud shakes and the request is thrown up into the 403 tally.
   Both: the nodes pop in one after another and the line draws itself before the stream starts. */
(() => {
  const v = new URLSearchParams(location.search).get("variant");
  if (v !== "shield" && v !== "scanner") return;
  const s = [...document.querySelectorAll("section.slide")].find((x) => x.querySelector('h1[data-en="The web has Cloudflare."]'));
  if (!s) return;
  s.dataset.enter = "";                       // keep the deck's own lanes() out of this slide
  s.classList.add("cfv", "cfv-" + v);
  const lane = s.querySelector(".lane"), cv = lane.querySelector("canvas");
  const mid = lane.querySelector(".node.x1"), app = lane.querySelector(".node.x2");

  let pBad, pGood;
  if (v === "scanner") {
    lane.insertAdjacentHTML("beforeend", '<span class="cfv-pill bad" style="left:860px">403 <b>0</b></span><span class="cfv-pill good" style="left:1510px">200 <b>0</b></span>');
    [pBad, pGood] = lane.querySelectorAll(".cfv-pill");
  }
  const kick = (el, cls) => { el.classList.remove(cls); void el.offsetWidth; el.classList.add(cls); };
  const tally = (pill, n) => { pill.querySelector("b").textContent = n.toLocaleString("hr-HR"); kick(pill, "pop"); };

  const clamp = (x) => Math.max(0, Math.min(1, x));
  const easeOut = (x) => 1 - Math.pow(1 - clamp(x), 3);
  const bz = (c, u) => { const m = 1 - u; return [0, 1].map((i) => m * m * m * c[0][i] + 3 * m * m * u * c[1][i] + 3 * m * u * u * c[2][i] + u * u * u * c[3][i]); };

  function run() {
    const W = 1720, H = lane.offsetHeight || 760, DPR = 2, cy = H / 2;
    const X0 = 210, XM = 860, XT = 1510, RN = 86, SR = 156, PILL = cy - 196;
    const RED = "#e5383b", GREEN = "#15803d", ORANGE = "#f38020";
    cv.width = W * DPR; cv.height = H * DPR;
    const ctx = cv.getContext("2d");
    ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
    let parts = [], fx = [], t = 0, next = 1.15, tagAt = -9, raf = 0, last = performance.now(), nBad = 0, nGood = 0;
    if (pBad) { pBad.querySelector("b").textContent = "0"; pGood.querySelector("b").textContent = "0"; }

    const sparks = (x, y, color, n, dir, spread = 2.4) => { for (let i = 0; i < n; i++) { const a = dir + (Math.random() - 0.5) * spread, sp = 160 + Math.random() * 360; fx.push({ k: "s", x, y, vx: Math.cos(a) * sp, vy: Math.sin(a) * sp, t: 0, life: 0.35 + Math.random() * 0.4, color }); } };
    const ring = (x, y, color, r0, r1, life, w) => fx.push({ k: "r", x, y, color, r0, r1, t: 0, life, w });
    const tag = (x, y, text) => fx.push({ k: "t", x, y, text, t: 0, life: 0.9 });
    const served = (p) => { ring(XT, cy, GREEN, RN, RN + 24, 0.45, 4); kick(app, "cfv-bump"); if (pGood) tally(pGood, ++nGood); };

    function spawn() {
      const bad = Math.random() < (v === "shield" ? 0.3 : 0.32);
      if (v === "shield") {
        const a = (Math.random() * 2 - 1) * 230, dy = a * 0.28, ex = XM - Math.sqrt(SR * SR - dy * dy);
        parts.push({ m: "in", bad, u: 0, dur: 0.95 + Math.random() * 0.35, h: [], c: [[X0, cy], [X0 + 260, cy + a], [ex - 300, cy + a * 0.7], [ex, cy + dy]] });
        next = 0.11 + Math.random() * 0.2;
      } else {
        parts.push({ m: "in", bad, x: X0, y: cy, v: 760, h: [] });
        next = 0.34 + Math.random() * 0.2;
      }
    }

    // the simulation runs in fixed steps of at most 1/60 s so it keeps real time on slow frames
    function update(dt) {
      t += dt;
      if (t > 1.1) { next -= dt; if (next <= 0) spawn(); }
      parts = parts.filter((p) => {
        if (p.m === "in" && v === "shield") {
          p.u += dt / p.dur;
          [p.x, p.y] = bz(p.c, Math.min(1, p.u));
          if (p.u >= 1) {
            if (p.bad) {
              const nx = (p.x - XM) / SR, ny = (p.y - cy) / SR, c = p.c, vx = 3 * (c[3][0] - c[2][0]) / p.dur, vy = 3 * (c[3][1] - c[2][1]) / p.dur, d = vx * nx + vy * ny, k = 0.3 + Math.random() * 0.15;
              p.vx = (vx - 2 * d * nx) * k; p.vy = (vy - 2 * d * ny) * k - 120; p.m = "bounce"; p.life = 0;
              fx.push({ k: "hit", a: Math.atan2(ny, nx), t: 0, life: 0.6 });
              sparks(p.x, p.y, RED, 12, Math.atan2(ny, nx), 1.6);
              if (t - tagAt > 0.4) { tag(p.x - 54, p.y - 30, "403"); tagAt = t; }
            } else { p.m = "thru"; p.k = 0; p.x0 = p.x; p.y0 = p.y; }
          }
        } else if (p.m === "in") {
          p.x += p.v * dt;
          if (p.x >= XM - RN - 8) { p.m = "dock"; p.k = 0; p.x0 = p.x; }
        } else if (p.m === "dock") {
          p.k += dt / 0.16; p.x = p.x0 + (XM - p.x0) * easeOut(p.k);
          if (p.k >= 1) { p.m = "scan"; p.w = 0; }
        } else if (p.m === "scan") {
          p.w += dt;
          if (p.w >= 0.26) {
            fx.push({ k: "flash", color: p.bad ? RED : GREEN, t: 0, life: 0.45 });
            if (p.bad) { const side = Math.random() < 0.5 ? -1 : 1; p.m = "eject"; p.u = 0; p.h = []; p.c = [[XM, cy - RN + 24], [XM + side * 170, cy - RN - 90], [XM + side * 90, PILL - 10], [XM, PILL]]; kick(mid, "cfv-shake"); }
            else { p.m = "out"; p.v = 420; p.h = []; p.x = XM + RN - 30; }
          }
        } else if (p.m === "eject") {
          p.u += dt / 0.5; [p.x, p.y] = bz(p.c, easeOut(p.u));
          if (p.u >= 1) { tally(pBad, ++nBad); sparks(XM, PILL, RED, 14, -Math.PI / 2, 3.2); return false; }
        } else if (p.m === "thru") {
          p.k += dt / 0.22; const q = easeOut(p.k); p.x = p.x0 + (XM - p.x0) * q; p.y = p.y0 + (cy - p.y0) * q;
          if (p.k >= 1) { p.m = "out"; p.v = 420; p.h = []; p.y = cy; }
        } else if (p.m === "out") {
          p.v = Math.min(1150, p.v + 2200 * dt); p.x += p.v * dt;
          if (p.x >= XT - RN + 4) { served(p); return false; }
        } else if (p.m === "bounce") {
          p.life += dt; p.vy += 1700 * dt; p.x += p.vx * dt; p.y += p.vy * dt;
          if (p.life > 1.1) return false;
        }
        p.h.push([p.x, p.y]); if (p.h.length > 10) p.h.shift();
        return true;
      });
      fx = fx.filter((f) => {
        f.t += dt;
        if (f.k === "s") { f.x += f.vx * dt; f.y += f.vy * dt; const d = Math.pow(0.015, dt); f.vx *= d; f.vy *= d; }
        return f.t < f.life;
      });
    }

    function comet(p) {
      const col = p.bad ? RED : GREEN, r = p.bad ? 11 : 8, h = p.h, n = h.length;
      const fade = p.m === "bounce" ? 1 - clamp((p.life - 0.5) / 0.6) : 1;
      ctx.lineCap = "round"; ctx.strokeStyle = col;
      for (let i = 1; i < n; i++) {
        ctx.globalAlpha = (i / n) * 0.85 * fade; ctx.lineWidth = r * 1.5 * (i / n);
        ctx.beginPath(); ctx.moveTo(h[i - 1][0], h[i - 1][1]); ctx.lineTo(h[i][0], h[i][1]); ctx.stroke();
      }
      ctx.globalAlpha = fade; ctx.fillStyle = col;
      ctx.beginPath(); ctx.arc(p.x, p.y, r, 0, 6.3); ctx.fill();
      ctx.globalAlpha = 1;
    }

    function draw() {
      ctx.clearRect(0, 0, W, H);
      // the line draws itself left to right, then Cloudflare's halo breathes
      const lp = easeOut((t - 0.3) / 1.0);
      if (lp > 0) {
        ctx.save(); ctx.setLineDash([10, 14]); ctx.lineDashOffset = -t * 40; ctx.strokeStyle = "#c8ccd3"; ctx.lineWidth = 3;
        ctx.beginPath(); ctx.moveTo(X0 + RN, cy); ctx.lineTo(X0 + RN + (XT - RN - X0 - RN) * lp, cy); ctx.stroke(); ctx.restore();
      }
      const hal = easeOut((t - 0.8) / 0.6);
      if (hal > 0) {
        const g = ctx.createRadialGradient(XM, cy, RN, XM, cy, RN + 70);
        g.addColorStop(0, `rgba(243,128,32,${(0.16 + 0.08 * Math.sin(t * 2.4)) * hal})`); g.addColorStop(1, "rgba(243,128,32,0)");
        ctx.fillStyle = g; ctx.beginPath(); ctx.arc(XM, cy, RN + 70, 0, 6.3); ctx.fill();
      }
      if (v === "shield") {
        const half = 0.88 * easeOut((t - 0.75) / 0.7);
        if (half > 0) {
          ctx.lineCap = "round";
          ctx.strokeStyle = "rgba(243,128,32,0.13)"; ctx.lineWidth = 16;
          ctx.beginPath(); ctx.arc(XM, cy, SR, Math.PI - half, Math.PI + half); ctx.stroke();
          ctx.strokeStyle = "rgba(243,128,32,0.7)"; ctx.lineWidth = 2.5;
          ctx.beginPath(); ctx.arc(XM, cy, SR, Math.PI - half, Math.PI + half); ctx.stroke();
        }
      } else {
        const rp = easeOut((t - 0.9) / 0.5), RR = RN + 18;
        if (rp > 0) {
          ctx.strokeStyle = `rgba(11,11,12,${0.08 * rp})`; ctx.lineWidth = 2;
          ctx.beginPath(); ctx.arc(XM, cy, RR, 0, 6.3); ctx.stroke();
        }
        if (parts.some((p) => p.m === "scan" || p.m === "dock")) {
          const a = t * 11; ctx.strokeStyle = ORANGE; ctx.lineWidth = 5; ctx.lineCap = "round";
          ctx.beginPath(); ctx.arc(XM, cy, RR, a, a + 1.1); ctx.stroke();
          ctx.beginPath(); ctx.arc(XM, cy, RR, a + Math.PI, a + Math.PI + 1.1); ctx.stroke();
        }
      }
      parts.forEach(comet);
      fx.forEach((f) => {
        const q = f.t / f.life;
        if (f.k === "s") {
          ctx.globalAlpha = 1 - q; ctx.fillStyle = f.color;
          ctx.beginPath(); ctx.arc(f.x, f.y, 4.5 * (1 - q * 0.6), 0, 6.3); ctx.fill();
        } else if (f.k === "r") {
          ctx.globalAlpha = (1 - q) * 0.9; ctx.strokeStyle = f.color; ctx.lineWidth = f.w;
          ctx.beginPath(); ctx.arc(f.x, f.y, f.r0 + (f.r1 - f.r0) * easeOut(q), 0, 6.3); ctx.stroke();
        } else if (f.k === "hit") {
          // the shield lights up where it was hit, and a ripple runs outwards from there
          const w = 0.34 * (1 - q * 0.4);
          ctx.lineCap = "round"; ctx.strokeStyle = ORANGE;
          ctx.globalAlpha = 1 - q; ctx.lineWidth = 7;
          ctx.beginPath(); ctx.arc(XM, cy, SR, f.a - w, f.a + w); ctx.stroke();
          ctx.globalAlpha = (1 - q) * 0.55; ctx.lineWidth = 3;
          ctx.beginPath(); ctx.arc(XM, cy, SR + 8 + easeOut(q) * 46, f.a - 0.42, f.a + 0.42); ctx.stroke();
        } else if (f.k === "flash") {
          ctx.globalAlpha = 1 - q; ctx.strokeStyle = f.color; ctx.lineWidth = 6 * (1 - q) + 2;
          ctx.beginPath(); ctx.arc(XM, cy, RN + 18 + easeOut(q) * 30, 0, 6.3); ctx.stroke();
        } else {
          const yy = f.y - q * 34;
          ctx.globalAlpha = q < 0.15 ? q / 0.15 : q > 0.65 ? (1 - q) / 0.35 : 1;
          ctx.font = '700 22px "JetBrains", monospace'; ctx.textAlign = "center"; ctx.textBaseline = "middle";
          const w = ctx.measureText(f.text).width + 30;
          ctx.fillStyle = RED; ctx.beginPath();
          if (ctx.roundRect) ctx.roundRect(f.x - w / 2, yy - 22, w, 44, 11); else ctx.rect(f.x - w / 2, yy - 22, w, 44);
          ctx.fill(); ctx.fillStyle = "#fff"; ctx.fillText(f.text, f.x, yy + 1);
        }
        ctx.globalAlpha = 1;
      });
    }

    function frame(now) {
      let acc = Math.min(0.5, (now - last) / 1000);
      last = now;
      while (acc > 0) { const dt = Math.min(1 / 60, acc); update(dt); acc -= dt; }
      draw();
      raf = requestAnimationFrame(frame);
    }
    raf = requestAnimationFrame(frame);
    return () => { cancelAnimationFrame(raf); ctx.clearRect(0, 0, W, H); };
  }

  // start when the deck shows the slide, stop when it leaves
  let stop = null;
  const sync = () => {
    const on = s.classList.contains("active");
    if (on && !stop) stop = run();
    else if (!on && stop) { stop(); stop = null; }
  };
  new MutationObserver(sync).observe(s, { attributes: true, attributeFilter: ["class"] });
})();
