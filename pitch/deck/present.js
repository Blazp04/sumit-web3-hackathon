/* Presentation helpers shared by the decks.
   The decks already handle F (fullscreen), arrows, click, wheel and right-click.
   This adds what a phone, a tablet or someone who doesn't know the shortcuts needs:
   a fullscreen button (bottom right, hides while the mouse rests and once fullscreen)
   and swipe left / right to go forward / back. */
(() => {
  const d = document, root = d.documentElement;
  const isFs = () => d.fullscreenElement || d.webkitFullscreenElement;
  const toggle = () => {
    const p = isFs()
      ? (d.exitFullscreen || d.webkitExitFullscreen).call(d)
      : (root.requestFullscreen || root.webkitRequestFullscreen).call(root);
    if (p && p.catch) p.catch(() => {});
  };
  // Swipes become the same arrow keys the deck already listens for.
  const key = (k) => d.dispatchEvent(new KeyboardEvent("keydown", { key: k, bubbles: true, cancelable: true }));

  root.style.touchAction = "manipulation";   // no double-tap zoom, no tap delay

  if (d.fullscreenEnabled || d.webkitFullscreenEnabled) {
    const css = d.createElement("style");
    css.textContent = `
#fs-btn { position: fixed; right: 18px; bottom: 18px; z-index: 70; width: 48px; height: 48px; border-radius: 12px;
  display: grid; place-items: center; padding: 0; cursor: pointer; color: #fff;
  background: rgb(11 11 12 / 0.72); border: 1px solid rgb(255 255 255 / 0.18);
  -webkit-backdrop-filter: blur(6px); backdrop-filter: blur(6px); transition: opacity 0.3s; }
#fs-btn:hover { background: rgb(11 11 12 / 0.9); }
#fs-btn svg { width: 22px; height: 22px; }
body.idle #fs-btn, html.is-fs #fs-btn { opacity: 0; pointer-events: none; }`;
    d.head.appendChild(css);

    const btn = d.createElement("button");
    btn.id = "fs-btn";
    btn.type = "button";
    btn.tabIndex = -1;
    btn.title = "Fullscreen (F)";
    btn.setAttribute("aria-label", "Fullscreen");
    btn.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/></svg>';
    btn.addEventListener("mousedown", (e) => e.preventDefault());   // keep focus off it, so Space / Enter still advance
    btn.addEventListener("click", (e) => { e.stopPropagation(); toggle(); });   // don't let the deck treat it as "next"
    btn.addEventListener("contextmenu", (e) => e.stopPropagation());
    d.body.appendChild(btn);

    const sync = () => root.classList.toggle("is-fs", !!isFs());
    d.addEventListener("fullscreenchange", sync);
    d.addEventListener("webkitfullscreenchange", sync);
  }

  let x0 = null, y0 = 0;
  d.addEventListener("touchstart", (e) => {
    if (e.touches.length !== 1) { x0 = null; return; }
    x0 = e.touches[0].clientX; y0 = e.touches[0].clientY;
  }, { passive: true });
  d.addEventListener("touchend", (e) => {
    if (x0 === null) return;
    const t = e.changedTouches[0], dx = t.clientX - x0, dy = t.clientY - y0;
    x0 = null;
    if (Math.abs(dx) > 50 && Math.abs(dx) > Math.abs(dy) * 1.5) key(dx < 0 ? "ArrowRight" : "ArrowLeft");
  }, { passive: true });
})();
