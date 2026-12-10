// Minimal Chrome DevTools Protocol driver for recording the real BreachZero app (headless Chrome that
// Remotion downloads). Adapted from the SkyGuard promo-video recorder. Real mouse and keyboard events, a drawn cursor, and screencast frames with timestamps.
import { spawn } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
export const CHROME = join(here, '../node_modules/.remotion/chrome-headless-shell/mac-arm64/chrome-headless-shell-mac-arm64/chrome-headless-shell')
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

// Runs in the page before any app code: freeze "today" (the mock data is built around it) and draw a cursor
// that follows the real mouse events, so the recording shows where the presenter clicks.
const PRELOAD = (iso) => `(() => {
  const shift = new Date(${JSON.stringify(iso)}).getTime() - Date.now()
  const RealDate = Date
  class FakeDate extends RealDate {
    constructor(...a) { if (a.length === 0) super(RealDate.now() + shift); else super(...a) }
    static now() { return RealDate.now() + shift }
  }
  FakeDate.UTC = RealDate.UTC; FakeDate.parse = RealDate.parse
  globalThis.Date = FakeDate
  const add = () => {
    if (document.getElementById('__cur')) return
    const c = document.createElement('div')
    c.id = '__cur'
    c.innerHTML = '<svg width="26" height="32" viewBox="0 0 20 24"><path d="M2 1.5 L2 19.2 L6.6 14.9 L9.6 21.6 L12.6 20.3 L9.7 13.8 L16 13.6 Z" fill="#0b0b0c" stroke="#fff" stroke-width="1.4" stroke-linejoin="round"/></svg>'
    c.style.cssText = 'position:fixed;left:-50px;top:-50px;z-index:2147483647;pointer-events:none;transform-origin:3px 2px;transition:transform .08s'
    const r = document.createElement('div')
    r.id = '__ring'
    r.style.cssText = 'position:fixed;left:-50px;top:-50px;width:34px;height:34px;margin:-17px 0 0 -17px;border-radius:50%;border:2.5px solid #9bd10f;z-index:2147483646;pointer-events:none;opacity:0'
    document.documentElement.append(r, c)
    addEventListener('mousemove', (e) => { c.style.left = e.clientX - 3 + 'px'; c.style.top = e.clientY - 2 + 'px' }, true)
    addEventListener('mousedown', (e) => {
      c.style.transform = 'scale(.85)'
      r.style.left = e.clientX + 'px'; r.style.top = e.clientY + 'px'
      r.animate([{ opacity: .9, transform: 'scale(.4)' }, { opacity: 0, transform: 'scale(1.4)' }], { duration: 450, easing: 'ease-out' })
    }, true)
    addEventListener('mouseup', () => { c.style.transform = '' }, true)
  }
  if (document.readyState === 'loading') addEventListener('DOMContentLoaded', add); else add()
})()`

export async function launch({ width = 1600, height = 900, scale = 1.2, port = 9333, today, init = '' } = {}) {
  const profile = mkdtempSync(join(tmpdir(), 'bz-rec-')) // fresh profile: no stored session or mock data
  const proc = spawn(CHROME, [`--user-data-dir=${profile}`, `--remote-debugging-port=${port}`, `--window-size=${width},${height}`, '--hide-scrollbars', '--no-first-run', '--disable-gpu-vsync', '--enable-webgl', '--use-angle=metal', '--ignore-gpu-blocklist', 'about:blank'], { stdio: 'ignore' })
  let targets
  for (let i = 0; i < 50; i++) {
    try { targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json(); if (targets.length) break } catch {}
    await sleep(200)
  }
  const page = targets.find((t) => t.type === 'page')
  const ws = new WebSocket(page.webSocketDebuggerUrl)
  await new Promise((r) => ws.addEventListener('open', r, { once: true }))
  let id = 0
  const pending = new Map()
  const listeners = new Map()
  ws.addEventListener('message', (m) => {
    const msg = JSON.parse(m.data)
    if (msg.id && pending.has(msg.id)) {
      const { res, rej } = pending.get(msg.id)
      pending.delete(msg.id)
      msg.error ? rej(new Error(`${msg.error.message}`)) : res(msg.result)
    } else if (msg.method) (listeners.get(msg.method) ?? []).forEach((f) => f(msg.params))
  })
  const send = (method, params = {}) => new Promise((res, rej) => { const i = ++id; pending.set(i, { res, rej }); ws.send(JSON.stringify({ id: i, method, params })) })
  const on = (method, f) => listeners.set(method, [...(listeners.get(method) ?? []), f])
  await send('Page.enable')
  await send('Runtime.enable')
  await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: scale, mobile: false })
  if (today) await send('Page.addScriptToEvaluateOnNewDocument', { source: PRELOAD(today) })
  if (init) await send('Page.addScriptToEvaluateOnNewDocument', { source: init })

  let mx = width / 2, my = height / 2
  const api = {
    send, on, width, height,
    async goto(url) { await send('Page.navigate', { url }); await sleep(300) },
    async eval(expr) {
      const r = await send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true })
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text)
      return r.result.value
    },
    /** Waits until `expr` is truthy in the page. */
    async until(expr, timeout = 15000) {
      const t0 = Date.now()
      while (Date.now() - t0 < timeout) { if (await api.eval(expr).catch(() => false)) return; await sleep(100) }
      throw new Error(`timeout waiting for ${expr}`)
    },
    /** Centre of the first element matching a CSS selector whose text includes `text`. */
    async find(sel, text) {
      return api.eval(`(() => {
        const els = [...document.querySelectorAll(${JSON.stringify(sel)})].filter((e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && ${text ? `e.textContent.replace(/\\s+/g,' ').includes(${JSON.stringify(text)})` : 'true'} })
        const e = els[0]; if (!e) return null
        e.scrollIntoView({ block: 'nearest' })
        const r = e.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2, w: r.width, h: r.height }
      })()`)
    },
    /** Glides the cursor to (x, y) in eased steps, like a hand on a mouse. */
    async move(x, y, ms = 650) {
      const steps = Math.max(8, Math.round(ms / 16)), x0 = mx, y0 = my
      for (let i = 1; i <= steps; i++) {
        const t = i / steps, e = t < 0.5 ? 4 * t * t * t : 1 - (-2 * t + 2) ** 3 / 2
        mx = x0 + (x - x0) * e; my = y0 + (y - y0) * e
        await send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: mx, y: my })
        await sleep(ms / steps)
      }
    },
    async click(x, y, { ms = 650, count = 1, pause = 120 } = {}) {
      await api.move(x, y, ms)
      await sleep(pause)
      for (let c = 1; c <= count; c++) {
        await send('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', clickCount: c })
        await sleep(70)
        await send('Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button: 'left', clickCount: c })
        if (c < count) await sleep(90)
      }
      await sleep(180)
    },
    async clickOn(sel, text, o) {
      const p = await api.find(sel, text)
      if (!p) throw new Error(`not found: ${sel} ${text ?? ''}`)
      await api.click(p.x, p.y, o)
      return p
    },
    async type(str, cps = 14) {
      for (const ch of str) {
        await send('Input.insertText', { text: ch })
        await sleep(1000 / cps + Math.random() * 40)
      }
    },
    /** Mouse-wheel zoom at the cursor's position, in `n` notches. */
    async wheel(x, y, n = 1, delta = -240, gap = 260) {
      await api.move(x, y, 500)
      for (let i = 0; i < n; i++) { await send('Input.dispatchMouseEvent', { type: 'mouseWheel', x, y, deltaX: 0, deltaY: delta }); await sleep(gap) }
    },
    async key(key, code = key, keyCode) {
      await send('Input.dispatchKeyEvent', { type: 'keyDown', key, code, windowsVirtualKeyCode: keyCode })
      await send('Input.dispatchKeyEvent', { type: 'keyUp', key, code, windowsVirtualKeyCode: keyCode })
    },
    async shot(file) {
      const { data } = await send('Page.captureScreenshot', { format: 'png' })
      const fs = await import('node:fs')
      fs.writeFileSync(file, Buffer.from(data, 'base64'))
    },
    sleep,
    async close() { try { ws.close() } catch {}; proc.kill('SIGKILL'); await sleep(300); try { rmSync(profile, { recursive: true, force: true }) } catch {} },
  }
  return api
}
