// Screen recordings of the real BreachZero web app for the pitch video, one clip per segment.
// Needs the app running:  ../../../.venv/bin/breachzero serve --port 8787   (serves the built web app)
//   node rec/record.mjs [segment …]   → public/app/<segment>.mp4 + src/app-marks.json
// Segments: splash, overview, newaudit, run, monitor. Recorded at 1600 × 900 css px, 1.5× density,
// so the edit can zoom into a part of the screen and stay sharp.
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { launch } from './cdp.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const APP = process.env.APP_URL ?? 'http://127.0.0.1:8787'
// The clips show the demo (sample contracts, the scripted run, the drill): every page opens in Demo mode.
const at = (path) => APP + path + (path.includes('?') ? '&' : '?') + 'demo=on'
const RUN_ID = process.env.RUN_ID ?? '20261123-165807-decdb8'
const DRILL_ID = process.env.DRILL_ID ?? 'monitor-drill-20261123-182106'
const OUT = join(here, '../public/app')
const MARKS = join(here, '../src/app-marks.json')
const SCALE = 1.5
const W = 1600, H = 900
mkdirSync(OUT, { recursive: true })

const wanted = process.argv.slice(2)
const all = ['splash', 'overview', 'newaudit', 'run', 'monitor']
const segments = wanted.length ? wanted : all
const marksAll = existsSync(MARKS) ? JSON.parse(readFileSync(MARKS, 'utf8')) : {}

async function record(name, prepare, act) {
  const TMP = join(here, `../out/rec-${name}`)
  rmSync(TMP, { recursive: true, force: true })
  mkdirSync(TMP, { recursive: true })
  const skipIntro = name === 'splash' ? '' : `try { sessionStorage.setItem('bz-intro-seen', '1') } catch {}`
  const b = await launch({ width: W, height: H, scale: SCALE, today: new Date().toISOString(), init: skipIntro })
  await prepare(b)
  const frames = []
  let now = 0
  b.on('Page.screencastFrame', (p) => {
    const file = join(TMP, `f${String(frames.length).padStart(5, '0')}.jpg`)
    writeFileSync(file, Buffer.from(p.data, 'base64'))
    frames.push({ file, t: p.metadata.timestamp })
    now = p.metadata.timestamp
    b.send('Page.screencastFrameAck', { sessionId: p.sessionId }).catch(() => {})
  })
  const marks = {}, rects = {}
  const ctx = {
    b,
    mark: (k) => { marks[k] = now },
    /** Remember an element's box (css px from find()) as video px {x, y, w, h} of its top-left corner. */
    rect: (k, r, pad = 0) => { if (r) rects[k] = { x: Math.round((r.x - r.w / 2 - pad) * SCALE), y: Math.round((r.y - r.h / 2 - pad) * SCALE), w: Math.round((r.w + 2 * pad) * SCALE), h: Math.round((r.h + 2 * pad) * SCALE) } },
  }
  await b.send('Page.startScreencast', { format: 'jpeg', quality: 92, maxWidth: W * SCALE, maxHeight: H * SCALE, everyNthFrame: 1 })
  await b.sleep(500)
  ctx.mark('start')
  await act(ctx)
  ctx.mark('end')
  await b.send('Page.stopScreencast')
  await b.close()

  const t0 = frames[0].t
  const list = []
  frames.forEach((f, i) => {
    const next = i + 1 < frames.length ? frames[i + 1].t : f.t + 1 / 30
    list.push(`file '${f.file}'`, `duration ${Math.max(0.001, next - f.t).toFixed(4)}`)
  })
  list.push(`file '${frames.at(-1).file}'`)
  writeFileSync(join(TMP, 'list.txt'), list.join('\n') + '\n')
  const mp4 = join(OUT, `${name}.mp4`)
  const r = spawnSync('ffmpeg', ['-v', 'error', '-y', '-f', 'concat', '-safe', '0', '-i', join(TMP, 'list.txt'),
    '-vf', `fps=30,scale=${W * SCALE}:${H * SCALE}:flags=lanczos,format=yuv420p`, '-c:v', 'libx264', '-preset', 'medium', '-crf', '16', '-g', '15', '-an', mp4], { stdio: 'inherit' })
  if (r.status) throw new Error('ffmpeg failed')
  const dur = Number(spawnSync('ffprobe', ['-v', 'error', '-show_entries', 'format=duration', '-of', 'csv=p=0', mp4]).stdout.toString().trim())
  marksAll[name] = {
    duration: +dur.toFixed(3), width: W * SCALE, height: H * SCALE,
    marks: Object.fromEntries(Object.entries(marks).map(([k, t]) => [k, +(t - t0).toFixed(3)])),
    rects,
  }
  writeFileSync(MARKS, JSON.stringify(marksAll, null, 1) + '\n')
  rmSync(TMP, { recursive: true, force: true })
  console.log(`${name}: ${mp4} (${dur.toFixed(1)} s, ${frames.length} frames)`)
}

const has = (txt) => `document.body.innerText.includes(${JSON.stringify(txt)})`

for (const seg of segments) {
  if (seg === 'splash') {
    // The real start-up splash, for reference (the edit rebuilds it frame-accurately in Remotion).
    await record('splash', async (b) => { await b.goto('about:blank') }, async ({ b }) => {
      await b.goto(at('/?intro'))
      await b.sleep(4600)
    })
  }

  if (seg === 'overview') {
    await record('overview', async (b) => {
      await b.goto(at('/'))
      await b.until(has('Contracts'), 20000)
      await b.sleep(1500)
      await b.move(1180, 640, 10)
    }, async ({ b, mark, rect }) => {
      rect('headline', await b.find('h1'), 12)
      rect('criteria', await b.find('div', 'Criteria met'), 0)
      await b.sleep(900)
      mark('hover')
      await b.move(1290, 330, 1400)
      await b.sleep(700)
      await b.move(700, 640, 1500)
      await b.sleep(900)
    })
  }

  if (seg === 'newaudit') {
    await record('newaudit', async (b) => {
      await b.goto(at('/audits/new'))
      await b.until(has('Deliberately vulnerable demo contract'), 20000)
      await b.sleep(800)
      await b.move(900, 700, 10)
    }, async ({ b, mark, rect }) => {
      await b.sleep(500)
      mark('pick')
      await b.clickOn('button, label, [role=radio], div', 'ETH vault with a withdrawal fee', { ms: 800 })
      await b.sleep(700)
      mark('who')
      await b.clickOn('button, label, [role=radio], div', 'Agent steps written in advance', { ms: 800 })
      await b.sleep(700)
      const start = await b.find('button', 'Start audit')
      rect('start', start, 10)
      mark('start')
      await b.move(start.x, start.y, 900)
      await b.sleep(1300)
    })
  }

  if (seg === 'run') {
    await record('run', async (b) => {
      await b.goto(at(`/audits/${RUN_ID}`))
      await b.until(`[...document.querySelectorAll('button')].some((e) => e.textContent.includes('Replay'))`, 20000)
      await b.sleep(1200)
      await b.move(1100, 160, 10)
    }, async ({ b, mark, rect }) => {
      await b.sleep(400)
      mark('replay')
      await b.clickOn('button', 'Replay', { ms: 700 })
      await b.move(800, 860, 900)
      await b.sleep(1500)
      rect('stage', await b.find('section, div', 'SANDBOX'), 0)
      // follow the replay until it settles on the final state
      await b.until(`!document.body.innerText.includes('Replaying')`, 180000)
      mark('done')
      await b.sleep(1800)
      rect('verdict', await b.find('div', 'Acceptance criteria met'), 4)
      rect('findings', await b.find('aside, section, div', 'Findings'), 0)
      mark('changes')
      await b.clickOn('button, a', 'Changes', { ms: 800 })
      await b.sleep(2600)
      await b.wheel(800, 600, 3, 300, 350)
      await b.sleep(1200)
      mark('report')
      await b.clickOn('button, a', 'Report', { ms: 800 })
      await b.sleep(3200)
    })
  }

  if (seg === 'monitor') {
    await record('monitor', async (b) => {
      await b.goto(at(`/monitoring/${DRILL_ID}`))
      await b.until(`[...document.querySelectorAll('button')].some((e) => e.textContent.includes('Replay'))`, 20000)
      await b.sleep(1200)
      await b.move(1000, 200, 10)
    }, async ({ b, mark }) => {
      await b.sleep(400)
      mark('replay')
      await b.clickOn('button', 'Replay', { ms: 700 })
      await b.move(1200, 700, 900)
      await b.sleep(1500)
      // the replay is over when its "Skip to the end" button goes away
      await b.until(`![...document.querySelectorAll('button')].some((e) => /skip to the end/i.test(e.textContent))`, 240000)
      mark('done')
      await b.sleep(1500)
      mark('detail')
      await b.clickOn('li, button, a, div[role=button]', 'Correlated sequence', { ms: 800 }).catch(() => {})
      await b.sleep(2500)
    })
  }
}
