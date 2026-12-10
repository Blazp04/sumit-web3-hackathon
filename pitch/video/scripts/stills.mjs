// Contact sheet of stills for visual checks.
//   node scripts/stills.mjs <compositionId> <sec,sec,…> [--scale=0.5] [--name=sheet] [--entry=src/launch/index.ts]
// Renders each time (in seconds) once, then tiles them 3 across into out/stills/<name>.png.
import path from 'node:path'
import fs from 'node:fs'
import { spawnSync } from 'node:child_process'
import { bundle } from '@remotion/bundler'
import { renderStill, selectComposition } from '@remotion/renderer'

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..')
const outDir = path.join(root, 'out/stills')
fs.mkdirSync(outDir, { recursive: true })
const [id, list] = process.argv.slice(2).filter((a) => !a.startsWith('--'))
const opt = Object.fromEntries(process.argv.slice(2).filter((a) => a.startsWith('--')).map((a) => a.slice(2).split('=')))
const scale = Number(opt.scale ?? 0.5)
const name = opt.name ?? 'sheet'

const serveUrl = await bundle({ entryPoint: path.join(root, opt.entry ?? 'src/index.ts') })
const composition = await selectComposition({ serveUrl, id })
const files = []
for (const s of list.split(',').map(Number)) {
  const frame = Math.min(composition.durationInFrames - 1, Math.round(s * composition.fps))
  const output = path.join(outDir, `${id}-${frame}.png`)
  await renderStill({ composition, serveUrl, output, frame, scale, browserExecutable: process.env.REMOTION_BROWSER })
  files.push({ output, s })
}
const cols = Math.min(3, files.length)
const rows = Math.ceil(files.length / cols)
const args = ['-hide_banner', '-loglevel', 'error', '-y']
files.forEach((f) => args.push('-i', f.output))
// (this ffmpeg build has no drawtext: frames are tiled in the order given, left to right)
const pads = files.map((f, i) => `[${i}:v]format=rgb24,pad=iw+6:ih+6:3:3:color=gray[v${i}]`)
const blank = cols * rows - files.length
const filter = [...pads, ...(blank ? [`color=c=gray:s=${Math.round(1920 * scale) + 6}x${Math.round(1080 * scale) + 6}:d=1,format=rgb24,split=${blank}${Array.from({ length: blank }, (_, k) => `[b${k}]`).join('')}`] : []), `${files.map((_, i) => `[v${i}]`).join('')}${Array.from({ length: blank }, (_, k) => `[b${k}]`).join('')}xstack=inputs=${cols * rows}:layout=${Array.from({ length: cols * rows }, (_, i) => `${(i % cols) ? Array.from({ length: i % cols }, () => 'w0').join('+') : '0'}_${Math.floor(i / cols) ? Array.from({ length: Math.floor(i / cols) }, () => 'h0').join('+') : '0'}`).join('|')}[out]`].join(';')
const sheet = path.join(outDir, `${name}.png`)
const r = spawnSync('ffmpeg', [...args, '-filter_complex', filter, '-map', '[out]', '-frames:v', '1', sheet], { encoding: 'utf8' })
if (r.status) { console.error(r.stderr); process.exit(1) }
console.log(sheet)
