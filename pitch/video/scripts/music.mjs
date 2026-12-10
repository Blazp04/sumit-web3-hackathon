// Music for the pitch video, generated with Google Lyria 3 through OpenRouter (same route as the SkyGuard launch).
//   node scripts/music.mjs [pieceId …] [--cut=launch]      prompts in src/music.json → public/music/<id>.mp3
// A 30 s clip costs about $0.04, a full song about $0.08. Pieces are committed, so renders never call the API.
import fs from 'node:fs'
import path from 'node:path'

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..')
// --cut=<name> works on another film: src/<name>/music.json → public/<name>/music
const cut = (process.argv.find((a) => a.startsWith('--cut=')) ?? '').slice(6)
const defs = JSON.parse(fs.readFileSync(path.join(root, cut ? `src/${cut}/music.json` : 'src/music.json'), 'utf8'))
const outDir = path.join(root, cut ? `public/${cut}/music` : 'public/music')
fs.mkdirSync(outDir, { recursive: true })
const env = (k) => {
  if (process.env[k]) return process.env[k]
  const f = path.join(root, '.env')
  if (fs.existsSync(f)) { const m = fs.readFileSync(f, 'utf8').match(new RegExp(`^${k}=(.+)$`, 'm')); if (m && m[1].trim()) return m[1].trim() }
  return null
}
const key = env('OPENROUTER_API_KEY')
if (!key) { console.error('Set OPENROUTER_API_KEY (environment or pitch/video/.env).'); process.exit(1) }
const named = process.argv.slice(2).filter((a) => !a.startsWith('--'))
const ids = named.length ? named : Object.keys(defs).filter((id) => !id.startsWith('_') && !fs.existsSync(path.join(outDir, `${id}.mp3`)))

const generate = async (id) => {
  const { model, prompt } = defs[id]
  const res = await fetch('https://openrouter.ai/api/v1/chat/completions', {
    method: 'POST',
    headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
    body: JSON.stringify({ model, stream: true, modalities: ['text', 'audio'], messages: [{ role: 'user', content: prompt }] }),
  })
  if (!res.ok) throw new Error(`${id}: ${res.status} ${(await res.text()).slice(0, 300)}`)
  // audio output only comes as a stream of server-sent events
  const text = await res.text()
  let audio = '', cost = 0
  for (const line of text.split('\n')) {
    if (!line.startsWith('data:') || line.includes('[DONE]')) continue
    let d
    try { d = JSON.parse(line.slice(5)) } catch { continue }
    if (d.error) throw new Error(`${id}: ${JSON.stringify(d.error).slice(0, 300)}`)
    for (const c of d.choices ?? []) if (c.delta?.audio?.data) audio += c.delta.audio.data
    if (d.usage?.cost) cost = d.usage.cost
  }
  return { audio, cost, model }
}

await Promise.all(ids.map(async (id) => {
  // the preview models sometimes finish without audio; one retry is usually enough
  let r = await generate(id)
  if (!r.audio) { console.warn(`${id}: no audio, retrying once`); r = await generate(id) }
  if (!r.audio) throw new Error(`${id}: no audio in response`)
  fs.writeFileSync(path.join(outDir, `${id}.mp3`), Buffer.from(r.audio, 'base64'))
  console.log(`${id}: ${r.model} · $${r.cost}`)
}))
