# BreachZero pitch film

This is a 3:00 motion video of the BreachZero pitch, in English, 1920 × 1080 at 30 fps. It is built with [Remotion](https://www.remotion.dev/), with the same pipeline as the SkyGuard promo videos: three ElevenLabs v4 voices, Lyria music at the song's beat, ElevenLabs sound effects, and one mixer.

**Output:** `out/breachzero-pitch.mp4`, with English captions in `out/breachzero-pitch.en.srt`.

## Style

The film takes the SkyGuard editorial look and dresses it in the BreachZero app's own palette.

**Paper scenes**
- The background is the app's grey paper (`#eceef0`), with white tiles and hairline borders and no shadows.
- Text is ink (`#0b0b0c`). There is one loud lime (`#c4f829`), used as a marker behind the key word in each line.
- Red appears only for an attack.

**Dark beats**
- The two dark beats are "you can't patch it" with the AI attackers, and "the real war begins".
- They use the black of the app's splash, with its dot grid.

**The drop**
- On "BreachZero" the whole frame floods lime, with the black mark and wordmark.

**Type**
- Headlines are tight, heavy Bricolage Grotesque.
- Labels are mono, with a small lime square in front ("■ 02 · ATTACK").
- Every word rises on the frame it is spoken.

**Opening**
- The film starts with the app's start-up splash, rebuilt frame for frame from the app's own SVG and CSS keyframes.
- The B rises and a laser cuts the Z. Then the laser sweeps the screen along the Z's diagonal and the halves slide apart.

**Transitions**
- The same diagonal laser cut is the transition between the major acts.
- The lime sheet lifts off the drop. The business scenes are joined by whip pans.

**Demo**
- The demo is the real app, recorded headless with a visible cursor (`rec/record.mjs`): New audit, the audit's Replay (tools attacking, findings confirmed, fixed, re-verified), the diff, the 8/8 verdict, and the monitoring Replay.
- It plays in a hairline window, with a camera that moves to whatever is being said.

## Pipeline

```bash
npm install
```

```bash
node scripts/tts.mjs
```
Generates the voice lines (`src/script.json`) through OpenRouter.

```bash
node scripts/music.mjs
```
Generates the three Lyria pieces (`src/music.json`) through OpenRouter.

```bash
node scripts/layout.mjs
```
Lays everything out in time and writes `src/timeline.json` and `src/voice.json`.

```bash
node scripts/mix.mjs
```
Mixes voice, music and effects into `public/mix.wav` and writes the captions.

```bash
npx remotion render src/pitch/index.ts BreachZeroPitch out/breachzero-pitch.mp4
```
Renders the film. `npm run render` runs the layout, the mix and the render in one go. `npm run studio` opens a live preview.

**Keys**
- `OPENROUTER_API_KEY` is read from `.env`, which git ignores.
- The voices and music are generated once and committed, so mixing and rendering spend no credits.

**Voices**
- The model is ElevenLabs `eleven_v4`, through OpenRouter's ElevenLabs endpoint. The same library voices are used as in the SkyGuard pitch-en:
  - **Adrian** leads.
  - **Daria** explains.
  - **Derek** gives the short asides ("Okay. So you patch it…", "And the audit?", "We close the loop.").
- The endpoint returns audio only. `tts.mjs` rebuilds the word timing from the pauses ffmpeg finds, matched to the punctuation.
- The clips play at ×1.1 (`voiceTempo`) so the film fits in 3:00.
- Names were checked by transcribing the clips with Gemini through OpenRouter. "Vujica" is spelled "Vooyeetsa" for the voice.
- Two lines are generated but left out of the film (`report` and `team`), because the picture already shows them.

**Music**
- Three Lyria 3 pieces:
  - `a_open` plays under the splash and the opening.
  - `b_tension` plays under the dark beat. It cuts dead, leaving a second of silence before the drop.
  - `c_main` starts on its own opening hit, on the word "BreachZero".
- `scripts/beats.mjs` measured `c_main` at 123.05 BPM, with its opening hit at 1.997 s and its final chord on bar 84.
- `layout.mjs` makes two cuts on beat lines, both keeping the bar phase:
  - Under "the real war begins" the music jumps into the song's dark middle section.
  - From the market on, it runs so that its final chord lands on the closing "BreachZero."
- Every section starts on a beat.

**Sound effects**
- These are ElevenLabs sound effects, shared with the SkyGuard videos: whoosh, impact, sub drop, riser, reverse, shimmer, scan, notify, click, pop, tick and tapestop.
- `layout.mjs` places them on words and cuts. Examples: the laser and split in the splash, the drop, a pop for each finding, ticks on the monitor's detectors, a hit on "brake".

**Recording the app again**
- Run `.venv/bin/breachzero serve --port 8787` from `spi_hackathon/`.
- Then run `node rec/record.mjs [splash|overview|newaudit|run|monitor]`. It writes `public/app/*.mp4` and `src/app-marks.json`.

## Launch film

`BreachZeroLaunch` is a 2:30 launch video in English, 1920 × 1080 at 30 fps, made from the 2-minute pitch scenario and the animations of `pitch/deck/pitch-2min.html`. Code: `src/launch/`.

**Output:** `out/launch/breachzero-launch.mp4`, with English captions in `out/launch/breachzero-launch.en.srt`.

**Story**

| Time | Part | Scene |
|---|---|---|
| 0:00–0:16 | The deck's twelve-second clock (one Ethereum block): the digits roll on strips, one step of the flash-loan attack at a time, the track fills; on +00:12 the jackpot: "Stolen." pumps, $4.75M (X100, Oct 24, 2026) counts up, confetti, coins and $ rain | `Cold.tsx` · `Clock` |
| 0:16–0:26 | Oct 1 – Nov 27, 2026: the deck's 37 exploits land on their days, "10,000+ ETH", then "€20M+", as spoken (the data sums to 13,637 ETH, about €27M) | `Cold.tsx` · `Stolen` |
| 0:26–0:37 | The attacker need not be human: a faint person across the left morphs into a red robot (`silhouette.ts`), then 207 of 405 (Anthropic) | `Cold.tsx` · `Agents` |
| 0:37–0:46 | Silence, the mark builds itself, and on "BreachZero" the frame floods lime | `Reveal.tsx` · `Drop` |
| 0:46–1:24 | The app's own run view, rebuilt from `web/src/run/Stage.tsx` (phase bar, sources, contract and acceptance ring, Open / Remediation / Resolved cards, activity strip): virtual chain, deploy, the fleet on the groove's drop, GLM-5.3 reading a log and stopping an attack, four findings, the fix, two re-attacks, 8/8 | `Lab.tsx`, `AppStage.tsx` |
| 1:24–1:30 | "Tested. Fixed. Deployed." on the beat, then the screen cracks on "What happens after you deploy?" | `Runtime.tsx` · `Turn` |
| 1:30–1:40 | The web has a shield (Cloudflare, FortiGate): attacks stop at it | `Runtime.tsx` · `Web` |
| 1:40–2:04 | On-chain nothing is in between, the money drains; "At least… we were." freezes time, the Guard lands on the second drop, checks every transaction and reverts the attack | `Runtime.tsx` · `Chain` |
| 2:04–2:10 | One line through deploy: test before, protect after | `Runtime.tsx` · `Keep` |
| 2:10–2:20 | Oliver Vujica and Blaž Perić, on the deck's person cards | `Close.tsx` · `Team` |
| 2:20–2:30 | "BreachZero." on the final chord, "Test before deployment. Protect at runtime." | `Close.tsx` · `End` |

**Voices.** The same three library voices as the SkyGuard pitch-en and the pitch film (ElevenLabs `eleven_v4` through OpenRouter): Adrian leads, Daria explains, Derek gives the turns. Lines are in `src/launch/script.json`, played at ×1.06. Every clip was transcribed by Gemini through OpenRouter to check the delivery; six lines were regenerated. `speechStart` on a line cuts a breath before it.

**Music.** Lyria 3 through OpenRouter, three pieces chosen from candidates (see `src/launch/music.json`). `scripts/launch-layout.mjs` lets the music decide the big moments: the cold-open cue's hits land on the clock's +00:04 and +00:12, the dark cue stops right after "autonomous AI agents", and the main cue starts on its opening hit on "BreachZero", drops its groove on "Fuzzing", has its silent bar on "But then comes the second problem" and its breakdown under the web. It is then cut on bar lines into its hush and the second half of its riser for "At least… we were.", its second section on the Guard, and its outro so the final chord lands on the closing "BreachZero.".

**Commands**

```bash
node scripts/tts.mjs --cut=launch [lineId …]
```

```bash
node scripts/music.mjs --cut=launch
```

```bash
npm run launch:render
```
Runs the layout and the mix, then renders. `npm run launch:studio` opens a live preview, and `node scripts/stills.mjs BreachZeroLaunch 12,48.2,90 --entry=src/launch/index.ts` renders a contact sheet of frames.

**Checks.** Every voice clip was transcribed by Gemini; the mix and two cuts of the film were reviewed by Gemini (listening and watching), and its notes on overlaps, small text, timing and the mix were fixed. The mix is −14 LUFS, −1.3 dBTP.

**Honesty notes.** The exploit timeline is the deck's data (37 exploits); the on-screen sums follow the narration ("more than ten thousand ether", "over twenty million euros") and are lower than the data's total. 207/405 is Anthropic's study, with its source on screen. The 1,240 ETH contract and the attack in the Guard scene are illustrations and say so. GLM-5.3 is described as the model that defended Hugging Face (read the logs, stopped the attack), as the team states; the log window is an illustration and says so. The app panel's tool results are a scripted run.

## Files

| Path | What |
|---|---|
| `src/script.json` | The 31 voice lines, voices, sections, display spellings |
| `src/music.json` | Lyria prompts |
| `src/timeline.json`, `src/voice.json` | Generated by `layout.mjs`: sections, voice offsets, music cuts, effects, word timing |
| `src/pitch/` | The film: `Pitch.tsx` (scenes and transitions), `Splash.tsx` (the app's splash and the laser cut), `kit.tsx` (editorial kit), `time.ts`, `scenes/` |
| `public/voice`, `public/music`, `public/sfx`, `public/app` | Voice clips, music, effects, app recordings |
| `src/short/`, `public/short/` | A separate vertical short made in another session. It has its own entry, `src/short/index.ts` |
| `src/launch/`, `public/launch/` | The launch film: own entry `src/launch/index.ts`, script, music prompts, timeline, scenes; voice clips, music and team photos |

## Honesty notes

- The demo contract (CommunityVault) is deliberately vulnerable. The audit shown is the app's Replay of a scripted-playbook run: the agent steps were written in advance, but every build, tool run and test check in it is real.
- The "$48,200,000 value locked" figure is labelled as an illustration.
- The pause is shown as authorization-gated, as it is in the product. Blocking individual addresses is not claimed.
- Market figures carry their source on screen.
