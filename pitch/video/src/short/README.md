# BreachZero short (vertical)

A 52-second vertical motion video (1080×1920, 30 fps) that explains what BreachZero does. It has no voiceover, only on-screen text and music, and comes in English and Croatian.

Every cut and text slam lands on a beat of the soundtrack. The soundtrack is "Hype" by alex-morgan from [Pixabay](https://pixabay.com/music/trap-hype-591324/), at 94 BPM. Whole bars of the track are laid out to fit the scenes, and synthesized whooshes, beeps, booms and a tape stop sit on top.

**Output:** `out/short/breachzero-short-en.mp4` and `out/short/breachzero-short-hr.mp4`

## Story, bar by bar

One bar lasts 2.55 s. The track moves in two-bar phrases: three hits ("pam pam paaam"), a gap, then a fill. The "track bar" column says which bar of the original track plays under each video bar.

| Video bar | Scene | Track bar |
|---|---|---|
| 0–3 | Smart contracts hold $284B · one bug, all gone · you can't patch it · attackers now use AI (207/405) | 0–3, the intro |
| 4 | So we attack first | 7, the fill into the first drop |
| 5 | BreachZero logo + one-line pitch | 8, the first drop |
| 6–11 | 01 Upload · 02 Attack · 03 Prove · 04 Fix · 05 Re-attack | 9–14 |
| 12–13 | The real app: 4 found, 4 proven, 4 fixed, 8/8 criteria | 15–16 |
| 14 | Deployed, the real war starts | 28, the breakdown |
| 15–16 | 06 Guard (alert, tape stop) · Paused | 36, then 37, the track's silent bar |
| 17–18 | Prove. Fix. Re-attack. Guard. · The last attack before production | 38–39 |
| 19 | Logo | 44, the track's last hit |

## Files

| Path | Contents |
|---|---|
| `index.ts`, `Root.tsx` | The short's own entry point, with two compositions: `BreachZeroShort` (EN) and `BreachZeroShortHR` (HR). |
| `Short.tsx` | Scene placement on the bar grid, the backdrop, the 01–06 progress bar, and the kick pulse, shake and flashes. |
| `scenes.tsx` | One component per scene. `b(beat)` gives the frame of a beat inside the scene. |
| `copy.ts` | All on-screen text in both languages. |
| `analyze_track.py` | Finds the track's tempo, first downbeat and hits, and writes `track-grid.json`. |
| `music.mjs` | Lays out the track's bars (`MAP`), adds the sound effects and the tape stop, and writes `public/short/music.wav` and `beats.json`. |
| `theme.tsx`, `fx.tsx` | Colours, fonts, the mark and icons (copied from the pitch video), plus the motion helpers. |
| `public/short/hype.mp3` | The music track as downloaded from Pixabay. |
| `public/short/run-result.mp4` | 7.6 s cut from the app recording `public/app/run.mp4` (16.3–23.9 s), sped up to fill two bars. |

## Commands

Run these from `pitch/video`. You only need the first one again if you change the track. It uses uv and installs nothing into the project.

```bash
uv run --no-project --with librosa --with numpy python -I src/short/analyze_track.py public/short/hype.mp3
```

```bash
node src/short/music.mjs
```

```bash
npx remotion render src/short/index.ts BreachZeroShort out/short/breachzero-short-en.mp4
```

```bash
npx remotion render src/short/index.ts BreachZeroShortHR out/short/breachzero-short-hr.mp4
```

```bash
npx remotion studio src/short/index.ts
```

To use different bars of the track, edit `MAP` in `music.mjs`. The scenes follow `beats.json`, so the tempo and the video length update on their own. A scene's content still has to suit its bar: hits for the slams, gaps for captions.

## Notes

- **Licence.** The track is used under the Pixabay Content License: free for commercial use, no attribution needed. It is registered in YouTube Content ID, so a YouTube upload may get an automatic claim. You can dispute the claim with the Pixabay licence.
- **The app footage** comes from a run made in *scripted playbook* mode. Builds, tools and tests were real, but the agents' decisions were written in advance. That is why the video labels it "in the app" and makes no claim that the AI found these bugs live.
- **Figures** match `pitch/PITCH_HR.md`: $284B in stablecoins (DeFiLlama), 207 of 405 contracts (Anthropic SCONE-bench), and the demo's 4 findings and 8/8 criteria.
