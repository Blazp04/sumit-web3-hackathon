"""Finds the bar grid and the low-end hits of the soundtrack, for src/short/music.mjs.

Writes src/short/track-grid.json:
  period   seconds per beat (from a straight-line fit through librosa's beats)
  offset   time of the first downbeat, taken from the transients that follow a silent bar
           (librosa's beat times sit about 20 ms late on this track)
  hits     onsets (time where the attack starts, strength 0..1)

Run from pitch/video (needs uv; nothing is installed into the project):
  uv run --no-project --with librosa --with numpy python -I src/short/analyze_track.py public/short/hype.mp3
"""
import json
import sys

import librosa
import numpy as np

path = sys.argv[1]
y, sr = librosa.load(path, sr=44100, mono=True)
_, beats = librosa.beat.beat_track(y=y, sr=sr, units="time", tightness=200)
period, offset = np.polyfit(np.arange(len(beats)), beats, 1)
bar = 4 * period
n_bars = int((len(y) / sr - offset) / bar)

# Transients after a quiet bar end show where the downbeat really is.
rms = librosa.feature.rms(y=y, frame_length=2048, hop_length=256)[0]
rt = librosa.frames_to_time(np.arange(len(rms)), sr=sr, hop_length=256)
diffs = []
for k in range(1, n_bars):
    g = offset + k * bar
    tail = rms[(rt >= g - period / 2) & (rt < g - 0.03)]
    if len(tail) == 0 or tail.mean() > 0.06:
        continue
    a, b = int((g - 0.12) * sr), int((g + 0.08) * sr)
    env = np.convolve(np.abs(y[a:b]), np.ones(44) / 44, "same")
    base, peak = np.median(env[: int(0.05 * sr)]), env.max()
    if peak < 4 * base + 0.05:
        continue
    diffs.append(a / sr + np.argmax(env > base + 0.2 * (peak - base)) / sr - g)
shift = float(np.median(diffs)) if diffs else 0.0
offset = offset + shift - 0.004  # start each bar 4 ms before its transient

# Hits: broadband onsets, backtracked to where each attack starts. Strength is the onset envelope at the
# peak, normalised. (A low-band-only detector fired on the 808's pitch slides, off the beat.)
hop = 128
env = librosa.onset.onset_strength(y=y, sr=sr, hop_length=hop)
peaks = librosa.onset.onset_detect(onset_envelope=env, sr=sr, hop_length=hop, delta=0.15)
starts = librosa.onset.onset_backtrack(peaks, env)
top = env[peaks].max()
hits = [{"t": round(float(librosa.frames_to_time(b, sr=sr, hop_length=hop)), 4), "s": round(float(env[p] / top), 3)} for p, b in zip(peaks, starts)]

out = {"source": path.split("/")[-1], "period": float(period), "offset": float(offset), "duration": len(y) / sr, "hits": hits}
json.dump(out, open("src/short/track-grid.json", "w"), indent=1)
print(f"{60 / period:.2f} BPM, first downbeat {offset:.4f} s ({len(diffs)} quiet-bar transients, shift {shift * 1000:.1f} ms), {len(hits)} hits")
