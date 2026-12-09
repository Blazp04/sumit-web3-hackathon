/**
 * The brand colour as hex shades, for the launch and fund visuals that mix colours in JS each
 * frame (SVG attributes that only need the colour use the CSS variables instead). Keep these in
 * step with the `--color-brand*` tokens in `index.css`.
 */
export const brand = {
  base: "#e2327e",
  deep: "#9e2358",
  sideL: "#c72c6f",
  sideR: "#a5255c",
} as const;
