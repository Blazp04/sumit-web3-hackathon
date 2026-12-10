// Two bust outlines with the same number of points, so one can morph into the other:
// a person (head, neck, shoulders) and a robot (boxy head with ears and an antenna, square shoulders).
// Both start at the bottom-left corner and run clockwise; box 1000 × 1100, bottom edge at y = 1100.
type P = [number, number];
const N = 360;

const line = (a: P, b: P, n = 40): P[] => Array.from({ length: n }, (_, i) => [a[0] + ((b[0] - a[0]) * i) / n, a[1] + ((b[1] - a[1]) * i) / n]);
const arc = (cx: number, cy: number, r: number, a0: number, a1: number, n = 80): P[] =>
  Array.from({ length: n }, (_, i) => { const a = ((a0 + ((a1 - a0) * i) / n) * Math.PI) / 180; return [cx + r * Math.cos(a), cy + r * Math.sin(a)]; });
const quad = (a: P, c: P, b: P, n = 40): P[] =>
  Array.from({ length: n }, (_, i) => { const t = i / n, u = 1 - t; return [u * u * a[0] + 2 * u * t * c[0] + t * t * b[0], u * u * a[1] + 2 * u * t * c[1] + t * t * b[1]]; });

/** Resample a closed polyline to N points evenly spaced along its length. */
const resample = (pts: P[]): P[] => {
  const closed = [...pts, pts[0]];
  const seg: number[] = [];
  let total = 0;
  for (let i = 0; i < closed.length - 1; i++) { const d = Math.hypot(closed[i + 1][0] - closed[i][0], closed[i + 1][1] - closed[i][1]); seg.push(d); total += d; }
  const out: P[] = [];
  let i = 0, acc = 0;
  for (let k = 0; k < N; k++) {
    const want = (k / N) * total;
    while (i < seg.length - 1 && acc + seg[i] < want) { acc += seg[i]; i++; }
    const t = seg[i] ? (want - acc) / seg[i] : 0;
    out.push([closed[i][0] + (closed[i + 1][0] - closed[i][0]) * t, closed[i][1] + (closed[i + 1][1] - closed[i][1]) * t]);
  }
  return out;
};

const person = (): P[] => {
  // head: centre (500, 430), r 230; the neck meets it at about 108° and 72° below the centre
  const pts: P[] = [
    ...quad([40, 1100], [60, 880], [300, 800]),
    ...line([300, 800], [425, 765], 20),
    ...line([425, 765], [438, 655], 20),
    ...arc(500, 430, 233, 105.5, 434.5, 160),
    ...line([562, 655], [575, 765], 20),
    ...line([575, 765], [700, 800], 20),
    ...quad([700, 800], [940, 880], [960, 1100]),
    ...line([960, 1100], [40, 1100], 60),
  ];
  return resample(pts);
};

const robot = (): P[] => {
  const r = 52;
  const pts: P[] = [
    ...quad([70, 1100], [70, 840], [210, 815]),
    ...line([210, 815], [410, 790], 20),
    ...line([410, 790], [410, 715], 12),
    // head: x 290–710, y 270–715, rounded corners, ears at the sides, an antenna on top
    ...line([410, 715], [290 + r, 715], 10),
    ...arc(290 + r, 715 - r, r, 90, 180, 16),
    ...line([290, 715 - r], [290, 560], 10),
    ...line([290, 560], [250, 560], 6), ...line([250, 560], [250, 430], 10), ...line([250, 430], [290, 430], 6),
    ...line([290, 430], [290, 270 + r], 10),
    ...arc(290 + r, 270 + r, r, 180, 270, 16),
    ...line([290 + r, 270], [482, 270], 12),
    ...line([482, 270], [482, 178], 8),
    ...arc(500, 152, 30, 127, 413, 40),
    ...line([518, 178], [518, 270], 8),
    ...line([518, 270], [710 - r, 270], 12),
    ...arc(710 - r, 270 + r, r, 270, 360, 16),
    ...line([710, 270 + r], [710, 430], 10),
    ...line([710, 430], [750, 430], 6), ...line([750, 430], [750, 560], 10), ...line([750, 560], [710, 560], 6),
    ...line([710, 560], [710, 715 - r], 10),
    ...arc(710 - r, 715 - r, r, 0, 90, 16),
    ...line([710 - r, 715], [590, 715], 10),
    ...line([590, 715], [590, 790], 12),
    ...line([590, 790], [790, 815], 20),
    ...quad([790, 815], [930, 840], [930, 1100]),
    ...line([930, 1100], [70, 1100], 60),
  ];
  return resample(pts);
};

export const PERSON = person();
export const ROBOT = robot();
/** SVG path of the outline at morph t (0 = person, 1 = robot). */
export const bustPath = (t: number) => {
  const p = PERSON.map(([x, y], i) => [x + (ROBOT[i][0] - x) * t, y + (ROBOT[i][1] - y) * t]);
  return "M " + p.map(([x, y]) => `${x.toFixed(1)} ${y.toFixed(1)}`).join(" L ") + " Z";
};
