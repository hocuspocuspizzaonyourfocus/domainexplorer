// Small isometric drawing kit: world (x, y, z) -> screen, and box faces as SVG point lists.
// +x runs down-right, +y runs down-left, +z is up. The visible faces of a box are its top,
// its +y face (lower left) and its +x face (lower right).
const C = Math.cos(Math.PI / 6), S = 0.5;

export type Pt = [number, number];
export const P = (x: number, y: number, z = 0): Pt => [(x - y) * C, (x + y) * S - z];
const pts = (a: Pt[]) => a.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' ');

export function box(x: number, y: number, z: number, w: number, d: number, h: number) {
  return {
    top: pts([P(x, y, z + h), P(x + w, y, z + h), P(x + w, y + d, z + h), P(x, y + d, z + h)]),
    left: pts([P(x, y + d, z), P(x + w, y + d, z), P(x + w, y + d, z + h), P(x, y + d, z + h)]),
    right: pts([P(x + w, y, z), P(x + w, y + d, z), P(x + w, y + d, z + h), P(x + w, y, z + h)]),
  };
}

/** A quad on the plane y = const (a "left" face), spanning x0..x1 and z0..z1. */
export const faceY = (y: number, x0: number, x1: number, z0: number, z1: number) =>
  pts([P(x0, y, z0), P(x1, y, z0), P(x1, y, z1), P(x0, y, z1)]);
/** A quad on the plane x = const (a "right" face), spanning y0..y1 and z0..z1. */
export const faceX = (x: number, y0: number, y1: number, z0: number, z1: number) =>
  pts([P(x, y0, z0), P(x, y1, z0), P(x, y1, z1), P(x, y0, z1)]);
/** A quad on the plane z = const (a "top" face). */
export const faceZ = (z: number, x0: number, x1: number, y0: number, y1: number) =>
  pts([P(x0, y0, z), P(x1, y0, z), P(x1, y1, z), P(x0, y1, z)]);
