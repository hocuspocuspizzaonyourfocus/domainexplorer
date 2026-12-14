// One entry in a packet's field map. Offsets and lengths are in bytes, absolute within the packet's bytes.
export function field(path, label, offset, length, value, note, depth, extra = {}) {
  return { path, label, offset, length, value: String(value), note, depth, ...extra };
}

export function shiftFields(fields, by, depthBy = 0) {
  return fields.map((f) => ({ ...f, offset: f.offset + by, depth: f.depth + depthBy }));
}
