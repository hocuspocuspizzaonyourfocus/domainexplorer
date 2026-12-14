// Minimal DER reader: enough of ASN.1 for Kerberos, SPNEGO and GSS-API.

export function tlv(buf, pos, end = buf.length) {
  const start = pos;
  const b0 = buf[pos++];
  const cls = b0 >> 6, constructed = (b0 & 0x20) !== 0;
  let tag = b0 & 0x1f;
  if (tag === 0x1f) { tag = 0; let b; do { b = buf[pos++]; tag = tag * 128 + (b & 0x7f); } while (b & 0x80); }
  let len = buf[pos++];
  if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = len * 256 + buf[pos++]; }
  if (pos + len > end) throw new Error(`DER element at ${start} runs past its container`);
  return { cls, constructed, tag, start, valStart: pos, end: pos + len, len };
}

export function kids(buf, n) {
  const out = [];
  for (let p = n.valStart; p < n.end;) { const c = tlv(buf, p, n.end); out.push(c); p = c.end; }
  return out;
}

// Context-tagged members of a SEQUENCE: tag number -> { wrap: [n] element, inner: the value inside }.
export function members(buf, seq) {
  const m = new Map();
  for (const c of kids(buf, seq)) if (c.cls === 2) m.set(c.tag, { wrap: c, inner: c.constructed ? kids(buf, c)[0] : c });
  return m;
}

export const int = (buf, n) => {
  let v = 0n;
  for (let i = n.valStart; i < n.end; i++) v = (v << 8n) | BigInt(buf[i]);
  if (n.len && buf[n.valStart] & 0x80) v -= 1n << BigInt(8 * n.len);
  return v;
};
export const str = (buf, n) => buf.toString('utf8', n.valStart, n.end);
export const time = (buf, n) => {
  const s = str(buf, n); // YYYYMMDDHHMMSSZ
  return `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)} ${s.slice(8, 10)}:${s.slice(10, 12)}:${s.slice(12, 14)} UTC`;
};
export const bits = (buf, n) => {
  const out = [];
  const unused = buf[n.valStart];
  const total = (n.len - 1) * 8 - unused;
  for (let i = 0; i < total; i++) if (buf[n.valStart + 1 + (i >> 3)] & (0x80 >> (i & 7))) out.push(i);
  return out;
};
export const oid = (buf, n) => {
  const b = buf.subarray(n.valStart, n.end);
  const parts = [Math.floor(b[0] / 40), b[0] % 40];
  let v = 0;
  for (let i = 1; i < b.length; i++) { v = v * 128 + (b[i] & 0x7f); if (!(b[i] & 0x80)) { parts.push(v); v = 0; } }
  return parts.join('.');
};
