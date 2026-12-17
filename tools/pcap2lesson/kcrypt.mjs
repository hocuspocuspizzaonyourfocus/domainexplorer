// Kerberos RC4-HMAC (etype 23) crypto for the offline-crack tool: everything hashcat mode 18200
// (AS-REP roast) and 13100 (Kerberoast) need to verify a password against a captured enc-part.
// Pure JS on purpose — OpenSSL 3 (Node's crypto) disables both MD4 and RC4, the two primitives RC4-HMAC
// is built from. The RC4 key for an account is its NTLM hash, MD4(UTF-16LE(password)).
import { createHmac } from 'node:crypto';

// MD4 (RFC 1320).
export function md4(message) {
  const rol = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;
  const add = (...xs) => xs.reduce((r, x) => (r + x) >>> 0, 0);
  const F = (x, y, z) => ((x & y) | (~x & z)) >>> 0;
  const G = (x, y, z) => ((x & y) | (x & z) | (y & z)) >>> 0;
  const H = (x, y, z) => (x ^ y ^ z) >>> 0;
  const bits = message.length * 8;
  let pad = Buffer.concat([message, Buffer.from([0x80])]);
  while (pad.length % 64 !== 56) pad = Buffer.concat([pad, Buffer.from([0])]);
  const lb = Buffer.alloc(8); lb.writeUInt32LE(bits >>> 0, 0); lb.writeUInt32LE(Math.floor(bits / 4294967296) >>> 0, 4);
  pad = Buffer.concat([pad, lb]);
  let A = 0x67452301, B = 0xefcdab89, C = 0x98badcfe, D = 0x10325476;
  for (let o = 0; o < pad.length; o += 64) {
    const X = Array.from({ length: 16 }, (_, i) => pad.readUInt32LE(o + i * 4));
    const v = [A, B, C, D];
    const FF = (k, s) => { v[0] = rol(add(v[0], F(v[1], v[2], v[3]), X[k]), s); v.unshift(v.pop()); };
    const GG = (k, s) => { v[0] = rol(add(v[0], G(v[1], v[2], v[3]), X[k], 0x5a827999), s); v.unshift(v.pop()); };
    const HH = (k, s) => { v[0] = rol(add(v[0], H(v[1], v[2], v[3]), X[k], 0x6ed9eba1), s); v.unshift(v.pop()); };
    const s1 = [3, 7, 11, 19], s2 = [3, 5, 9, 13], s3 = [3, 9, 11, 15];
    for (let i = 0; i < 16; i++) FF(i, s1[i % 4]);
    for (const [i, k] of [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15].entries()) GG(k, s2[i % 4]);
    for (const [i, k] of [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15].entries()) HH(k, s3[i % 4]);
    A = add(A, v[0]); B = add(B, v[1]); C = add(C, v[2]); D = add(D, v[3]);
  }
  const out = Buffer.alloc(16);
  [A, B, C, D].forEach((w, i) => out.writeUInt32LE(w >>> 0, i * 4));
  return out;
}

export const ntlmHash = (password) => md4(Buffer.from(password, 'utf16le'));

// RC4 (pure JS; OpenSSL 3 disables it).
export function rc4(key, data) {
  const s = [...Array(256).keys()]; let j = 0;
  for (let i = 0; i < 256; i++) { j = (j + s[i] + key[i % key.length]) & 255; [s[i], s[j]] = [s[j], s[i]]; }
  const out = Buffer.alloc(data.length); let a = 0; j = 0;
  for (let k = 0; k < data.length; k++) { a = (a + 1) & 255; j = (j + s[a]) & 255; [s[a], s[j]] = [s[j], s[a]]; out[k] = data[k] ^ s[(s[a] + s[j]) & 255]; }
  return out;
}

const hmacMd5 = (k, d) => createHmac('md5', k).update(d).digest();

// Verify a candidate NTLM hash against an RC4-HMAC enc-part for a given key usage (RFC 4757 §3):
// K1 = HMAC-MD5(key, usage LE); checksum = first 16 bytes; K3 = HMAC-MD5(K1, checksum);
// plaintext = RC4(K3, rest); it is the password iff HMAC-MD5(K1, plaintext) == checksum.
export function rc4HmacVerify(ntlm, cipher, usage) {
  const u = Buffer.alloc(4); u.writeInt32LE(usage, 0);
  const k1 = hmacMd5(ntlm, u);
  const checksum = cipher.subarray(0, 16);
  const k3 = hmacMd5(k1, checksum);
  const plain = rc4(k3, cipher.subarray(16));
  return hmacMd5(k1, plain).equals(checksum);
}

// Try a password against an enc-part across the plausible Kerberos key usages (AS-REP enc-part = 8,
// service-ticket enc-part = 2; 3 is the RFC AS-REP value). Returns the verifying usage, or null.
export function crackOne(password, cipher, usages = [8, 2, 3]) {
  const ntlm = ntlmHash(password);
  for (const u of usages) if (rc4HmacVerify(ntlm, cipher, u)) return u;
  return null;
}
