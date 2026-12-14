import type { KeyName } from '../schema/lesson';

// The three long-term secrets and the two session keys, each with its own colour.
// Every encrypted field in a lesson names one of these, and the UI draws its padlock in that colour.
export const KEYS: Record<KeyName, { label: string; color: string; holder: string; desc: string }> = {
  'user-key': { label: "alice's key", color: 'var(--key-user)', holder: 'alice (from her password) and the KDC', desc: 'Made from her password with the salt CORP.LABalice. Locks the pre-auth timestamp and the AS-REP enc-part.' },
  'krbtgt-key': { label: 'krbtgt key', color: 'var(--key-krbtgt)', holder: 'only the KDC on DC01', desc: 'Locks every TGT. WS01 carries its TGT but can never open it.' },
  'service-key': { label: 'FS01$ key', color: 'var(--key-service)', holder: 'FS01 and the KDC', desc: "The file server's computer-account key. Locks the service ticket for cifs/fs01." },
  'session-key-1': { label: 'Session key 1', color: 'var(--key-s1)', holder: 'WS01 and the KDC', desc: 'Made by the KDC and sent in the AS-REP. Used with the TGT to ask for service tickets.' },
  'session-key-2': { label: 'Session key 2', color: 'var(--key-s2)', holder: 'WS01 and FS01', desc: 'Made by the KDC and sent in the TGS-REP. WS01 and FS01 use it to prove themselves and to sign SMB.' },
};

export const keysIn = (fields: { lockedWith?: KeyName }[]) =>
  [...new Set(fields.map((f) => f.lockedWith).filter(Boolean))] as KeyName[];
