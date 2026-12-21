export interface Email {
  id: string;
  from: string;
  to?: string;
  folder?: 'inbox' | 'sent';
  subject: string;
  preview: string;
  time: string;
  read: boolean;
  encrypted?: boolean;
  verified?: boolean;
  body?: string;
  attachment?: boolean;
  cid?: string;
}

export interface Account {
  id: string;
  email: string;
  displayName: string;
  password?: string;
  token?: string;
  kyberPub?: string;
  diliPub?: string;
  x25519Pub?: string;
  ed25519Pub?: string;
  fingerprint?: string;
  avatar?: string;
  color?: string;
}

/** One piece of the wire format returned by POST /emails/:id/inspect */
export interface EnvelopePart {
  name: 'kem_ciphertext' | 'nonce' | 'encrypted_body' | 'signature';
  bytes: number;
  hex: string;
  note: string;
}

export interface EnvelopeInspection {
  headers: Record<string, unknown>;
  cid: string;
  folder: 'inbox' | 'sent';
  signature_valid: boolean;
  parts: EnvelopePart[];
}

/** GET /crypto/info */
export interface CryptoInfo {
  kem: { name: 'ML-KEM-768'; standard: string; formerly: string; purpose: string };
  dsa: { name: 'ML-DSA-65'; standard: string; formerly: string; purpose: string };
  symmetric: string;
  kdf: string;
  sizes_bytes: Record<string, number>;
}

export interface EmailCategory {
  key: string;
  label: string;
  icon: string;
}

export const NAV_ITEMS: EmailCategory[] = [
  { key: 'all', label: 'All', icon: '◈' },
  { key: 'inbox', label: 'Inbox', icon: '↓' },
  { key: 'sent', label: 'Sent', icon: '↑' },
  { key: 'spam', label: 'Spam', icon: '!' },
];

export type Page = 'landing' | 'login' | 'register' | 'app';