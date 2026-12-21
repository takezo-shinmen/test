export interface Email {
  id: string;
  from: string;
  to?: string;
  subject: string;
  preview: string;
  time: string;
  read: boolean;
  encrypted?: boolean;
  verified?: boolean;
  body?: string;
  attachment?: boolean;
}

export interface Account {
  id: string;
  email: string;
  displayName: string;
  smtpHost: string;
  smtpPort: number;
  smtpPassword?: string;
  imapHost: string;
  imapPort: number;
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
  headers: { from: string; to: string; subject: string; message_id: string; timestamp: string; copy: 'recipient' | 'sender' };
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