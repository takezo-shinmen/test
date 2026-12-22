export interface EmailAttachment {
  name: string;
  mime: string;
  size: number;
  data: Uint8Array;
}

export interface Email {
  id: string;
  cid?: string;
  from: string;
  to?: string;
  recipients?: string[];
  subject: string;
  preview: string;
  time: string;
  read: boolean;
  encrypted?: boolean;
  verified?: boolean;
  body?: string;
  attachment?: boolean;
  attachments?: EmailAttachment[];
  folder?: 'inbox' | 'sent' | 'requests';
  messageId?: string;
  senderFingerprint?: string;
  retry?: boolean;
}

export interface Account {
  id: string;
  email: string;
  displayName: string;
  fingerprint: string;
  color?: string;
}

export interface EmailCategory {
  key: string;
  label: string;
  icon: string;
}

export const NAV_ITEMS: EmailCategory[] = [
  { key: 'all', label: 'All', icon: '◈' },
  { key: 'inbox', label: 'Inbox', icon: '↓' },
  { key: 'requests', label: 'Requests', icon: '◌' },
  { key: 'sent', label: 'Sent', icon: '↑' },
];

export type Page = 'landing' | 'login' | 'register' | 'app';