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
  folder?: 'inbox' | 'sent';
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
  { key: 'sent', label: 'Sent', icon: '↑' },
  { key: 'spam', label: 'Spam', icon: '!' },
];

export type Page = 'landing' | 'login' | 'register' | 'app';