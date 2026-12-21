import { create } from 'zustand';
import { persist } from 'zustand/middleware';
import type { Email, Account, Page } from '../types';
import { emailService } from '../services/emailService';

const API_BASE = import.meta.env.VITE_API_BASE || 'http://localhost:8000';
type $EmailFolder = 'inbox' | 'sent';
const normalizeEmail = (email: string) => email.trim().toLowerCase();

interface EmailStore {
  page: Page;
  activeCategory: string;
  selectedEmail: Email | null;
  emails: Record<string, Email[]>;
  composing: boolean;
  showAccounts: boolean;
  showAccountSwitcher: boolean;
  showShortcuts: boolean;
  showCommandPalette: boolean;
  showEmailDetail: boolean;
  showAboutQP: boolean;
  showPreferences: boolean;
  showSecurity: boolean;
  accounts: Account[];
  activeAccount: Account | null;
  composeData: { to: string; subject: string; body: string };
  searchQuery: string;
  refreshing: boolean;
  preferences: {
    notifications: boolean;
    soundEffects: boolean;
    compactMode: boolean;
    quantumAnimations: boolean;
    autoSave: boolean;
    confirmDelete: boolean;
    previewPane: boolean;
    fontSize: 'small' | 'medium' | 'large';
    theme: 'quantum' | 'classic' | 'minimal';
  };
  security: {
    quantumEncryption: boolean;
    twoFactor: boolean;
    autoLock: boolean;
    autoLockTime: number;
  };
  
  setPage: (page: Page) => void;
  setActiveCategory: (category: string) => void;
  setSelectedEmail: (email: Email | null) => void;
  markAsRead: (emailId: string, folder?: $EmailFolder) => void;
  deleteEmail: (emailId: string, folder?: $EmailFolder) => void;
  setComposing: (composing: boolean) => void;
  setShowAccounts: (show: boolean) => void;
  setShowAccountSwitcher: (show: boolean) => void;
  setShowShortcuts: (show: boolean) => void;
  setShowCommandPalette: (show: boolean) => void;
  setShowEmailDetail: (show: boolean) => void;
  setShowAboutQP: (show: boolean) => void;
  setShowPreferences: (show: boolean) => void;
  setShowSecurity: (show: boolean) => void;
  setPreference: <K extends keyof EmailStore['preferences']>(key: K, value: EmailStore['preferences'][K]) => void;
  setSecurity: <K extends keyof EmailStore['security']>(key: K, value: EmailStore['security'][K]) => void;
  updatePassword: (currentPassword: string, newPassword: string) => Promise<{ success: boolean; error?: string }>;
  updateAccount: (account: Account) => void;
  addAccount: (account: Account) => void;
  removeAccount: (accountId: string) => void;
  switchAccount: (account: Account) => void;
  setActiveAccount: (account: Account | null) => void;
  setComposeData: (data: Partial<{ to: string; subject: string; body: string }>) => void;
  clearCompose: () => void;
  addSentEmail: (email: Email) => void;
  setEmails: (emails: Record<string, Email[]>) => void;
  setSearchQuery: (query: string) => void;
  setRefreshing: (refreshing: boolean) => void;
  logout: () => void;
  clearAllData: () => void;
}

const AVATAR_COLORS = [
  'linear-gradient(135deg, #00aaff, #00e5ff)',
  'linear-gradient(135deg, #ff2d78, #ff6b9d)',
  'linear-gradient(135deg, #00ff88, #00cc66)',
  'linear-gradient(135deg, #aa00ff, #cc66ff)',
  'linear-gradient(135deg, #ffaa00, #ff8800)',
];

export const useEmailStore = create<EmailStore>()(
  persist(
    (set, get) => ({
      page: 'landing',
      activeCategory: 'inbox',
      selectedEmail: null,
      emails: {},
      composing: false,
      showAccounts: false,
      showAccountSwitcher: false,
      showShortcuts: false,
      showCommandPalette: false,
      showEmailDetail: false,
      showAboutQP: false,
      showPreferences: false,
      showSecurity: false,
      accounts: [],
      activeAccount: null,
      composeData: { to: '', subject: '', body: '' },
      searchQuery: '',
      refreshing: false,
      preferences: {
        notifications: true,
        soundEffects: false,
        compactMode: false,
        quantumAnimations: true,
        autoSave: true,
        confirmDelete: true,
        previewPane: true,
        fontSize: 'medium',
        theme: 'quantum',
      },
      security: {
        quantumEncryption: true,
        twoFactor: false,
        autoLock: true,
        autoLockTime: 5,
      },

      setPage: (page) => set({ page }),

      setActiveCategory: (category) => {
        set({ activeCategory: category, selectedEmail: null });
      },

      setSelectedEmail: (email) => {
        if (email) {
          get().markAsRead(email.id, email.folder);
        }
        set({ selectedEmail: email });
      },

      markAsRead: (emailId, folder) => {
        const token = get().activeAccount?.token;
        if (token) void emailService.markRead(emailId, token, folder);   // otherwise the next sync marks it unread again
        set((state) => {
          const next: Record<string, Email[]> = {};
          for (const k in state.emails) {
            next[k] = state.emails[k].map((e) =>
              e.id === emailId && (!folder || !e.folder || e.folder === folder)
                ? { ...e, read: true }
                : e
            );
          }
          return { emails: next };
        });
      },

      deleteEmail: (emailId, folder) => {
        set((state) => {
          const matches = (e: Email) => e.id === emailId && (!folder || !e.folder || e.folder === folder);
          const next: Record<string, Email[]> = {};
          for (const k in state.emails) {
            next[k] = state.emails[k].filter((e) => !matches(e));
          }
          return {
            emails: next,
            selectedEmail: state.selectedEmail && matches(state.selectedEmail) ? null : state.selectedEmail,
          };
        });
      },

      setComposing: (composing) => set({ composing }),

      setShowAccounts: (show) => set({ showAccounts: show }),

      setShowAccountSwitcher: (show) => set({ showAccountSwitcher: show }),

      setShowShortcuts: (show) => set({ showShortcuts: show }),

      setShowCommandPalette: (show) => set({ showCommandPalette: show }),

      setShowEmailDetail: (show) => set({ showEmailDetail: show }),

      setShowAboutQP: (show) => set({ showAboutQP: show }),

      setShowPreferences: (show) => set({ showPreferences: show }),

      setShowSecurity: (show) => set({ showSecurity: show }),

      setPreference: (key, value) =>
        set((state) => ({
          preferences: { ...state.preferences, [key]: value },
        })),

      setSecurity: (key, value) =>
        set((state) => ({
          security: { ...state.security, [key]: value },
        })),

      updatePassword: async (currentPassword, newPassword) => {
        const state = get();
        if (!state.activeAccount) return { success: false, error: 'No active account' };
        try {
          const res = await fetch(`${API_BASE}/change-password`, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${state.activeAccount.token || ''}`,
            },
            body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
          });
          const data = await res.json();
          if (!res.ok) {
            return { success: false, error: data.detail || 'Could not change password' };
          }
        } catch {
          return { success: false, error: 'Unable to reach the Q-Mail server' };
        }

        const updatedAccount = {
          ...state.activeAccount,
          password: newPassword,
        };
        const updatedAccounts = state.accounts.map(a =>
          a.id === updatedAccount.id ? updatedAccount : a
        );
        set({ activeAccount: updatedAccount, accounts: updatedAccounts });
        return { success: true };
      },

      updateAccount: (updatedAccount) => {
        const state = get();
        const updatedAccounts = state.accounts.map(a =>
          a.id === updatedAccount.id ? updatedAccount : a
        );
        const updatedActive = state.activeAccount?.id === updatedAccount.id
          ? updatedAccount
          : state.activeAccount;
        set({ accounts: updatedAccounts, activeAccount: updatedActive });
      },

      addAccount: (account) => {
        const email = normalizeEmail(account.email);
        const existing = get().accounts.find((a) => normalizeEmail(a.email) === email);
        if (existing) {
          const updated = {
            ...existing,
            ...account,
            email,
            id: existing.id,
            color: existing.color || AVATAR_COLORS[0],
          };
          set((state) => ({
            accounts: state.accounts.map(a => a.id === existing.id ? updated : a),
            activeAccount: updated,
            emails: {},
            selectedEmail: null,
          }));
          return;
        }
        const colorIndex = get().accounts.length % AVATAR_COLORS.length;
        const newAccount: Account = {
          ...account,
          email,
          id: crypto.randomUUID(),
          color: AVATAR_COLORS[colorIndex],
        };
        set((state) => ({
          accounts: [...state.accounts, newAccount],
          activeAccount: newAccount,
          emails: {},
          selectedEmail: null,
        }));
      },

      removeAccount: (accountId) => {
        const state = get();
        const removed = state.accounts.find((a) => a.id === accountId);
        if (removed?.token) {
          fetch(`${API_BASE}/logout`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${removed.token}` },
          }).catch(() => { /* session will expire server-side */ });
        }
        const remaining = state.accounts.filter((a) => a.id !== accountId);
        const wasActive = state.activeAccount?.id === accountId;
        const newActive = wasActive ? (remaining.length > 0 ? remaining[0] : null) : state.activeAccount;
        set({
          accounts: remaining,
          activeAccount: newActive,
          ...(wasActive ? { emails: {}, selectedEmail: null } : {}),
        });
      },

      switchAccount: (account) => {
        set({ activeAccount: account, emails: {}, selectedEmail: null });
      },

      setActiveAccount: (account) => set({ activeAccount: account }),

      setComposeData: (data) =>
        set((state) => ({
          composeData: { ...state.composeData, ...data },
        })),

      clearCompose: () =>
        set({ composeData: { to: '', subject: '', body: '' }, composing: false }),

      addSentEmail: (email) =>
        set((state) => ({
          emails: {
            ...state.emails,
            inbox: state.emails.inbox || [],
            sent: [email, ...(state.emails.sent || [])],
            all: [email, ...(state.emails.all || [])],
            spam: state.emails.spam || [],
          },
        })),

      setEmails: (emails) => set({ emails }),

      setSearchQuery: (query) => set({ searchQuery: query }),
      setRefreshing: (refreshing) => set({ refreshing }),

      logout: () => {
        const state = get();
        const tokens = new Set(
          [...state.accounts, state.activeAccount]
            .map((a) => a?.token)
            .filter((t): t is string => Boolean(t))
        );
        for (const token of tokens) {
          fetch(`${API_BASE}/logout`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${token}` },
          }).catch(() => {
            // best-effort: token will simply expire server-side if this fails
          });
        }
        set({
          page: 'landing',
          activeCategory: 'inbox',
          accounts: [],
          activeAccount: null,
          emails: {},
          selectedEmail: null,
          composing: false,
          showAccounts: false,
          showAccountSwitcher: false,
          showPreferences: false,
          showSecurity: false,
          composeData: { to: '', subject: '', body: '' },
          searchQuery: '',
        });
      },

      clearAllData: () => {
        localStorage.clear();
        window.location.reload();
      },
    }),
    {
      name: 'qmail-storage',
      version: 2,
      migrate: (saved) => ({ ...(saved as object), emails: {} }) as EmailStore,  // drop old plaintext
      partialize: (state) => {
        // Never write passwords to localStorage in plain text — strip them
        // before persisting. They're kept in memory only and have to be
        // re-entered after a page reload.
        const stripSecrets = (acc: Account | null) => {
          if (!acc) return acc;
          const rest: Record<string, unknown> = { ...acc };
          delete rest.password;
          delete rest.smtpPassword;
          return rest as unknown as Account;
        };
        return {
          accounts: state.accounts.map(stripSecrets),
          activeAccount: stripSecrets(state.activeAccount),
          preferences: state.preferences,
          security: state.security,
        };
      },
    }
  )
);

export const getUnreadCount = (emails: Record<string, Email[]>, key: string) => {
  if (key === 'all') {
    return Object.values(emails).flat().filter((e) => !e.read).length;
  }
  return emails[key]?.filter((e) => !e.read).length || 0;
};

export const getFilteredEmails = (emails: Email[], query: string) => {
  if (!query.trim()) return emails;
  const q = query.toLowerCase();
  return emails.filter(
    (e) =>
      e.from.toLowerCase().includes(q) ||
      e.subject.toLowerCase().includes(q) ||
      e.preview.toLowerCase().includes(q)
  );
};