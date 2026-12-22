import { useEffect, useState } from 'react';
import './App.css';
import { useEmailStore } from './store/emailStore';
import { useKeyboardShortcuts } from './hooks/useKeyboardShortcuts';
import {
  Background,
  Landing,
  Login,
  Register,
  Sidebar,
  EmailList,
  EmailDetail,
  Compose,
  AccountsModal,
  AccountSwitcher,
  ToastContainer,
  ShortcutsModal,
  CommandPalette,
  AboutQP,
  CustomCursor,
  Security,
  Preferences,
} from './components';
import * as mail from './services/emailService';

function EmailApp() {
  useKeyboardShortcuts();
  const refreshing = useEmailStore((s) => s.refreshing);
  const preferences = useEmailStore((s) => s.preferences);
  const [showBar, setShowBar] = useState(false);

  useEffect(() => {
    const root = document.documentElement;
    root.classList.remove('theme-quantum', 'theme-classic', 'theme-minimal',
      'font-small', 'font-medium', 'font-large', 'compact-mode', 'no-anim');
    root.classList.add(`theme-${preferences.theme}`, `font-${preferences.fontSize}`);
    if (preferences.compactMode) root.classList.add('compact-mode');
    if (!preferences.quantumAnimations) root.classList.add('no-anim');
  }, [preferences.theme, preferences.fontSize, preferences.compactMode, preferences.quantumAnimations]);

  useEffect(() => {
    if (refreshing) {
      const t = setTimeout(() => setShowBar(true), 200);
      return () => clearTimeout(t);
    }
    const t = setTimeout(() => setShowBar(false), 0);
    return () => clearTimeout(t);
  }, [refreshing]);

  return (
    <div className="app-wrap">
      <div className={`refresh-bar ${showBar ? 'visible' : ''}`} />
      <div className="app">
        <Sidebar />
        <EmailList />
      </div>

      <EmailDetail />
      <Compose />
      <AccountsModal />
      <AccountSwitcher />
      <ToastContainer />
      <ShortcutsModal />
      <CommandPalette />
      <AboutQP />
      <Security />
      <Preferences />
    </div>
  );
}

export default function Root() {
  const { page, setPage, addAccount, preferences, security } = useEmailStore();

  useEffect(() => {
    document.documentElement.classList.toggle('theme-quantum', preferences.theme === 'quantum');
  }, [preferences.theme]);

  const signedIn = (r: { address: string; fingerprint: string }) => {
    addAccount({ id: '', email: r.address, displayName: r.address.split('@')[0], fingerprint: r.fingerprint });
    setPage('app');
  };

  const handleLogin = async (address: string, password: string) => {
    try {
      signedIn(await mail.login(address, password));
      return { success: true };
    } catch (e) {
      return { success: false, error: e instanceof Error ? e.message : 'Login failed' };
    }
  };

  // lock after the configured idle time (when autoLock is enabled)
  useEffect(() => {
    if (page !== 'app' || !security.autoLock) return;
    const minutes = Math.max(1, security.autoLockTime || 15);
    let last = Date.now();
    const touch = () => { last = Date.now(); };
    const events = ['mousemove', 'keydown', 'pointerdown', 'scroll'];
    events.forEach((n) => window.addEventListener(n, touch, true));
    const timer = setInterval(() => {
      if (Date.now() - last > minutes * 60_000) useEmailStore.getState().logout();
    }, 30_000);
    return () => {
      clearInterval(timer);
      events.forEach((n) => window.removeEventListener(n, touch, true));
    };
  }, [page, security.autoLock, security.autoLockTime]);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        useEmailStore.getState().setSelectedEmail(null);
        useEmailStore.getState().clearCompose();
        useEmailStore.getState().setShowAccountSwitcher(false);
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  // Keep the theme class in sync on the login/landing pages too.
  useEffect(() => {
    const root = document.documentElement;
    root.classList.remove('theme-quantum', 'theme-classic', 'theme-minimal', 'font-small', 'font-medium', 'font-large');
    root.classList.add(`theme-${preferences.theme}`, `font-${preferences.fontSize}`);
    if (preferences.compactMode) root.classList.add('compact-mode');
  }, [page, preferences.theme, preferences.fontSize, preferences.compactMode]);

  return (
    <>
      <CustomCursor />
      {page === 'landing' && <Landing onEnter={() => setPage('login')} />}
      {page === 'login' && (
        <Login onLogin={handleLogin} onRecovered={signedIn} onGoToRegister={() => setPage('register')} />
      )}
      {page === 'register' && <Register onRegisterSuccess={signedIn} onGoToLogin={() => setPage('login')} />}
      {page === 'app' && (
        <>
          {preferences.quantumAnimations && <Background />}
          <EmailApp />
        </>
      )}
    </>
  );
}
