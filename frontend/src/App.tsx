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
} from './components';
import * as mail from './services/emailService';

function EmailApp() {
  useKeyboardShortcuts();
  const refreshing = useEmailStore((s) => s.refreshing);
  const [showBar, setShowBar] = useState(false);

  useEffect(() => {
    document.documentElement.className = 'theme-quantum font-medium';
  }, []);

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
    </div>
  );
}

export default function Root() {
  const { page, setPage, addAccount } = useEmailStore();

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

  // log out after 15 idle minutes
  useEffect(() => {
    if (page !== 'app') return;
    let last = Date.now();
    const touch = () => { last = Date.now(); };
    const events = ['mousemove', 'keydown', 'pointerdown', 'scroll'];
    events.forEach((n) => window.addEventListener(n, touch, true));
    const timer = setInterval(() => {
      if (Date.now() - last > 15 * 60_000) useEmailStore.getState().logout();
    }, 30_000);
    return () => {
      clearInterval(timer);
      events.forEach((n) => window.removeEventListener(n, touch, true));
    };
  }, [page]);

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

  return (
    <>
      <CustomCursor />
      {page === 'landing' && <Landing onEnter={() => setPage('login')} />}
      {page === 'login' && <Login onLogin={handleLogin} onGoToRegister={() => setPage('register')} />}
      {page === 'register' && <Register onRegisterSuccess={signedIn} onGoToLogin={() => setPage('login')} />}
      {page === 'app' && (
        <>
          <Background />
          <EmailApp />
        </>
      )}
    </>
  );
}