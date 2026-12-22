import { useEmailStore } from '../store/emailStore';
import { toast } from '../store/toastStore';
import type { Account } from '../types';
import './AccountsModal.css';
import './Compose.css';
import './Buttons.css';

export function AccountsModal() {
  const { showAccounts, setShowAccounts, accounts, activeAccount, switchAccount, removeAccount, logout, setPage } =
    useEmailStore();

  if (!showAccounts) return null;
  const close = () => setShowAccounts(false);

  return (
    <div className="accounts-modal-overlay" onClick={(e) => e.target === e.currentTarget && close()} role="dialog" aria-modal="true" aria-labelledby="accounts-title">
      <div className="accounts-modal glass">
        <div className="accounts-modal-header">
          <div className="accounts-title-row">
            <span className="accounts-icon">⚙</span>
            <h2 id="accounts-title">Node Management</h2>
          </div>
          <button className="close-btn" onClick={close} aria-label="Close">×</button>
        </div>
        <div className="accounts-modal-content">
          <div className="accounts-list" role="list">
            {accounts.map((acc) => (
              <div key={acc.id} className={`account-item ${activeAccount?.id === acc.id ? 'active' : ''}`} role="listitem">
                <div className="account-info" onClick={() => switchAccount(acc)} role="button" tabIndex={0}
                  onKeyDown={(e) => e.key === 'Enter' && switchAccount(acc)}>
                  <span className="account-avatar" style={{ background: acc.color }}>{acc.email[0].toUpperCase()}</span>
                  <div className="account-details">
                    <span className="account-email">{acc.email}</span>
                    <span className="account-host">{acc.fingerprint}</span>
                  </div>
                  {activeAccount?.id === acc.id && <span className="active-badge">Active</span>}
                </div>
                <div className="account-actions">
                  <button className="account-action-btn danger" aria-label={`Sign out ${acc.email}`}
                    onClick={() => { removeAccount(acc.id); toast.info(`Signed out ${acc.email}`); }}>×</button>
                </div>
              </div>
            ))}
          </div>
          <button className="add-account-btn full-width" onClick={() => { close(); setPage('login'); }}>
            <span className="btn-icon">+</span>
            Connect New Node
          </button>
        </div>
        <div className="accounts-modal-footer">
          <button className="btn-danger sm" onClick={() => { logout(); close(); }}>Disconnect All</button>
          <button className="btn-ghost" onClick={close}>Done</button>
        </div>
      </div>
    </div>
  );
}

export function AccountSwitcher() {
  const {
    showAccountSwitcher,
    setShowAccountSwitcher,
    accounts,
    activeAccount,
    switchAccount,
    setShowAccounts,
    logout,
  } = useEmailStore();

  if (!showAccountSwitcher) return null;

  const handleSwitchAccount = (acc: Account) => {
    switchAccount(acc);
    setShowAccountSwitcher(false);
    toast.success(`Switched to ${acc.displayName}`);
  };

  const handleSignOut = () => {
    logout();
    setShowAccountSwitcher(false);
  };

  return (
    <div className="account-switcher-overlay" onClick={() => setShowAccountSwitcher(false)} role="dialog" aria-modal="true" aria-label="Account switcher">
      <div className="account-switcher glass" onClick={(e) => e.stopPropagation()}>
        <div className="switcher-header">
          <span className="switcher-title">Switch Node</span>
          <button
            className="close-btn"
            onClick={() => setShowAccountSwitcher(false)}
            aria-label="Close"
          >
            ×
          </button>
        </div>

        <div className="switcher-accounts" role="listbox" aria-label="Select account">
          {accounts.map((acc) => (
            <div
              key={acc.id}
              className={`switcher-account ${activeAccount?.id === acc.id ? 'active' : ''}`}
              onClick={() => handleSwitchAccount(acc)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  handleSwitchAccount(acc);
                }
              }}
              role="option"
              tabIndex={0}
              aria-selected={activeAccount?.id === acc.id}
            >
              <span className="account-avatar" style={{ background: acc.color }}>
                {acc.email[0].toUpperCase()}
              </span>
              <div className="account-info">
                <span className="account-email">{acc.email}</span>
                {acc.displayName && (
                  <span className="account-name">{acc.displayName}</span>
                )}
              </div>
              {activeAccount?.id === acc.id && (
                <span className="active-check" aria-hidden="true">◉</span>
              )}
            </div>
          ))}
        </div>

        <div className="switcher-actions">
          <button
            className="switcher-btn manage"
            onClick={() => {
              setShowAccountSwitcher(false);
              setShowAccounts(true);
            }}
          >
            ⚙ Manage Nodes
          </button>
          <button
            className="switcher-btn signout"
            onClick={handleSignOut}
          >
            ⏻ Disconnect
          </button>
        </div>
      </div>
    </div>
  );
}