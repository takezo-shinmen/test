import { useState } from 'react';
import { MatrixRain } from './MatrixRain';
import * as mail from '../services/emailService';
import './Login.css';

interface LoginProps {
  onLogin: (email: string, password: string) => Promise<{ success: boolean; error?: string }>;
  onRecovered: (r: { address: string; fingerprint: string }) => void;
  onGoToRegister: () => void;
}

export function Login({ onLogin, onRecovered, onGoToRegister }: LoginProps) {
  const [mode, setMode] = useState<'login' | 'recover'>('login');
  const [formData, setFormData] = useState({ email: '', password: '', recoveryKey: '' });
  const [showPassword, setShowPassword] = useState(false);
  const [authenticating, setAuthenticating] = useState(false);
  const [error, setError] = useState('');
  const [newRecoveryKey, setNewRecoveryKey] = useState('');
  const [recovered, setRecovered] = useState<{ address: string; fingerprint: string } | null>(null);

  const handleChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setFormData((prev) => ({ ...prev, [e.target.name]: e.target.value }));
    setError('');
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();

    if (!formData.email || !formData.password) {
      setError('All fields are required');
      return;
    }
    if (mode === 'recover' && !formData.recoveryKey.trim()) {
      setError('Enter your recovery key');
      return;
    }

    setAuthenticating(true);
    setError('');

    try {
      if (mode === 'recover') {
        const result = await mail.recover(formData.email, formData.recoveryKey, formData.password);
        setRecovered({ address: result.address, fingerprint: result.fingerprint });
        setNewRecoveryKey(result.recoveryKey);
        return;
      }
      const result = await onLogin(formData.email, formData.password);
      if (!result.success) {
        setError(result.error || 'Login failed');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'An unexpected error occurred');
    } finally {
      setAuthenticating(false);
    }
  };

  if (recovered) {
    return (
      <div className="login-page">
        <MatrixRain />
        <div className="login-container">
          <div className="login-header">
            <p className="brand-name"><span className="brand-q">Quantum</span> Protocol</p>
            <h1 className="login-title">RECOVERY COMPLETE</h1>
            <p className="login-subtitle">Save your new recovery key — it will not be shown again</p>
          </div>
          <div className="login-form glass">
            <div className="form-group">
              <label className="form-label">New Recovery Key</label>
              <code data-testid="new-recovery-key" style={{ wordBreak: 'break-all', display: 'block', padding: '0.75rem', background: 'rgba(0,0,0,0.4)', borderRadius: 6 }}>
                {newRecoveryKey}
              </code>
            </div>
            <button className="login-btn" onClick={() => onRecovered(recovered)}>
              I saved it — enter my mailbox
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="login-page">
      <MatrixRain />

      <div className="login-container">
        <div className="login-header">
          <p className="brand-name">
            <span className="brand-q">Quantum</span> Protocol
          </p>
          <h1 className="login-title">{mode === 'recover' ? 'ACCOUNT RECOVERY' : 'NODE ACCESS'}</h1>
          <p className="login-subtitle">{mode === 'recover' ? 'Prove you hold your recovery key' : 'Initialize your entangled state'}</p>
        </div>

        <form className="login-form glass" onSubmit={handleSubmit} aria-label={mode === 'recover' ? 'Recovery form' : 'Login form'}>
          <div className="form-group">
            <label className="form-label" htmlFor="email">Entangled Address</label>
            <input
              type="text"
              id="email"
              name="email"
              className="form-input"
              placeholder="name@server"
              value={formData.email}
              onChange={handleChange}
              autoComplete="email"
              aria-required="true"
            />
          </div>

          {mode === 'recover' && (
            <div className="form-group">
              <label className="form-label" htmlFor="recoveryKey">Recovery Key</label>
              <input
                type="text"
                id="recoveryKey"
                name="recoveryKey"
                className="form-input"
                placeholder="64 hex characters or base64 key"
                value={formData.recoveryKey}
                onChange={handleChange}
                autoComplete="off"
                aria-required="true"
              />
            </div>
          )}

          <div className="form-group">
            <label className="form-label" htmlFor="password">
              {mode === 'recover' ? 'New Password' : 'Decoherence Key'}
            </label>
            <div className="password-wrapper">
              <input
                type={showPassword ? 'text' : 'password'}
                id="password"
                name="password"
                className="form-input"
                placeholder={mode === 'recover' ? 'At least 12 characters' : 'Access token'}
                value={formData.password}
                onChange={handleChange}
                autoComplete={mode === 'recover' ? 'new-password' : 'current-password'}
                aria-required="true"
              />
              <button
                type="button"
                className="password-toggle"
                onClick={() => setShowPassword(!showPassword)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
              >
                {showPassword ? '◉' : '◎'}
              </button>
            </div>
          </div>

          {error && (
            <div className="error-message" role="alert">
              <span className="error-icon">⚠</span>
              {error}
            </div>
          )}

          <button
            type="submit"
            className={`login-btn ${authenticating ? 'authenticating' : ''}`}
            disabled={authenticating}
            aria-busy={authenticating}
          >
            {authenticating ? (
              <>
                <span className="sync-spinner" aria-hidden="true" />
                {mode === 'recover' ? 'Verifying recovery key...' : 'Synchronizing...'}
              </>
            ) : (
              <>{mode === 'recover' ? 'Recover Account' : 'Establish Secure Channel'}</>
            )}
          </button>

          <div className="login-footer" style={{ justifyContent: 'space-between' }}>
            <span
              role="button"
              tabIndex={0}
              style={{ color: 'var(--accent)', textDecoration: 'underline', cursor: 'pointer' }}
              onClick={() => { setMode(mode === 'recover' ? 'login' : 'recover'); setError(''); }}
              onKeyDown={(e) => e.key === 'Enter' && setMode(mode === 'recover' ? 'login' : 'recover')}
            >
              {mode === 'recover' ? 'Back to login' : 'Use recovery key'}
            </span>
            <span style={{ cursor: 'pointer' }} onClick={onGoToRegister}>
              No quantum node yet? <span style={{ color: 'var(--accent)', textDecoration: 'underline' }}>Forge Identity</span>
            </span>
          </div>
        </form>
      </div>
    </div>
  );
}
