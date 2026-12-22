import { useState } from 'react';
import { MatrixRain } from './MatrixRain';
import * as mail from '../services/emailService';
import { DEFAULT_SERVER } from '../services/server';
import './Login.css';

interface RegisterProps {
  onRegisterSuccess: (r: { address: string; fingerprint: string }) => void;
  onGoToLogin: () => void;
}

export function Register({ onRegisterSuccess, onGoToLogin }: RegisterProps) {
  const [formData, setFormData] = useState({ username: '', password: '' });
  const [showPassword, setShowPassword] = useState(false);
  const [registering, setRegistering] = useState(false);
  const [error, setError] = useState('');
  const [created, setCreated] = useState<{ address: string; fingerprint: string; recoveryKey: string } | null>(null);

  const handleChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setFormData((prev) => ({ ...prev, [e.target.name]: e.target.value }));
    setError('');
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!formData.username || !formData.password) {
      setError('All fields are required');
      return;
    }
    setRegistering(true);
    const address = formData.username.includes('@') ? formData.username : `${formData.username}@${DEFAULT_SERVER}`;
    try {
      setCreated(await mail.register(address, formData.password));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Registration failed');
      setRegistering(false);
    }
  };

  if (created) {
    return (
      <div className="login-page">
        <MatrixRain />
        <div className="login-container">
          <div className="login-header">
            <p className="brand-name"><span className="brand-q">Quantum</span> Protocol</p>
            <h1 className="login-title">SAVE YOUR RECOVERY KEY</h1>
            <p className="login-subtitle">This is the only way to recover your account if you forget your password</p>
          </div>
          <div className="login-form glass">
            <div className="form-group">
              <label className="form-label">Recovery Key for {created.address}</label>
              <code data-testid="recovery-key" style={{ wordBreak: 'break-all', display: 'block', padding: '0.75rem', background: 'rgba(0,0,0,0.4)', borderRadius: 6 }}>
                {created.recoveryKey}
              </code>
              <span className="form-label" style={{ marginTop: '0.5rem', display: 'block' }}>
                Store it offline. The server cannot recover your mail without it.
              </span>
            </div>
            <button
              className="login-btn"
              onClick={() => onRegisterSuccess({ address: created.address, fingerprint: created.fingerprint })}
            >
              I saved my recovery key — enter mailbox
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
          <h1 className="login-title">NODE CREATION</h1>
          <p className="login-subtitle">Generate your post-quantum identity</p>
        </div>

        <form className="login-form glass" onSubmit={handleSubmit} aria-label="Register form">
          <div className="form-group">
            <label className="form-label" htmlFor="username">Quantum Alias</label>
            <input
              type="text"
              id="username"
              name="username"
              className="form-input"
              placeholder={`name  (your address: name@${DEFAULT_SERVER})`}
              value={formData.username}
              onChange={handleChange}
              autoComplete="username"
              aria-required="true"
            />
          </div>

          <div className="form-group">
            <label className="form-label" htmlFor="password">Decoherence Key</label>
            <div className="password-wrapper">
              <input
                type={showPassword ? 'text' : 'password'}
                id="password"
                name="password"
                className="form-input"
                placeholder="At least 12 characters"
                value={formData.password}
                onChange={handleChange}
                autoComplete="new-password"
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
            className={`login-btn ${registering ? 'authenticating' : ''}`}
            disabled={registering}
            aria-busy={registering}
          >
            {registering ? (
              <>
                <span className="sync-spinner" aria-hidden="true" />
                Generating Quantum Identity...
              </>
            ) : (
              <>Forge Quantum Identity</>
            )}
          </button>

          <div className="login-footer" onClick={onGoToLogin} aria-hidden="false">
            <span>Already have a node?</span>
            <span style={{ color: 'var(--accent)', marginLeft: '0.25rem', textDecoration: 'underline' }}>Access Terminal</span>
          </div>
        </form>
      </div>
    </div>
  );
}
