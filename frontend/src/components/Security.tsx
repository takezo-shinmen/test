import { useState, useEffect } from 'react';
import { useEmailStore } from '../store/emailStore';
import { toast } from '../store/toastStore';
import './Security.css';

export function Security() {
  const {
    showSecurity,
    setShowSecurity,
    security,
    updatePassword,
    clearAllData,
    activeAccount,
  } = useEmailStore();

  const [clearData, setClearData] = useState(false);
  const [showChangePassword, setShowChangePassword] = useState(false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [passwordError, setPasswordError] = useState('');
  const [changingPassword, setChangingPassword] = useState(false);

  useEffect(() => {
  }, [security]);

  useEffect(() => {
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setShowSecurity(false);
    };
    window.addEventListener('keydown', handleEsc);
    return () => window.removeEventListener('keydown', handleEsc);
  }, [setShowSecurity]);

  if (!showSecurity) return null;

  const handleOverlayClick = (e: React.MouseEvent) => {
    if (e.target === e.currentTarget) setShowSecurity(false);
  };

  const handlePasswordChange = async () => {
    setPasswordError('');
    
    if (!currentPassword || !newPassword || !confirmPassword) {
      setPasswordError('All fields are required');
      return;
    }
    
    if (newPassword !== confirmPassword) {
      setPasswordError('New keys do not match');
      return;
    }
    
    if (newPassword.length < 12) {
      setPasswordError('Key must be at least 12 characters');
      return;
    }
    
    setChangingPassword(true);
    const result = await updatePassword(currentPassword, newPassword);
    setChangingPassword(false);

    if (result.success) {
      toast.success('Decoherence key updated successfully');
      setShowChangePassword(false);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
    } else {
      setPasswordError(result.error || 'Current key is incorrect');
    }
  };

  const handleClearData = () => {
    if (clearData) {
      clearAllData();
    }
  };

  return (
    <>
      <div className="sec-overlay" onClick={handleOverlayClick} role="dialog" aria-modal="true" aria-labelledby="sec-title">
        <div className="sec-modal glass">
          <div className="sec-header">
            <div className="sec-title-row">
              <span className="sec-icon">◉</span>
              <h2 id="sec-title">Quantum Security</h2>
            </div>
            <button className="sec-close" onClick={() => setShowSecurity(false)} aria-label="Close">×</button>
          </div>

          <div className="sec-content">
            <section className="sec-section">
              <div className="sec-section-header">
                <span className="section-icon">🔐</span>
                <h3>Encryption Status</h3>
              </div>
              
              <div className="encryption-card">
                <div className="enc-status">
                  <div className="enc-badge active">
                    <span className="enc-icon">◈</span>
                    <span>Post-Quantum Encrypted</span>
                  </div>
                </div>
                <div className="enc-details">
                  {['Key encapsulation: ML-KEM-768 (replaces RSA)', 'Signatures: ML-DSA-65 (replaces RSA)',
                    'Message encryption: AES-256-GCM', 'Encrypted and decrypted in your browser'].map((t) => (
                    <span className="enc-detail-item" key={t}><span className="det-icon">◉</span>{t}</span>
                  ))}
                </div>
              </div>
            </section>

            <section className="sec-section">
              <div className="sec-section-header">
                <span className="section-icon">🛡</span>
                <h3>Key Fingerprint</h3>
              </div>
              <div className="fingerprint-card">
                <div className="fingerprint-label">PQC Identity</div>
                <code className="fingerprint-hash">
                  {activeAccount?.fingerprint || 'Not available'}
                </code>
                <div className="fingerprint-sub">
                  ML-KEM-768 · ML-DSA-65
                </div>
              </div>
            </section>

            <section className="sec-section">
              <div className="sec-section-header">
                <span className="section-icon">🔑</span>
                <h3>Authentication</h3>
              </div>
              
              <div className="sec-item">
                <div className="sec-item-info">
                  <span className="sec-item-label">Change Decoherence Key</span>
                  <span className="sec-item-desc">Update your access token</span>
                </div>
                <button
                  className="sec-action-btn"
                  onClick={() => setShowChangePassword(!showChangePassword)}
                >
                  {showChangePassword ? 'Cancel' : 'Change'}
                </button>
              </div>

              {showChangePassword && (
                <div className="password-change-form">
                  <div className="form-field">
                    <label>Current Key</label>
                    <input
                      type="password"
                      value={currentPassword}
                      onChange={(e) => setCurrentPassword(e.target.value)}
                      placeholder="Enter current decoherence key"
                    />
                  </div>
                  <div className="form-field">
                    <label>New Key</label>
                    <input
                      type="password"
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                      placeholder="Enter new decoherence key"
                    />
                  </div>
                  <div className="form-field">
                    <label>Confirm New Key</label>
                    <input
                      type="password"
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="Confirm new decoherence key"
                    />
                  </div>
                  {passwordError && (
                    <div className="password-error">{passwordError}</div>
                  )}
                  <button className="sec-btn primary" onClick={handlePasswordChange} disabled={changingPassword}>
                    {changingPassword ? 'Updating…' : 'Update Key'}
                  </button>
                </div>
              )}
            </section>

            <section className="sec-section danger-zone">
              <div className="sec-section-header">
                <span className="section-icon">⚠</span>
                <h3>Danger Zone</h3>
              </div>
              
              <div className="sec-item danger">
                <div className="sec-item-info">
                  <span className="sec-item-label">Clear Local Data</span>
                  <span className="sec-item-desc">Remove all cached quantum states</span>
                </div>
                <button
                  className={`sec-action-btn danger ${clearData ? 'confirm' : ''}`}
                  onClick={handleClearData}
                >
                  {clearData ? 'Confirm Clear' : 'Clear Data'}
                </button>
              </div>

              <label className="danger-confirm">
                <input
                  type="checkbox"
                  checked={clearData}
                  onChange={(e) => setClearData(e.target.checked)}
                />
                <span>I understand this will remove all local app data</span>
              </label>
            </section>

            <section className="sec-section info">
              <div className="security-info-card">
                <span className="info-icon">ℹ</span>
                <div className="info-content">
                  <span className="info-title">Post-Quantum</span>
                  <span className="info-text">
                    Messages are protected with NIST post-quantum algorithms (FIPS 203 and 204)
                    and AES-256. This is software cryptography, not quantum key distribution.
                  </span>
                </div>
              </div>
            </section>
          </div>

          <div className="sec-footer">
            <button className="sec-btn secondary" onClick={() => setShowSecurity(false)}>
              Close
            </button>
          </div>
        </div>
      </div>
    </>
  );
}