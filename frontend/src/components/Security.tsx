import { useState, useEffect } from 'react';
import { useEmailStore } from '../store/emailStore';
import { toast } from '../store/toastStore';
import * as mailService from '../services/emailService';
import { publishChainRecord, registryConfigured } from '../services/registry';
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
  const [servers, setServers] = useState('');
  const [backupAck, setBackupAck] = useState(false);
  const [publishing, setPublishing] = useState(false);
  const [registryMsg, setRegistryMsg] = useState('');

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

            <section className="sec-section">
              <div className="sec-section-header">
                <span className="section-icon">☁</span>
                <h3>Backup Servers & On-Chain Identity</h3>
              </div>
              <div className="security-info-card">
                <span className="info-icon">⚠</span>
                <div className="info-content">
                  <span className="info-title">Backup servers see metadata</span>
                  <span className="info-text">
                    A backup server stores an encrypted copy of your vault and mailbox. It cannot read
                    message contents, but it can see your account name, IP address, and who you exchange
                    mail with, when and roughly how much. Only add a server you trust. Publishing signs
                    the server list with your ML-DSA key and registers your encrypted vault there with
                    a separate login key for that server. Password changes are not yet copied to
                    existing backup accounts, so re-provision after changing your password.
                  </span>
                </div>
              </div>
              <div className="form-field">
                <label>Backup server URLs (one per line, HTTPS; your own server is included automatically)</label>
                <textarea
                  rows={2}
                  value={servers}
                  onChange={(e) => setServers(e.target.value)}
                  placeholder={'https://backup.example.com\nhttp://localhost:8001'}
                  aria-label="Backup server URLs"
                />
              </div>
              <label className="danger-confirm">
                <input type="checkbox" checked={backupAck} onChange={(e) => setBackupAck(e.target.checked)} />
                <span>I understand the backup server can see my account and mail metadata</span>
              </label>
              <button
                className="sec-btn primary"
                disabled={!backupAck || publishing || !activeAccount}
                onClick={async () => {
                  if (!activeAccount) return;
                  setPublishing(true);
                  try {
                    const list = servers.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
                    const r = await mailService.publishServerList(activeAccount.email, list);
                    const errors: string[] = [];
                    let provisioned = 0;
                    for (const url of list) {
                      try {
                        await mailService.provisionBackup(activeAccount.email, url);
                        provisioned++;
                      } catch (e) {
                        errors.push(`${url}: ${e instanceof Error ? e.message : 'failed'}`);
                      }
                    }
                    toast.success(`Signed server list v${r.version} published (${r.cid.slice(0, 12)}…); ${provisioned} backup account(s) ready`);
                    if (errors.length) toast.error(`Backup setup issues: ${errors.join('; ')}`);
                    if (registryConfigured() && (window as unknown as { ethereum?: unknown }).ethereum) {
                      const provider = window as unknown as { ethereum: { request: (a: { method: string }) => Promise<string[]> } };
                      const [owner] = await provider.ethereum.request({ method: 'eth_requestAccounts' });
                      const proof = await mailService.registryProof(activeAccount.email, owner, r.cid);
                      const hash = await publishChainRecord(activeAccount.email, {
                        keyBundleCid: proof.keyBundleCid, serverListCid: proof.serverListCid,
                        proof: proof.proof as `0x${string}`,
                      }, Math.max(1, r.version));
                      setRegistryMsg(`On-chain record transaction: ${hash}`);
                    }
                  } catch (e) {
                    toast.error(e instanceof Error ? e.message : 'Could not publish server list');
                  } finally {
                    setPublishing(false);
                  }
                }}
              >
                {publishing ? 'Publishing…' : 'Sign, publish & provision backups'}
              </button>
              {registryMsg && <div className="fingerprint-sub" style={{ wordBreak: 'break-all' }}>{registryMsg}</div>}
              <div className="fingerprint-sub">
                Wallet signatures (Sepolia registry) are secp256k1 and not post-quantum; the signed
                ML-DSA server list and key bundle referenced by CID remain the post-quantum identity.
              </div>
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
                    Messages use ML-KEM-768 (FIPS 203), ML-DSA-65 (FIPS 204) and AES-256-GCM entirely
                    in your browser. This is post-quantum software cryptography, not quantum key
                    distribution. The browser library (@noble/post-quantum) is not independently
                    audited. Servers still see metadata (who, when, sizes), IPFS copies held by others
                    cannot be erased, and archive-key theft opens archived mail. External email
                    (Gmail/SMTP) is not supported.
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