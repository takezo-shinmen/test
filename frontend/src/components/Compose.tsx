import { useEffect, useRef, useState } from 'react';
import { useEmailStore } from '../store/emailStore';
import { useToastStore } from '../store/toastStore';
import * as mail from '../services/emailService';
import './Compose.css';
import './Buttons.css';

const parseRecipients = (value: string) => value.split(/[,;]/).map((x) => x.trim()).filter(Boolean);
const isValidEmailList = (value: string) => {
  const list = parseRecipients(value);
  if (!list.length) return false;
  try { list.forEach((x) => mail.parseAddress(x)); return true; } catch { return false; }
};

function playSentSound() {
  try {
    const Ctx = window.AudioContext || (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (!Ctx) return;
    const ctx = new Ctx();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.frequency.value = 660;
    gain.gain.value = 0.04;
    osc.connect(gain).connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.12);
  } catch { /* audio optional */ }
}

export function Compose() {
  const {
    composing,
    composeData,
    setComposeData,
    clearCompose,
    activeAccount,
    setShowAccountSwitcher,
    logout,
    preferences,
  } = useEmailStore();
  const addToast = useToastStore((s) => s.addToast);

  const [errors, setErrors] = useState<{ to?: string; subject?: string; body?: string }>({});
  const [touched, setTouched] = useState<{ to?: boolean }>({});
  const [sending, setSending] = useState(false);
  const [files, setFiles] = useState<File[]>([]);
  const [limits, setLimits] = useState<string>('');
  const fileInput = useRef<HTMLInputElement>(null);
  const draftKey = activeAccount ? `qmail-draft|${activeAccount.email}` : '';

  // Draft auto-save: restore when compose opens, save while typing if enabled.
  useEffect(() => {
    if (!composing || !draftKey) return;
    if (preferences.autoSave) {
      try {
        const saved = JSON.parse(localStorage.getItem(draftKey) || 'null') as { to: string; subject: string; body: string } | null;
        const state = useEmailStore.getState().composeData;
        if (saved && !state.to && !state.subject && !state.body) setComposeData(saved);
      } catch { /* ignore corrupt draft */ }
    }
    if (activeAccount) {
      mail.getLimits(activeAccount.email)
        .then((l) => setLimits(`Body ${Math.round(l.maxMessageBytes / 1024)} KB · Attachments ${Math.round(l.maxAttachmentBytes / 1024)} KB · ${l.maxChunks} chunks`))
        .catch(() => setLimits(''));
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [composing, draftKey]);

  useEffect(() => {
    if (!composing || !draftKey) return;
    if (!preferences.autoSave) {
      try { localStorage.removeItem(draftKey); } catch { /* ignore */ }
      return;
    }
    const t = setTimeout(() => {
      try { localStorage.setItem(draftKey, JSON.stringify(composeData)); } catch { /* ignore */ }
    }, 300);
    return () => clearTimeout(t);
  }, [composing, draftKey, composeData, preferences.autoSave]);

  useEffect(() => {
    if (!composing) { setFiles([]); setErrors({}); setTouched({}); }
  }, [composing]);

  if (!composing) return null;

  const validateForm = () => {
    const newErrors: { to?: string; subject?: string; body?: string } = {};
    if (!composeData.to) newErrors.to = 'Recipient is required';
    else if (!isValidEmailList(composeData.to)) newErrors.to = 'Use Q-Mail addresses like name@server, separated by commas';
    if (!composeData.subject) newErrors.subject = 'Subject is required';
    if (!composeData.body) newErrors.body = 'Message body is required';
    return newErrors;
  };

  const handleSend = async () => {
    if (sending) return;
    setTouched({ to: true });
    const validationErrors = validateForm();
    setErrors(validationErrors);
    if (Object.keys(validationErrors).length > 0) return;
    if (!activeAccount) { setShowAccountSwitcher(true); return; }

    setSending(true);
    const me = activeAccount.email;
    const attempt = () => mail.send(me, composeData.to, composeData.subject, composeData.body, files);
    try {
      let result;
      try {
        result = await attempt();
      } catch (e) {
        if (!(e instanceof mail.KeyChanged)) throw e;
        const [them, fp] = e.message.split('|');
        if (!window.confirm(`The security key for ${them} has CHANGED.\n\nNew fingerprint: ${fp}\n\nOnly continue if they confirm this fingerprint to you.`)) return;
        mail.trustNewKey(me, them, fp);
        result = await attempt();
      }
      addToast({ type: result.warning ? 'warning' : 'success', message: result.warning || 'Message sent' });
      if (preferences.soundEffects) playSentSound();
      try { localStorage.removeItem(draftKey); } catch { /* ignore */ }
      setFiles([]);
      clearCompose();
    } catch (e) {
      if (e instanceof mail.AuthError) logout();
      addToast({ type: 'error', message: e instanceof Error ? e.message : 'Failed to send the message.' });
    } finally {
      setSending(false);
    }
  };

  const cancel = () => {
    try { localStorage.removeItem(draftKey); } catch { /* ignore */ }
    setFiles([]);
    clearCompose();
  };

  return (
    <div className="compose-overlay" onClick={cancel}>
      <div className="compose-modal" onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true" aria-labelledby="compose-title">
        <div className="compose-head">
          <h3 id="compose-title">New Quantum Transmission</h3>
          <button className="close-btn" onClick={cancel} aria-label="Close compose">
            ×
          </button>
        </div>
        <div className="compose-form">
          <div>
            <input
              type="text"
              placeholder="name@server, another@server"
              value={composeData.to}
              onChange={(e) => {
                setComposeData({ to: e.target.value });
                if (touched.to) {
                  if (!e.target.value) setErrors({ ...errors, to: 'Recipient is required' });
                  else if (!isValidEmailList(e.target.value)) setErrors({ ...errors, to: 'Use Q-Mail addresses like name@server, separated by commas' });
                  else setErrors({ ...errors, to: undefined });
                }
              }}
              onBlur={() => setTouched({ ...touched, to: true })}
              className={`compose-input ${errors.to ? 'invalid' : ''}`}
              aria-label="Recipients"
              aria-invalid={!!errors.to}
              aria-describedby={errors.to ? 'to-error' : undefined}
            />
            {errors.to && <div id="to-error" className="validation-error" role="alert">{errors.to}</div>}
          </div>
          <div>
            <input
              type="text"
              placeholder="Subject line..."
              value={composeData.subject}
              onChange={(e) => setComposeData({ subject: e.target.value })}
              className={`compose-input ${errors.subject ? 'invalid' : ''}`}
              aria-label="Email subject"
              aria-invalid={!!errors.subject}
            />
            {errors.subject && <div className="validation-error" role="alert">{errors.subject}</div>}
          </div>
          <div>
            <textarea
              placeholder="Encrypt your message..."
              value={composeData.body}
              onChange={(e) => setComposeData({ body: e.target.value })}
              className={`compose-textarea ${errors.body ? 'invalid' : ''}`}
              rows={8}
              aria-label="Email body"
              aria-invalid={!!errors.body}
            />
            {errors.body && <div className="validation-error" role="alert">{errors.body}</div>}
          </div>
          <div className="compose-attachments">
            <input
              ref={fileInput}
              type="file"
              multiple
              style={{ display: 'none' }}
              onChange={(e) => setFiles(Array.from(e.target.files || []))}
              aria-label="Attach files"
            />
            <button type="button" className="btn-ghost sm" onClick={() => fileInput.current?.click()}>
              📎 Attach files
            </button>
            {files.length > 0 && (
              <span className="compose-file-list">
                {files.map((f) => `${f.name} (${Math.ceil(f.size / 1024)} KB)`).join(', ')}
              </span>
            )}
            {limits && <span className="compose-limits">{limits}</span>}
          </div>
          <div className="compose-limits">
            Only Q-Mail addresses are supported. External email (Gmail, Outlook, SMTP) is not supported.
          </div>
        </div>
        <div className="compose-actions">
          <button className="btn-prime" onClick={handleSend} disabled={sending}>
            {sending ? 'Encrypting & transmitting...' : 'Send Transmission'}
          </button>
          <button className="btn-ghost" onClick={cancel}>
            Cancel
          </button>
        </div>
      </div>
    </div>
  );
}
