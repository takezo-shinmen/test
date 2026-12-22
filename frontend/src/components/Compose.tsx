import { useState } from 'react';
import { useEmailStore } from '../store/emailStore';
import { useToastStore } from '../store/toastStore';
import * as mail from '../services/emailService';
import './Compose.css';
import './Buttons.css';

const isValidEmail = (email: string) => {
  try {
    mail.parseAddress(email);
    return true;
  } catch {
    return false;
  }
};

export function Compose() {
  const {
    composing,
    composeData,
    setComposeData,
    clearCompose,
    activeAccount,
    setShowAccountSwitcher,
    logout,
  } = useEmailStore();
  const addToast = useToastStore((s) => s.addToast);

  const [errors, setErrors] = useState<{ to?: string; subject?: string; body?: string }>({});
  const [touched, setTouched] = useState<{ to?: boolean }>({});
  const [sending, setSending] = useState(false);

  if (!composing) return null;

  const validateForm = () => {
    const newErrors: { to?: string; subject?: string; body?: string } = {};
    
    if (!composeData.to) {
      newErrors.to = 'Recipient is required';
    } else if (!isValidEmail(composeData.to)) {
      newErrors.to = 'Use name@server';
    }
    
    if (!composeData.subject) {
      newErrors.subject = 'Subject is required';
    }
    
    if (!composeData.body) {
      newErrors.body = 'Message body is required';
    }
    
    return newErrors;
  };

  const handleSend = async () => {
    if (sending) return;
    setTouched({ to: true });
    const validationErrors = validateForm();
    setErrors(validationErrors);
    
    if (Object.keys(validationErrors).length > 0) return;

    if (!activeAccount) {
      setShowAccountSwitcher(true);
      return;
    }

    setSending(true);
    const me = activeAccount.email;
    const attempt = () => mail.send(me, composeData.to, composeData.subject, composeData.body);
    try {
      let result;
      try {
        result = await attempt();
      } catch (e) {
        if (!(e instanceof mail.KeyChanged)) throw e;
        const them = mail.parseAddress(composeData.to).address;
        if (!window.confirm(`The security key for ${them} has CHANGED.\n\nNew fingerprint: ${e.message}\n\nOnly continue if they confirm this fingerprint to you.`)) return;
        mail.trustNewKey(me, them, e.message);
        result = await attempt();
      }
      addToast({ type: result.warning ? 'warning' : 'success', message: result.warning || 'Message sent' });
      clearCompose();
    } catch (e) {
      if (e instanceof mail.AuthError) logout();
      addToast({ type: 'error', message: e instanceof Error ? e.message : 'Failed to send the message.' });
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="compose-overlay" onClick={clearCompose}>
      <div className="compose-modal" onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true" aria-labelledby="compose-title">
        <div className="compose-head">
          <h3 id="compose-title">New Quantum Transmission</h3>
          <button className="close-btn" onClick={clearCompose} aria-label="Close compose">
            ×
          </button>
        </div>
        <div className="compose-form">
          <div>
            <input
              type="text"
              placeholder="name@server"
              value={composeData.to}
              onChange={(e) => {
                setComposeData({ to: e.target.value });
                if (touched.to) {
                  if (!e.target.value) setErrors({ ...errors, to: 'Recipient is required' });
                  else if (!isValidEmail(e.target.value)) setErrors({ ...errors, to: 'Use name@server' });
                  else setErrors({ ...errors, to: undefined });
                }
              }}
              onBlur={() => setTouched({ ...touched, to: true })}
              className={`compose-input ${errors.to ? 'invalid' : ''}`}
              aria-label="Recipient email"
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
        </div>
        <div className="compose-actions">
          <button className="btn-prime" onClick={handleSend} disabled={sending}>
            {sending ? 'Transmitting...' : 'Send Transmission'}
          </button>
          <button className="btn-ghost" onClick={clearCompose}>
            Cancel
          </button>
        </div>
      </div>
    </div>
  );
}