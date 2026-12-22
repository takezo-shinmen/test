import { useEmailStore } from '../store/emailStore';
import { useToastStore } from '../store/toastStore';
import * as mail from '../services/emailService';
import './EmailDetail.css';
import './Buttons.css';

export function EmailDetail() {
  const { selectedEmail, setSelectedEmail, deleteEmail, setComposeData, setComposing, activeAccount, logout, preferences } = useEmailStore();
  const addToast = useToastStore((s) => s.addToast);

  if (!selectedEmail) return null;

  const originalBody = selectedEmail.body || selectedEmail.preview;
  const replySubject = selectedEmail.subject.startsWith('Re:') ? selectedEmail.subject : `Re: ${selectedEmail.subject}`;

  const handleReply = () => {
    setComposeData({
      to: selectedEmail.from,
      subject: replySubject,
      body: `\n\n--- Original Message ---\nFrom: ${selectedEmail.from}\nDate: ${selectedEmail.time}\n\n${originalBody}`,
    });
    setComposing(true);
    setSelectedEmail(null);
  };

  const handleReplyAll = () => {
    const me = activeAccount?.email;
    const base = selectedEmail.folder === 'sent'
      ? [...(selectedEmail.recipients || []), selectedEmail.to || '']
      : [selectedEmail.from, ...(selectedEmail.recipients || [])];
    const list = [...new Set(base.map((x) => x.trim().toLowerCase()).filter((x) => x && x !== me))];
    setComposeData({
      to: list.join(', ') || selectedEmail.from,
      subject: replySubject,
      body: `\n\n--- Original Message ---\nFrom: ${selectedEmail.from}\nTo: ${selectedEmail.to || ''}\nDate: ${selectedEmail.time}\n\n${originalBody}`,
    });
    setComposing(true);
    setSelectedEmail(null);
  };

  const handleForward = () => {
    setComposeData({
      to: '',
      subject: selectedEmail.subject.startsWith('Fwd:') ? selectedEmail.subject : `Fwd: ${selectedEmail.subject}`,
      body: `\n\n--- Forwarded Message ---\nFrom: ${selectedEmail.from}\nDate: ${selectedEmail.time}\nSubject: ${selectedEmail.subject}\n\n${originalBody}`,
    });
    setComposing(true);
    setSelectedEmail(null);
  };

  const handleDelete = async () => {
    if (!activeAccount) return;
    if (preferences.confirmDelete && !window.confirm('Delete this message from your mailbox? Copies held by other people or IPFS nodes cannot be erased.')) return;
    try {
      await mail.deleteEmail(activeAccount.email, selectedEmail.id);
      deleteEmail(selectedEmail.id);
    } catch (e) {
      if (e instanceof mail.AuthError) logout();
      addToast({ type: 'error', message: e instanceof Error ? e.message : 'Failed to delete the email.' });
    }
  };

  const handleAccept = async () => {
    if (!activeAccount) return;
    try {
      await mail.acceptRequest(activeAccount.email, selectedEmail.id, selectedEmail.from);
      deleteEmail(selectedEmail.id);
      addToast({ type: 'success', message: `${selectedEmail.from} moved to Inbox` });
    } catch (e) {
      if (e instanceof mail.AuthError) logout();
      addToast({ type: 'error', message: e instanceof Error ? e.message : 'Could not accept message' });
    }
  };

  const handleBlock = async () => {
    if (!activeAccount) return;
    try {
      await mail.blockSender(activeAccount.email, selectedEmail.from);
      addToast({ type: 'success', message: `Blocked ${selectedEmail.from}. New mail from them will be rejected.` });
    } catch (e) {
      if (e instanceof mail.AuthError) logout();
      addToast({ type: 'error', message: e instanceof Error ? e.message : 'Could not block sender' });
    }
  };

  const download = (att: NonNullable<typeof selectedEmail.attachments>[number]) => {
    const url = URL.createObjectURL(new Blob([att.data.buffer as ArrayBuffer], { type: att.mime }));
    const a = document.createElement('a');
    a.href = url;
    a.download = att.name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <div className="detail-overlay" onClick={() => setSelectedEmail(null)} role="dialog" aria-modal="true" aria-labelledby="email-subject">
      <div className="detail glass" onClick={(e) => e.stopPropagation()} role="document">
        <div className="det-head">
          <button className="back-btn" onClick={() => setSelectedEmail(null)} aria-label="Close email">
            ← Back
          </button>
          <h3 id="email-subject">{selectedEmail.subject}</h3>
        </div>
        <div className="det-meta">
          <span>From: <strong>{selectedEmail.from}</strong></span>
          {selectedEmail.to && <span> · To: {selectedEmail.to}</span>}
          {selectedEmail.folder === 'requests' && <span> · <strong>Requests</strong></span>}
          {selectedEmail.senderFingerprint && <span> · key {selectedEmail.senderFingerprint}</span>}
        </div>
        <div className="det-body">
          {selectedEmail?.encrypted && (
            <p className="qkd-badge" role="status">
              {selectedEmail.verified ? '🔐 Post-Quantum Encrypted & Signature Verified' : '⚠ Not verified'}
            </p>
          )}
          <p style={{ whiteSpace: 'pre-wrap' }}>{(selectedEmail?.body || selectedEmail?.preview)}</p>
          {selectedEmail.attachments && selectedEmail.attachments.length > 0 && (
            <div className="det-attachments" style={{ marginTop: '1rem' }}>
              <strong>Attachments (decrypted in your browser)</strong>
              <ul>
                {selectedEmail.attachments.map((att, i) => (
                  <li key={i}>
                    <button className="btn-ghost sm" onClick={() => download(att)}>
                      ⬇ {att.name} ({Math.ceil(att.size / 1024)} KB)
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
        <div className="det-actions">
          <button className="btn-prime sm" onClick={handleReply} aria-label="Reply to email">Reply</button>
          <button className="btn-ghost sm" onClick={handleReplyAll} aria-label="Reply to all">Reply All</button>
          <button className="btn-ghost sm" onClick={handleForward} aria-label="Forward email">Forward</button>
          {selectedEmail.folder === 'requests' && (
            <button className="btn-prime sm" onClick={handleAccept} aria-label="Accept request">Accept</button>
          )}
          {selectedEmail.folder !== 'sent' && (
            <button className="btn-ghost sm" onClick={handleBlock} aria-label="Block sender">Block sender</button>
          )}
          <button className="btn-danger sm" onClick={handleDelete} aria-label="Delete email">Delete</button>
        </div>
      </div>
    </div>
  );
}
