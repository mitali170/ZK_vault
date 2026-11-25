import { useEffect, useState } from 'react';
import {
  ChartBar,
  CheckCircle2,
  Download,
  FileCheck2,
  KeyRound,
  Lock,
  LogOut,
  PlusCircle,
  RefreshCw,
  Share2,
  ShieldCheckIcon,
  Trash2,
  X,
} from 'lucide-react';
import {
  clearSession,
  authorizeDownload,
  createItem,
  deleteItem,
  fetchAuditLogs,
  fetchItems,
  fetchOwnedShares,
  fetchSecuritySummary,
  fetchSharedItems,
  getSession,
  login,
  logout,
  register,
  revokeShare,
  saveSession,
  shareItem,
  verifyAuditChain,
  verifyProof,
} from './utils/api.js';
import {
  decryptBufferPackage,
  decryptText,
  encryptedDataHash,
  encryptBufferPackage,
  unwrapRawFileKey,
  wrapRawFileKey,
} from './utils/crypto.js';

const formField = 'rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none focus:ring-2 focus:ring-cyan-500/20';
const buttonBase = 'inline-flex items-center justify-center gap-2 rounded-lg px-3 py-2 text-sm font-semibold transition disabled:cursor-not-allowed disabled:opacity-60';
const primaryButton = `${buttonBase} bg-cyan-400 text-slate-950 hover:bg-cyan-300`;
const quietButton = `${buttonBase} border border-slate-700 bg-slate-900 text-slate-200 hover:border-cyan-400`;
const dangerButton = `${buttonBase} bg-rose-500 text-white hover:bg-rose-400`;

const getActorId = (log) => {
  if (!log?.actorUserId) return '';
  if (typeof log.actorUserId === 'string') return log.actorUserId;
  return log.actorUserId._id || log.actorUserId.id || '';
};

function App() {
  const [user, setUser] = useState(getSession());
  const [view, setView] = useState('login');
  const [authState, setAuthState] = useState({ name: '', email: '', password: '' });
  const [vaultState, setVaultState] = useState({ title: '', category: '', secret: '', attachment: null });
  const [vaultKey, setVaultKey] = useState('');
  const [shareState, setShareState] = useState({ itemId: '', recipientEmail: '', passphrase: '', ownerPassword: '' });
  const [items, setItems] = useState([]);
  const [sharedItems, setSharedItems] = useState([]);
  const [ownedShares, setOwnedShares] = useState([]);
  const [summary, setSummary] = useState(null);
  const [auditLogs, setAuditLogs] = useState([]);
  const [revealed, setRevealed] = useState({});
  const [deleteConfirm, setDeleteConfirm] = useState({ itemId: '', password: '' });
  const [downloadConfirm, setDownloadConfirm] = useState({ itemId: '', password: '', passphrase: '' });
  const [result, setResult] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (user) {
      refreshData();
    }
  }, [user]);

  useEffect(() => {
    if (!error && !result) return undefined;
    const timeout = setTimeout(() => {
      setError('');
      setResult('');
    }, 5000);
    return () => clearTimeout(timeout);
  }, [error, result]);

  const refreshData = async () => {
    try {
      const [ownedResult, sharedResult, sharesResult, securityResult, logsResult] = await Promise.allSettled([
        fetchItems(),
        fetchSharedItems(),
        fetchOwnedShares(),
        fetchSecuritySummary(),
        fetchAuditLogs(),
      ]);

      const owned = ownedResult.status === 'fulfilled' ? ownedResult.value : [];
      const shared = sharedResult.status === 'fulfilled' ? sharedResult.value : [];
      const shares = sharesResult.status === 'fulfilled' ? sharesResult.value : [];
      const security = securityResult.status === 'fulfilled' ? securityResult.value : null;
      const logs = logsResult.status === 'fulfilled' ? logsResult.value : [];

      setItems(owned);
      setSharedItems(shared);
      setOwnedShares(shares);
      setSummary(security);
      setAuditLogs(logs.filter((log) => getActorId(log) === user?.id));
      setView('dashboard');

      const failedRequired = ownedResult.status === 'rejected';
      if (failedRequired) {
        throw ownedResult.reason;
      }
    } catch (err) {
      setError(err.message);
    }
  };

  const handleAuthChange = (key) => (event) => {
    setAuthState((prev) => ({ ...prev, [key]: event.target.value }));
  };

  const handleVaultChange = (key) => (event) => {
    const value = key === 'attachment' ? event.target.files?.[0] || null : event.target.value;
    setVaultState((prev) => ({ ...prev, [key]: value }));
  };

  const authenticate = async (event) => {
    event.preventDefault();
    setLoading(true);
    setError('');
    try {
      const data = view === 'login'
        ? await login(authState.email, authState.password)
        : await register(authState.name, authState.email, authState.password);
      setItems([]);
      setSharedItems([]);
      setOwnedShares([]);
      setAuditLogs([]);
      setSummary(null);
      setRevealed({});
      saveSession(data.user, data.token);
      setUser(data.user);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleSaveVault = async (event) => {
    event.preventDefault();
    setLoading(true);
    setError('');
    setResult('');

    try {
      if (!vaultState.title || !vaultState.category) throw new Error('Title and category are required');
      if (!vaultState.secret && !vaultState.attachment) throw new Error('Enter a secret or select a file');
      if (!vaultKey) throw new Error('Enter a vault passphrase to wrap the file key');

      const file = vaultState.attachment;
      const plainBuffer = file
        ? await file.arrayBuffer()
        : new TextEncoder().encode(vaultState.secret).buffer;
      if (plainBuffer.byteLength > 20 * 1024 * 1024) throw new Error('File must be 20 MB or smaller');

      const encrypted = await encryptBufferPackage(plainBuffer, vaultKey);
      await createItem({
        title: vaultState.title,
        category: vaultState.category,
        originalFileName: file?.name || `${vaultState.title}.txt`,
        mimeType: file?.type || 'text/plain',
        size: plainBuffer.byteLength,
        encryptedSize: encrypted.encryptedSize,
        kind: file ? 'file' : 'secret',
        encryptedData: encrypted.encryptedData,
        iv: encrypted.iv,
        wrappedKey: encrypted.wrappedKey,
        keyIv: encrypted.keyIv,
        keySalt: encrypted.keySalt,
        fileHash: encrypted.fileHash,
      });

      setVaultState({ title: '', category: '', secret: '', attachment: null });
      setResult('Encrypted upload complete. The server received ciphertext and wrapped key material only.');
      await refreshData();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleReveal = async (item) => {
    if (revealed[item._id]) {
      setRevealed((prev) => ({ ...prev, [item._id]: undefined }));
      return;
    }
    if (!vaultKey) {
      setError('Enter the passphrase that wraps this item key');
      return;
    }
    try {
      const text = await decryptText(item, vaultKey);
      setRevealed((prev) => ({ ...prev, [item._id]: text }));
      setError('');
    } catch {
      setError('Unable to decrypt with that passphrase');
    }
  };

  const handleDownload = async (item, password, passphrase) => {
    if (!passphrase) {
      setError(item.accessType === 'shared'
        ? 'Enter the recipient unlock passphrase for this shared file'
        : 'Enter the vault passphrase for this file');
      return;
    }
    if (!password) {
      setError('Enter your account password to download this file');
      return;
    }
    try {
      await authorizeDownload(item._id, password);
      const decrypted = await decryptBufferPackage(item, passphrase);
      const blob = new Blob([decrypted], { type: item.mimeType });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = item.originalFileName;
      anchor.click();
      URL.revokeObjectURL(url);
      setDownloadConfirm({ itemId: '', password: '', passphrase: '' });
      setError('');
    } catch (err) {
      setError(err.message === 'Invalid password'
        ? 'Invalid account password for the signed-in user.'
        : 'Download failed. Check the account password and unlock passphrase.');
    }
  };

  const handleShare = async (event) => {
    event.preventDefault();
    setLoading(true);
    setError('');
    try {
      const item = items.find((candidate) => candidate._id === shareState.itemId);
      if (!item) throw new Error('Select an owned item to share');
      if (!vaultKey || !shareState.passphrase || !shareState.ownerPassword) {
        throw new Error('Enter your vault passphrase, account password, and recipient unlock passphrase');
      }

      const rawKey = await unwrapRawFileKey(item, vaultKey);
      const wrappedForRecipient = await wrapRawFileKey(rawKey, shareState.passphrase);
      await shareItem(item._id, {
        recipientEmail: shareState.recipientEmail,
        ownerPassword: shareState.ownerPassword,
        wrappedKey: wrappedForRecipient.wrappedKey,
        keyIv: wrappedForRecipient.keyIv,
        keySalt: wrappedForRecipient.keySalt,
      });
      setShareState({ itemId: '', recipientEmail: '', passphrase: '', ownerPassword: '' });
      setResult('Share created with recipient-specific wrapped key material.');
      await refreshData();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleRevokeShare = async (share) => {
    try {
      await revokeShare(share.itemId, share._id);
      setOwnedShares((prev) => prev.filter((item) => item._id !== share._id));
      setResult(`Access revoked for ${share.recipientEmail}.`);
      await refreshData();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleVerifyProof = async (item) => {
    try {
      const hash = await encryptedDataHash(item);
      const verification = await verifyProof(item._id, hash);
      setResult(`${verification.valid ? 'Verification success' : 'Verification failed'}: SHA-256 ${verification.hashMatches ? 'matches' : 'mismatch'}, Merkle proof ${verification.merkleValid ? 'valid' : 'invalid'}. Timestamp type: ${verification.timestampType}.`);
      await refreshData();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleVerifyAudit = async () => {
    try {
      const verification = await verifyAuditChain();
      setResult(verification.valid
        ? `Audit chain valid. Records checked: ${verification.checked}.`
        : `Audit chain invalid at sequence ${verification.sequence}. Expected ${verification.expectedHash}, actual ${verification.actualHash}.`);
      await refreshData();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleDeleteItem = async (itemId, password) => {
    try {
      if (!password) throw new Error('Enter your account password to delete this file');
      await deleteItem(itemId, password);
      setItems((prev) => prev.filter((item) => item._id !== itemId));
      setDeleteConfirm({ itemId: '', password: '' });
      setResult('Item deleted and active shares revoked.');
      await refreshData();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleLogout = async () => {
    try {
      await logout();
    } catch {
      // Local logout must still clear bearer token if the server is unavailable.
    }
    clearSession();
    setUser(null);
    setItems([]);
    setSharedItems([]);
    setOwnedShares([]);
    setAuditLogs([]);
    setSummary(null);
    setRevealed({});
    setDeleteConfirm({ itemId: '', password: '' });
    setDownloadConfirm({ itemId: '', password: '', passphrase: '' });
    setVaultKey('');
    setView('login');
  };

  if (!user) {
    return (
      <>
        <Toast
          message={error || result}
          type={error ? 'error' : 'success'}
          onClose={() => {
            setError('');
            setResult('');
          }}
        />
        <div className="mx-auto flex min-h-screen max-w-md items-center px-4 py-12">
          <div className="w-full rounded-lg border border-slate-800 bg-slate-950/90 p-6 shadow-glow">
            <div className="mb-6 text-center">
              <div className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-lg bg-cyan-400 text-slate-950">
                <Lock className="h-5 w-5" />
              </div>
              <h1 className="text-2xl font-semibold text-slate-100">Secure Valt</h1>
              <p className="mt-2 text-sm text-slate-400">Client-side encrypted vault storage.</p>
            </div>
            <form onSubmit={authenticate} className="grid gap-3">
              {view === 'register' && <input className={formField} placeholder="Full name" value={authState.name} onChange={handleAuthChange('name')} />}
              <input className={formField} placeholder="Email address" type="email" value={authState.email} onChange={handleAuthChange('email')} />
              <input className={formField} placeholder="Password" type="password" value={authState.password} onChange={handleAuthChange('password')} />
              <button type="submit" disabled={loading} className={primaryButton}>{loading ? 'Please wait...' : view === 'login' ? 'Sign in' : 'Create account'}</button>
            </form>
            <button type="button" onClick={() => setView(view === 'login' ? 'register' : 'login')} className="mt-4 text-sm font-semibold text-cyan-300 hover:text-cyan-200">
              {view === 'login' ? 'Create an account' : 'Already have an account?'}
            </button>
          </div>
        </div>
      </>
    );
  }

  return (
    <div className="mx-auto w-full max-w-7xl px-4 py-6">
      <Toast
        message={error || result}
        type={error ? 'error' : 'success'}
        onClose={() => {
          setError('');
          setResult('');
        }}
      />
      <header className="mb-5 flex flex-col gap-3 border-b border-slate-800 pb-5 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <p className="text-xs uppercase tracking-[0.2em] text-cyan-300">Secure Valt</p>
          <h1 className="mt-1 text-3xl font-semibold text-slate-100">Zero-knowledge vault</h1>
          <p className="text-sm text-slate-400">Signed-in as {user.name}. Application timestamps are local, not independent external timestamps.</p>
        </div>
        <div className="flex gap-2">
          <button onClick={refreshData} className={quietButton}><RefreshCw className="h-4 w-4" />Refresh</button>
          <button onClick={handleLogout} className={quietButton}><LogOut className="h-4 w-4" />Sign out</button>
        </div>
      </header>

      <section className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        {[
          ['Total files', summary?.totalFiles ?? items.length],
          ['Encrypted files', summary?.encryptedFiles ?? items.length],
          ['Proofs', summary?.proofCount ?? 0],
          ['Active shares', summary?.activeShares ?? 0],
          ['Audit records', summary?.auditCount ?? auditLogs.length],
        ].map(([label, value]) => (
          <div key={label} className="rounded-lg border border-slate-800 bg-slate-950/90 p-4">
            <p className="text-xs uppercase tracking-[0.18em] text-slate-500">{label}</p>
            <p className="mt-2 text-2xl font-semibold text-slate-100">{value}</p>
          </div>
        ))}
      </section>

      <main className="grid gap-5 lg:grid-cols-[360px_1fr]">
        <div className="space-y-5">
          <section className="rounded-lg border border-slate-800 bg-slate-950/90 p-5">
            <div className="mb-4 flex items-center gap-2 text-slate-100">
              <PlusCircle className="h-5 w-5 text-cyan-300" />
              <h2 className="text-lg font-semibold">Encrypt upload</h2>
            </div>
            <form onSubmit={handleSaveVault} className="grid gap-3">
              <input className={formField} placeholder="Title" value={vaultState.title} onChange={handleVaultChange('title')} />
              <input className={formField} placeholder="Category" value={vaultState.category} onChange={handleVaultChange('category')} />
              <textarea className={formField} rows="4" placeholder="Secret text, optional when a file is selected" value={vaultState.secret} onChange={handleVaultChange('secret')} />
              <input className={formField} placeholder="Vault passphrase" type="password" value={vaultKey} onChange={(event) => setVaultKey(event.target.value)} />
              <input className={formField} type="file" onChange={handleVaultChange('attachment')} />
              <button type="submit" disabled={loading} className={primaryButton}><Lock className="h-4 w-4" />{loading ? 'Working...' : 'Encrypt & Save'}</button>
            </form>
          </section>

          <section className="rounded-lg border border-slate-800 bg-slate-950/90 p-5">
            <div className="mb-4 flex items-center gap-2 text-slate-100">
              <Share2 className="h-5 w-5 text-amber-300" />
              <h2 className="text-lg font-semibold">Share item</h2>
            </div>
            <form onSubmit={handleShare} className="grid gap-3">
              <select className={formField} value={shareState.itemId} onChange={(event) => setShareState((prev) => ({ ...prev, itemId: event.target.value }))}>
                <option value="">Select owned item</option>
                {items.map((item) => <option key={item._id} value={item._id}>{item.title}</option>)}
              </select>
              <input className={formField} placeholder="Recipient email" type="email" value={shareState.recipientEmail} onChange={(event) => setShareState((prev) => ({ ...prev, recipientEmail: event.target.value }))} />
              <input className={formField} placeholder="Your account password" type="password" value={shareState.ownerPassword} onChange={(event) => setShareState((prev) => ({ ...prev, ownerPassword: event.target.value }))} />
              <input className={formField} placeholder="Recipient unlock passphrase" type="password" value={shareState.passphrase} onChange={(event) => setShareState((prev) => ({ ...prev, passphrase: event.target.value }))} />
              <button type="submit" disabled={loading} className={quietButton}><KeyRound className="h-4 w-4" />Create share</button>
            </form>
            <div className="mt-5 border-t border-slate-800 pt-4">
              <p className="mb-3 text-sm font-semibold text-slate-200">Shared by me</p>
              <div className="grid gap-2">
                {ownedShares.map((share) => (
                  <div key={share._id} className="rounded-lg border border-slate-800 bg-slate-900/70 p-3 text-sm">
                    <p className="truncate font-semibold text-slate-100" title={share.originalFileName}>{share.originalFileName}</p>
                    <p className="truncate text-slate-400" title={share.recipientEmail}>To {share.recipientEmail}</p>
                    <div className="mt-3 flex items-center justify-between gap-2">
                      <span className="text-xs text-slate-500">{new Date(share.createdAt).toLocaleString()}</span>
                      <button type="button" onClick={() => handleRevokeShare(share)} className={dangerButton}>Revoke</button>
                    </div>
                  </div>
                ))}
                {!ownedShares.length && <p className="text-sm text-slate-500">No active shares.</p>}
              </div>
            </div>
          </section>

          <section className="rounded-lg border border-slate-800 bg-slate-950/90 p-5">
            <div className="mb-4 flex items-center gap-2 text-slate-100">
              <ShieldCheckIcon className="h-5 w-5 text-emerald-300" />
              <h2 className="text-lg font-semibold">Audit chain</h2>
            </div>
            <p className="mb-3 text-sm text-slate-400">Status: {summary?.auditChain?.valid ? 'VALID' : 'UNKNOWN'}</p>
            <button onClick={handleVerifyAudit} className={quietButton}><FileCheck2 className="h-4 w-4" />Verify chain</button>
          </section>
        </div>

        <div className="space-y-5">
          <ItemList
            title="Owned vault records"
            items={items}
            revealed={revealed}
            onReveal={handleReveal}
            onDownload={handleDownload}
            onVerify={handleVerifyProof}
            onDelete={handleDeleteItem}
            deleteConfirm={deleteConfirm}
            setDeleteConfirm={setDeleteConfirm}
            downloadConfirm={downloadConfirm}
            setDownloadConfirm={setDownloadConfirm}
            canDelete
          />
          <ItemList
            title="Shared with me"
            items={sharedItems}
            revealed={revealed}
            onReveal={handleReveal}
            onDownload={handleDownload}
            onVerify={handleVerifyProof}
            downloadConfirm={downloadConfirm}
            setDownloadConfirm={setDownloadConfirm}
          />
          <section className="rounded-lg border border-slate-800 bg-slate-950/90 p-5">
            <div className="mb-4 flex items-center gap-2 text-slate-100">
              <ChartBar className="h-5 w-5 text-cyan-300" />
              <h2 className="text-lg font-semibold">Recent audit records</h2>
            </div>
            <div className="max-h-72 overflow-auto text-sm">
              {auditLogs.map((log, index) => (
                <div key={log._id} className="grid grid-cols-[70px_1fr] gap-3 border-t border-slate-800 py-2 text-slate-300">
                  <span className="font-mono text-slate-500">#{auditLogs.length - index}</span>
                  <span>{log.eventType} - {new Date(log.timestamp).toLocaleString()}</span>
                </div>
              ))}
              {!auditLogs.length && <p className="text-slate-500">No audit records yet.</p>}
            </div>
          </section>
        </div>
      </main>
    </div>
  );
}

function ItemList({
  title,
  items,
  revealed,
  onReveal,
  onDownload,
  onVerify,
  onDelete,
  deleteConfirm,
  setDeleteConfirm,
  downloadConfirm,
  setDownloadConfirm,
  canDelete = false,
}) {
  return (
    <section className="rounded-lg border border-slate-800 bg-slate-950/90 p-5">
      <h2 className="mb-4 text-lg font-semibold text-slate-100">{title}</h2>
      <div className="grid gap-3">
        {items.map((item) => (
          <div key={item._id} className="rounded-lg border border-slate-800 bg-slate-900/70 p-4">
            <div className="flex flex-col gap-3 xl:flex-row xl:items-start xl:justify-between">
              <div className="min-w-0">
                <p className="truncate font-semibold text-slate-100" title={item.originalFileName}>{item.originalFileName}</p>
                <div className="mt-3 grid gap-2 text-xs text-slate-400 sm:grid-cols-2 lg:grid-cols-3">
                  <Detail label="Title" value={item.title} />
                  <Detail label="Category" value={item.category} />
                  <Detail label="Type" value={item.mimeType || 'application/octet-stream'} />
                  <Detail label="Size" value={formatBytes(item.size)} />
                  <Detail label="Encrypted size" value={formatBytes(item.encryptedSize)} />
                  <Detail label="Uploaded" value={new Date(item.createdAt).toLocaleString()} />
                  <Detail label="Access" value={item.accessType} />
                  <Detail label="Proof" value={item.proof ? `${item.proof.timestampType} timestamp` : 'Missing'} />
                </div>
                {revealed[item._id] && <pre className="mt-3 max-h-40 overflow-auto whitespace-pre-wrap rounded-lg bg-slate-950 p-3 text-sm text-slate-200">{revealed[item._id]}</pre>}
              </div>
              <div className="flex flex-wrap gap-2 xl:justify-end">
                {item.kind === 'secret' && <button onClick={() => onReveal(item)} className={quietButton}><KeyRound className="h-4 w-4" />{revealed[item._id] ? 'Hide' : 'Reveal'}</button>}
                <button
                    onClick={() => setDownloadConfirm({ itemId: item._id, password: '', passphrase: '' })}
                  className={quietButton}
                >
                  <Download className="h-4 w-4" />Download
                </button>
                <button onClick={() => onVerify(item)} className={quietButton}><FileCheck2 className="h-4 w-4" />Verify</button>
                {canDelete && (
                  <button
                    onClick={() => setDeleteConfirm({ itemId: item._id, password: '' })}
                    className={dangerButton}
                  >
                    <Trash2 className="h-4 w-4" />Delete
                  </button>
                )}
              </div>
            </div>
            {downloadConfirm?.itemId === item._id && (
              <form
                onSubmit={(event) => {
                  event.preventDefault();
                  onDownload(item, downloadConfirm.password, downloadConfirm.passphrase);
                }}
                className="mt-4 grid gap-2 border-t border-slate-800 pt-4 sm:grid-cols-[1fr_1fr_auto_auto] sm:items-center"
              >
                <input
                  className={formField}
                  type="password"
                  placeholder={item.accessType === 'shared' ? 'Recipient unlock passphrase' : 'Vault passphrase'}
                  value={downloadConfirm.passphrase}
                  onChange={(event) => setDownloadConfirm((prev) => ({ ...prev, passphrase: event.target.value }))}
                  autoFocus
                />
                <input
                  className={formField}
                  type="password"
                  placeholder="Account password required to download"
                  value={downloadConfirm.password}
                  onChange={(event) => setDownloadConfirm((prev) => ({ ...prev, password: event.target.value }))}
                />
                <button type="submit" className={primaryButton}><Download className="h-4 w-4" />Confirm download</button>
                <button type="button" className={quietButton} onClick={() => setDownloadConfirm({ itemId: '', password: '', passphrase: '' })}>Cancel</button>
              </form>
            )}
            {canDelete && deleteConfirm?.itemId === item._id && (
              <form
                onSubmit={(event) => {
                  event.preventDefault();
                  onDelete(item._id, deleteConfirm.password);
                }}
                className="mt-4 flex flex-col gap-2 border-t border-slate-800 pt-4 sm:flex-row sm:items-center"
              >
                <input
                  className={`${formField} flex-1`}
                  type="password"
                  placeholder="Account password required to delete"
                  value={deleteConfirm.password}
                  onChange={(event) => setDeleteConfirm((prev) => ({ ...prev, password: event.target.value }))}
                  autoFocus
                />
                <button type="submit" className={dangerButton}><Trash2 className="h-4 w-4" />Confirm delete</button>
                <button type="button" className={quietButton} onClick={() => setDeleteConfirm({ itemId: '', password: '' })}>Cancel</button>
              </form>
            )}
          </div>
        ))}
        {!items.length && <p className="rounded-lg border border-dashed border-slate-700 p-5 text-center text-sm text-slate-500">No records here yet.</p>}
      </div>
    </section>
  );
}

const formatBytes = (bytes = 0) => {
  if (!bytes) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  const unitIndex = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / (1024 ** unitIndex)).toFixed(unitIndex === 0 ? 0 : 1)} ${units[unitIndex]}`;
};

function Detail({ label, value }) {
  return (
    <div className="min-w-0">
      <span className="block uppercase tracking-[0.16em] text-slate-600">{label}</span>
      <span className="block truncate text-slate-300" title={String(value)}>{value}</span>
    </div>
  );
}

function Toast({ message, type, onClose }) {
  if (!message) return null;

  const isError = type === 'error';

  return (
    <div className="fixed right-4 top-4 z-50 flex max-w-md items-start gap-3 rounded-lg border border-slate-700 bg-slate-950 px-4 py-3 text-sm text-slate-100 shadow-glow">
      <div className={`mt-0.5 ${isError ? 'text-rose-300' : 'text-emerald-300'}`}>
        {isError ? <X className="h-5 w-5" /> : <CheckCircle2 className="h-5 w-5" />}
      </div>
      <p className="min-w-0 flex-1 leading-5">{message}</p>
      <button
        type="button"
        onClick={onClose}
        className="rounded-md p-1 text-slate-400 transition hover:bg-slate-800 hover:text-slate-100"
        aria-label="Close notification"
      >
        <X className="h-4 w-4" />
      </button>
    </div>
  );
}

export default App;
