import React, { useState, useEffect } from 'react';
import TermsOfService from './components/TermsOfService';
import PrivacyPolicy from './components/PrivacyPolicy';

interface BrowserAccount {
  email: string;
  displayName: string | null;
  isGoogleLinked: boolean;
  hasPassword: boolean;
  signedIn: boolean;
}

function avatarColor(email: string): string {
  const palette = ['#00bcd4', '#ff007f', '#39ff14', '#8b5cf6', '#f59e0b', '#ec4899', '#10b981', '#3b82f6'];
  let hash = 0;
  for (let i = 0; i < email.length; i++) {
    hash = (hash * 31 + email.charCodeAt(i)) >>> 0;
  }
  return palette[hash % palette.length];
}

function accountInitial(acc: { displayName?: string | null; email: string }): string {
  const src = (acc.displayName || acc.email || '?').trim();
  return src.charAt(0).toUpperCase();
}

export default function App() {
  const params = new URLSearchParams(window.location.search);
  const state = params.get('state') || '';
  const stateQuery = state ? '&state=' + encodeURIComponent(state) : '';
  const clientId = params.get('client_id') || '';
  const redirectUri = params.get('redirect_uri') || '';
  const initialMode = params.get('mode') || '';
  const loginHint = params.get('login_hint') || '';
  const currentEmailParam = (params.get('current_email') || '').trim().toLowerCase();

  const [viewMode, setViewMode] = useState<'loading' | 'choose' | 'auth' | 'portal'>('loading');
  const [isRegister, setIsRegister] = useState(false);
  const [email, setEmail] = useState(loginHint);
  const [password, setPassword] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(params.get('error') || '');
  const [success, setSuccess] = useState('');
  const [user, setUser] = useState<BrowserAccount | null>(null);
  const [accounts, setAccounts] = useState<BrowserAccount[]>([]);
  const [manageMode, setManageMode] = useState(false);
  const [showLegal, setShowLegal] = useState<'terms' | 'privacy' | 'none'>('none');

  // Password set/change states
  const [showPasswordForm, setShowPasswordForm] = useState(false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwError, setPwError] = useState('');
  const [pwSuccess, setPwSuccess] = useState('');
  const [pwLoading, setPwLoading] = useState(false);

  // Get localized sci-fi styling/naming based on client app requesting auth
  const getClientDetails = () => {
    if (!clientId) return { name: 'KBS Cloud Identity', theme: 'portal' };
    const lowerId = clientId.toLowerCase();
    if (lowerId.includes('swarm') || lowerId.includes('starswarm')) {
      return { name: 'Star-Swarm Terminal', theme: 'starswarm', subtitle: 'SECURE COMMAND PROTOCOL' };
    }
    if (lowerId.includes('ticker') || lowerId.includes('clash') || lowerId.includes('tickerclash')) {
      return { name: 'Ticker-Clash Market Node', theme: 'ticker-clash', subtitle: 'TRADER CLEARING SYSTEM' };
    }
    return { name: clientId, theme: 'generic', subtitle: 'EXTERNAL CLIENT SSO' };
  };

  const clientInfo = getClientDetails();

  useEffect(() => {
    loadAccountsAndRoute();

    const viewParam = params.get('view');
    if (viewParam === 'privacy') {
      setShowLegal('privacy');
    } else if (viewParam === 'terms') {
      setShowLegal('terms');
    }
  }, []);

  const loadAccountsAndRoute = async () => {
    try {
      const res = await fetch('/api/auth/accounts', { credentials: 'include' });
      const data = await res.json();
      const list: BrowserAccount[] = Array.isArray(data.accounts) ? data.accounts : [];
      const active: string | null = data.activeEmail || null;
      setAccounts(list);

      const signedInActive = list.find((a) => a.email === active && a.signedIn) || list.find((a) => a.signedIn) || null;
      setUser(signedInActive);

      if (initialMode === 'add') {
        setViewMode('auth');
        return;
      }

      if (initialMode === 'choose') {
        if (list.length > 0) {
          setViewMode('choose');
        } else {
          setViewMode('auth');
        }
        return;
      }

      if (clientId && redirectUri) {
        if (signedInActive) {
          window.location.href = `/api/auth/authorize?client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}${stateQuery}`;
          return;
        }
        if (list.length > 0) {
          setViewMode('choose');
          return;
        }
        setViewMode('auth');
        return;
      }

      if (signedInActive) {
        setViewMode('portal');
      } else if (list.length > 0) {
        setViewMode('choose');
      } else {
        setViewMode('auth');
      }
    } catch {
      setViewMode('auth');
    }
  };

  const handleSelectAccount = async (acc: BrowserAccount) => {
    setError('');
    setSuccess('');

    if (!acc.signedIn) {
      setEmail(acc.email);
      setPassword('');
      setIsRegister(false);
      setViewMode('auth');
      return;
    }

    setLoading(true);
    try {
      const res = await fetch('/api/auth/select-account', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          email: acc.email,
          client_id: clientId,
          redirect_uri: redirectUri,
          state
        })
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to switch account.');
      }

      if (data.redirectUri) {
        window.location.href = data.redirectUri;
        return;
      }
      if (data.consentUrl) {
        window.location.href = data.consentUrl;
        return;
      }

      setUser(data.user);
      if (Array.isArray(data.accounts)) setAccounts(data.accounts);
      setViewMode('portal');
    } catch (err: any) {
      setError(err.message || 'Could not select account.');
    } finally {
      setLoading(false);
    }
  };

  const handleSignOutAccount = async (targetEmail: string) => {
    setError('');
    try {
      const res = await fetch('/api/auth/signout-account', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ email: targetEmail })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to sign out account.');
      const list: BrowserAccount[] = Array.isArray(data.accounts) ? data.accounts : [];
      const active: string | null = data.activeEmail || null;
      setAccounts(list);
      const nextUser = list.find((a) => a.email === active && a.signedIn) || list.find((a) => a.signedIn) || null;
      setUser(nextUser);
      if (!nextUser) {
        setViewMode(list.length > 0 ? 'choose' : 'auth');
      }
      setSuccess(`Signed out ${targetEmail}.`);
    } catch (err: any) {
      setError(err.message || 'Failed to sign out account.');
    }
  };

  const handleRemoveAccount = async (targetEmail: string) => {
    setError('');
    try {
      const res = await fetch('/api/auth/remove-account', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ email: targetEmail })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to remove account.');
      const list: BrowserAccount[] = Array.isArray(data.accounts) ? data.accounts : [];
      const active: string | null = data.activeEmail || null;
      setAccounts(list);
      const nextUser = list.find((a) => a.email === active && a.signedIn) || list.find((a) => a.signedIn) || null;
      setUser(nextUser);
      if (list.length === 0) {
        setManageMode(false);
        setViewMode('auth');
      } else if (!nextUser && viewMode === 'portal') {
        setViewMode('choose');
      }
    } catch (err: any) {
      setError(err.message || 'Failed to remove account.');
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError('');
    setSuccess('');

    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ email, password, client_id: clientId, redirect_uri: redirectUri, state })
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to authenticate.');
      }

      setSuccess('Access Granted. Establishing connection...');

      if (data.redirectUri) {
        setTimeout(() => {
          window.location.href = data.redirectUri;
        }, 500);
      } else if (data.consentUrl) {
        setTimeout(() => {
          window.location.href = data.consentUrl;
        }, 500);
      } else {
        await loadAccountsAndRoute();
        setViewMode('portal');
      }
    } catch (err: any) {
      setError(err.message || 'Server connection failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError('');
    setSuccess('');

    if (password.length < 8) {
      setError('Password must be at least 8 characters long.');
      setLoading(false);
      return;
    }

    try {
      const res = await fetch('/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password, displayName })
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to register.');
      }

      setSuccess('Account created successfully! Please sign in.');
      setIsRegister(false);
      setPassword('');
    } catch (err: any) {
      setError(err.message || 'Registration failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleGoogleLogin = () => {
    const modeQuery = accounts.length > 0 ? '&mode=add' : '';
    const hintQuery = email ? '&login_hint=' + encodeURIComponent(email) : '';
    window.location.href = `/api/auth/google?client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}${stateQuery}${modeQuery}${hintQuery}`;
  };

  const handleUpdatePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwError('');
    setPwSuccess('');

    if (newPassword.length < 8) {
      setPwError('New password must be at least 8 characters long.');
      return;
    }

    if (newPassword !== confirmPassword) {
      setPwError('New passwords do not match.');
      return;
    }

    setPwLoading(true);

    try {
      const res = await fetch('/api/auth/change-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          currentPassword: user?.hasPassword ? currentPassword : '',
          newPassword
        })
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to update password.');
      }

      setPwSuccess(user?.hasPassword ? 'Password updated successfully!' : 'Password set successfully! You can now log in using this password.');
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');

      setUser((prev) => prev ? ({ ...prev, hasPassword: true }) : prev);
    } catch (err: any) {
      setPwError(err.message || 'Server connection failed.');
    } finally {
      setPwLoading(false);
    }
  };

  const handleLogoutAll = async () => {
    try {
      await fetch('/api/auth/logout', { method: 'POST', credentials: 'include' });
      setUser(null);
      setAccounts((prev) => prev.map((a) => ({ ...a, signedIn: false })));
      setSuccess('Signed out of all accounts.');
      setViewMode(accounts.length > 0 ? 'choose' : 'auth');
    } catch {
      setError('Failed to sign out of all accounts.');
    }
  };

  const accountRowStyle: React.CSSProperties = {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: '12px',
    padding: '12px 14px',
    borderRadius: '10px',
    background: 'rgba(255, 255, 255, 0.04)',
    border: '1px solid rgba(255, 255, 255, 0.1)',
    marginBottom: '10px',
    transition: 'border-color 0.2s, background 0.2s'
  };

  const avatarStyle = (accEmail: string): React.CSSProperties => ({
    width: '38px',
    height: '38px',
    borderRadius: '50%',
    background: avatarColor(accEmail),
    color: '#05030d',
    fontWeight: 800,
    fontSize: '16px',
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    flexShrink: 0,
    fontFamily: 'var(--font-mono)'
  });

  return (
    <>
      <div className="background-grid"></div>
      <div className="aurora"></div>

      <div style={{
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        gap: '20px',
        zIndex: 10,
        width: '100%',
        maxWidth: '460px',
        padding: '20px',
        boxSizing: 'border-box'
      }}>
        <div className="auth-container" style={{ width: '100%', margin: 0 }}>
          {viewMode === 'loading' ? (
            <div style={{ textAlign: 'center', padding: '3rem 1rem' }}>
              <div className="spinner" style={{ marginBottom: '1rem' }}></div>
              <p style={{ color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', fontSize: '0.85rem' }}>
                SYNCING KBS IDENTITY...
              </p>
            </div>
          ) : viewMode === 'choose' ? (
            <div>
              <div className="auth-header">
                <img src="/logo.png" style={{ height: '56px', width: '56px', borderRadius: '8px', marginBottom: '10px', boxShadow: '0 0 15px rgba(0, 255, 255, 0.3)', objectFit: 'cover' }} alt="Logo" />
                <h1>CHOOSE AN ACCOUNT</h1>
                <p>{clientId ? `To continue to ${clientInfo.name}` : 'KBS CLOUD MULTI-ACCOUNT SESSION'}</p>
                {clientId && (
                  <div className="client-badge">
                    Connecting to: {clientInfo.name}
                  </div>
                )}
              </div>

              {error && <div className="alert alert-error">{error}</div>}
              {success && <div className="alert alert-success">{success}</div>}

              <div style={{ marginBottom: '1rem' }}>
                {accounts.map((acc) => {
                  const isCurrentApp = currentEmailParam && acc.email === currentEmailParam;
                  return (
                    <div
                      key={acc.email}
                      style={{
                        ...accountRowStyle,
                        borderColor: isCurrentApp ? 'rgba(0, 255, 255, 0.45)' : 'rgba(255, 255, 255, 0.1)',
                        cursor: manageMode ? 'default' : 'pointer'
                      }}
                      onClick={() => {
                        if (!manageMode && !loading) handleSelectAccount(acc);
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: '12px', minWidth: 0, flex: 1 }}>
                        <div style={avatarStyle(acc.email)}>{accountInitial(acc)}</div>
                        <div style={{ minWidth: 0, textAlign: 'left' }}>
                          <div style={{ fontWeight: 600, color: '#f8fafc', fontSize: '0.95rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {acc.displayName || acc.email.split('@')[0]}
                          </div>
                          <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {acc.email}
                          </div>
                        </div>
                      </div>

                      {manageMode ? (
                        <div style={{ display: 'flex', gap: '6px', flexShrink: 0 }}>
                          {acc.signedIn && (
                            <button
                              type="button"
                              onClick={(e) => { e.stopPropagation(); handleSignOutAccount(acc.email); }}
                              style={{ padding: '5px 8px', fontSize: '0.72rem', borderRadius: '6px', border: '1px solid rgba(255,255,255,0.2)', background: 'transparent', color: '#e2e8f0', cursor: 'pointer' }}
                            >
                              Sign out
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={(e) => { e.stopPropagation(); handleRemoveAccount(acc.email); }}
                            style={{ padding: '5px 8px', fontSize: '0.72rem', borderRadius: '6px', border: '1px solid rgba(255,0,127,0.45)', background: 'rgba(255,0,127,0.12)', color: '#ff4d94', cursor: 'pointer' }}
                          >
                            Remove
                          </button>
                        </div>
                      ) : (
                        <span style={{
                          fontSize: '0.7rem',
                          fontFamily: 'var(--font-mono)',
                          padding: '3px 8px',
                          borderRadius: '999px',
                          flexShrink: 0,
                          background: acc.signedIn ? 'rgba(57, 255, 20, 0.12)' : 'rgba(255, 255, 255, 0.06)',
                          color: acc.signedIn ? 'var(--color-accent)' : 'var(--text-muted)',
                          border: acc.signedIn ? '1px solid rgba(57, 255, 20, 0.3)' : '1px solid rgba(255, 255, 255, 0.12)'
                        }}>
                          {isCurrentApp ? 'ACTIVE' : acc.signedIn ? 'SIGNED IN' : 'SIGNED OUT'}
                        </span>
                      )}
                    </div>
                  );
                })}
              </div>

              <button
                type="button"
                className="btn-google"
                style={{ width: '100%', marginBottom: '0.75rem' }}
                onClick={() => {
                  setEmail('');
                  setPassword('');
                  setIsRegister(false);
                  setError('');
                  setViewMode('auth');
                }}
              >
                + Use another account
              </button>

              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '0.75rem', fontSize: '0.8rem' }}>
                <button
                  type="button"
                  onClick={() => setManageMode((m) => !m)}
                  style={{ background: 'none', border: 'none', color: 'var(--color-primary)', cursor: 'pointer', fontFamily: 'var(--font-mono)' }}
                >
                  {manageMode ? 'Done managing' : 'Remove an account'}
                </button>
                {accounts.some((a) => a.signedIn) && (
                  <button
                    type="button"
                    onClick={handleLogoutAll}
                    style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer', fontFamily: 'var(--font-mono)' }}
                  >
                    Sign out of all accounts
                  </button>
                )}
              </div>
            </div>
          ) : viewMode === 'portal' && user ? (
            // Authenticated Portal Dashboard
            <div>
              <div className="auth-header">
                <img src="/logo.png" style={{ height: '64px', width: '64px', borderRadius: '8px', marginBottom: '12px', boxShadow: '0 0 15px rgba(0, 255, 255, 0.3)', objectFit: 'cover' }} alt="Logo" />
                <h1>SSO PORTAL</h1>
                <p>CONNECTION SECURE</p>
                <div className="client-badge">ACTIVE: {user.displayName || user.email}</div>
              </div>

              {error && <div className="alert alert-error">{error}</div>}
              {success && <div className="alert alert-success">{success}</div>}

              <div style={{ padding: '0.5rem 0' }}>
                <div style={{ marginBottom: '1.5rem' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.75rem' }}>
                    <h2 style={{ fontFamily: 'var(--font-mono)', fontSize: '0.95rem', color: 'var(--color-primary)', letterSpacing: '1px' }}>
                      ACCOUNTS ON THIS BROWSER
                    </h2>
                    <button
                      type="button"
                      onClick={() => {
                        setEmail('');
                        setPassword('');
                        setIsRegister(false);
                        setViewMode('auth');
                      }}
                      style={{ background: 'none', border: 'none', color: 'var(--color-primary)', cursor: 'pointer', fontSize: '0.8rem', fontFamily: 'var(--font-mono)' }}
                    >
                      + Add account
                    </button>
                  </div>

                  {accounts.map((acc) => {
                    const isCurrent = acc.email === user.email;
                    return (
                      <div
                        key={acc.email}
                        style={{
                          ...accountRowStyle,
                          borderColor: isCurrent ? 'rgba(0, 255, 255, 0.45)' : 'rgba(255, 255, 255, 0.1)'
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', minWidth: 0, flex: 1 }}>
                          <div style={avatarStyle(acc.email)}>{accountInitial(acc)}</div>
                          <div style={{ minWidth: 0, textAlign: 'left' }}>
                            <div style={{ fontWeight: 600, color: '#f8fafc', fontSize: '0.9rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                              {acc.displayName || acc.email.split('@')[0]}
                            </div>
                            <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                              {acc.email}
                            </div>
                          </div>
                        </div>

                        <div style={{ display: 'flex', gap: '6px', flexShrink: 0 }}>
                          {!isCurrent && (
                            <button
                              type="button"
                              onClick={() => handleSelectAccount(acc)}
                              style={{ padding: '5px 8px', fontSize: '0.72rem', borderRadius: '6px', border: '1px solid rgba(0,255,255,0.4)', background: 'rgba(0,255,255,0.1)', color: 'var(--color-primary)', cursor: 'pointer' }}
                            >
                              {acc.signedIn ? 'Use' : 'Sign in'}
                            </button>
                          )}
                          {acc.signedIn && (
                            <button
                              type="button"
                              onClick={() => handleSignOutAccount(acc.email)}
                              style={{ padding: '5px 8px', fontSize: '0.72rem', borderRadius: '6px', border: '1px solid rgba(255,255,255,0.2)', background: 'transparent', color: '#e2e8f0', cursor: 'pointer' }}
                            >
                              Sign out
                            </button>
                          )}
                          {!isCurrent && (
                            <button
                              type="button"
                              onClick={() => handleRemoveAccount(acc.email)}
                              style={{ padding: '5px 8px', fontSize: '0.72rem', borderRadius: '6px', border: '1px solid rgba(255,0,127,0.4)', background: 'rgba(255,0,127,0.1)', color: '#ff4d94', cursor: 'pointer' }}
                            >
                              Remove
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>

                <div className="account-details" style={{ borderTop: '1px solid rgba(255, 255, 255, 0.08)', paddingTop: '1.25rem', marginBottom: '1.25rem' }}>
                  <h2 style={{ fontFamily: 'var(--font-mono)', fontSize: '1rem', color: 'var(--color-primary)', marginBottom: '0.7rem', letterSpacing: '1px' }}>
                    ACCOUNT SECURITY ({user.email})
                  </h2>
                  <div style={{ fontSize: '0.85rem', color: 'var(--text-muted)', marginBottom: '1rem', lineHeight: '1.5' }}>
                    <p style={{ marginBottom: '0.4rem' }}>
                      Google Connection: <span style={{ color: user.isGoogleLinked ? 'var(--color-accent)' : 'var(--color-secondary)' }}>{user.isGoogleLinked ? 'CONNECTED' : 'NOT LINKED'}</span>
                    </p>
                    <p>
                      Password Access: <span style={{ color: user.hasPassword ? 'var(--color-accent)' : 'var(--color-secondary)' }}>{user.hasPassword ? 'ACTIVE' : 'NOT CONFIGURED'}</span>
                    </p>
                  </div>

                  {pwError && <div className="alert alert-error" style={{ margin: '0.5rem 0 1rem' }}>{pwError}</div>}
                  {pwSuccess && <div className="alert alert-success" style={{ margin: '0.5rem 0 1rem' }}>{pwSuccess}</div>}

                  {showPasswordForm ? (
                    <form onSubmit={handleUpdatePassword}>
                      {user.hasPassword && (
                        <div className="form-group">
                          <label htmlFor="currentPassword">CURRENT PASSWORD</label>
                          <div className="input-wrapper">
                            <input
                              id="currentPassword"
                              type="password"
                              placeholder="••••••••"
                              value={currentPassword}
                              onChange={(e) => setCurrentPassword(e.target.value)}
                              required
                            />
                          </div>
                        </div>
                      )}

                      <div className="form-group">
                        <label htmlFor="newPassword">{user.hasPassword ? 'NEW PASSWORD' : 'SET PASSWORD'}</label>
                        <div className="input-wrapper">
                          <input
                            id="newPassword"
                            type="password"
                            placeholder="••••••••"
                            value={newPassword}
                            onChange={(e) => setNewPassword(e.target.value)}
                            required
                          />
                        </div>
                      </div>

                      <div className="form-group">
                        <label htmlFor="confirmPassword">CONFIRM PASSWORD</label>
                        <div className="input-wrapper">
                          <input
                            id="confirmPassword"
                            type="password"
                            placeholder="••••••••"
                            value={confirmPassword}
                            onChange={(e) => setConfirmPassword(e.target.value)}
                            required
                          />
                        </div>
                      </div>

                      <div style={{ display: 'flex', gap: '0.75rem', marginTop: '1.25rem' }}>
                        <button type="submit" className="btn-primary" disabled={pwLoading} style={{ flex: 2 }}>
                          {pwLoading ? (
                            <span className="flex-center">
                              <span className="spinner"></span>
                              SAVING...
                            </span>
                          ) : (
                            user.hasPassword ? 'UPDATE PASSWORD' : 'SET PASSWORD'
                          )}
                        </button>
                        <button type="button" className="btn-google" onClick={() => { setShowPasswordForm(false); setPwError(''); setPwSuccess(''); }} style={{ flex: 1, margin: 0 }}>
                          CANCEL
                        </button>
                      </div>
                    </form>
                  ) : (
                    <button className="btn-google" style={{ width: '100%', marginBottom: '0.75rem' }} onClick={() => setShowPasswordForm(true)}>
                      {user.hasPassword ? 'CHANGE LOCAL PASSWORD' : 'CREATE LOCAL PASSWORD'}
                    </button>
                  )}
                </div>

                <button className="btn-primary" onClick={handleLogoutAll}>
                  Sign Out of All Accounts
                </button>
              </div>
            </div>
          ) : (
            // Login / Register / Add Account Form
            <div>
              <div className="auth-header">
                <img src="/logo.png" style={{ height: '64px', width: '64px', borderRadius: '8px', marginBottom: '12px', boxShadow: '0 0 15px rgba(0, 255, 255, 0.3)', objectFit: 'cover' }} alt="Logo" />
                <h1>KBS CLOUD</h1>
                <p>{accounts.length > 0 ? 'ADD ANOTHER ACCOUNT' : (clientInfo.subtitle || 'CENTRAL ACCESS POINT')}</p>
                {clientId && (
                  <div className="client-badge">
                    Connecting to: {clientInfo.name}
                  </div>
                )}
              </div>

              {accounts.length > 0 && (
                <button
                  type="button"
                  onClick={() => setViewMode(user && !clientId ? 'portal' : 'choose')}
                  style={{
                    background: 'none',
                    border: 'none',
                    color: 'var(--color-primary)',
                    cursor: 'pointer',
                    fontFamily: 'var(--font-mono)',
                    fontSize: '0.82rem',
                    marginBottom: '1rem',
                    padding: 0
                  }}
                >
                  ← Back to {user && !clientId ? 'portal' : 'account chooser'}
                </button>
              )}

              {error && <div className="alert alert-error">{error}</div>}
              {success && <div className="alert alert-success">{success}</div>}

              <form onSubmit={isRegister ? handleRegister : handleLogin}>
                {isRegister && (
                  <div className="form-group">
                    <label htmlFor="displayName">NAME / CALLSIGN</label>
                    <div className="input-wrapper">
                      <input
                        id="displayName"
                        type="text"
                        placeholder="e.g. Commander Nova"
                        value={displayName}
                        onChange={(e) => setDisplayName(e.target.value)}
                        required
                      />
                    </div>
                  </div>
                )}

                <div className="form-group">
                  <label htmlFor="email">EMAIL ADDRESS</label>
                  <div className="input-wrapper">
                    <input
                      id="email"
                      type="email"
                      placeholder="email@example.com"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      required
                    />
                  </div>
                </div>

                <div className="form-group">
                  <label htmlFor="password">PASSWORD</label>
                  <div className="input-wrapper">
                    <input
                      id="password"
                      type="password"
                      placeholder="••••••••"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      required
                    />
                  </div>
                </div>

                <button type="submit" className="btn-primary" disabled={loading}>
                  {loading ? (
                    <span className="flex-center">
                      <span className="spinner"></span>
                      PROCESSING...
                    </span>
                  ) : (
                    isRegister ? 'CREATE ACCOUNT' : 'ESTABLISH CONNECT'
                  )}
                </button>
              </form>

              <div className="divider">OR CHOOSE OAUTH</div>

              <button className="btn-google" onClick={handleGoogleLogin}>
                <svg viewBox="0 0 24 24" width="24" height="24">
                  <path
                    fill="#EA4335"
                    d="M12 5.04c1.67 0 3.2.58 4.38 1.71l3.27-3.27C17.67 1.62 15.01 1 12 1 7.37 1 3.42 3.65 1.5 7.5l3.85 3c.92-2.73 3.47-4.46 6.65-4.46z"
                  />
                  <path
                    fill="#4285F4"
                    d="M23.49 12.27c0-.81-.07-1.59-.2-2.27H12v4.51h6.47c-.29 1.48-1.14 2.73-2.4 3.58l3.7 2.87c2.16-2 3.72-4.94 3.72-8.69z"
                  />
                  <path
                    fill="#FBBC05"
                    d="M5.35 14.5c-.24-.72-.37-1.49-.37-2.3s.13-1.58.37-2.3L1.5 6.9c-.92 1.83-1.5 3.96-1.5 6.1s.58 4.27 1.5 6.1l3.85-3z"
                  />
                  <path
                    fill="#34A853"
                    d="M12 23c3.24 0 5.97-1.07 7.96-2.92l-3.7-2.87c-1.03.69-2.35 1.11-3.96 1.11-3.18 0-5.73-1.73-6.65-4.46L1.5 16.5C3.42 20.35 7.37 23 12 23z"
                  />
                </svg>
                Sign in with Google
              </button>

              <div className="auth-footer">
                {isRegister ? (
                  <>
                    Already registered?{' '}
                    <button onClick={() => setIsRegister(false)}>
                      Sign In
                    </button>
                  </>
                ) : (
                  <>
                    New commander or trader?{' '}
                    <button onClick={() => setIsRegister(true)}>
                      Create Account
                    </button>
                  </>
                )}
              </div>
            </div>
          )}
        </div>

        {/* Legal links footer */}
        <footer style={{
          display: 'flex',
          gap: '16px',
          fontSize: '0.8rem',
          fontFamily: 'var(--font-mono)',
          color: 'var(--text-muted)'
        }}>
          <a
            href="/?view=terms"
            onClick={(e) => {
              e.preventDefault();
              setShowLegal('terms');
            }}
            style={{
              background: 'none',
              border: 'none',
              color: 'var(--text-muted)',
              cursor: 'pointer',
              fontSize: '0.8rem',
              fontFamily: 'var(--font-mono)',
              transition: 'color 0.2s ease',
              padding: 0,
              textDecoration: 'none'
            }}
            onMouseEnter={(e) => e.currentTarget.style.color = 'var(--color-secondary)'}
            onMouseLeave={(e) => e.currentTarget.style.color = 'var(--text-muted)'}
          >
            Terms of Service
          </a>
          <span>|</span>
          <a
            href="/?view=privacy"
            onClick={(e) => {
              e.preventDefault();
              setShowLegal('privacy');
            }}
            style={{
              background: 'none',
              border: 'none',
              color: 'var(--text-muted)',
              cursor: 'pointer',
              fontSize: '0.8rem',
              fontFamily: 'var(--font-mono)',
              transition: 'color 0.2s ease',
              padding: 0,
              textDecoration: 'none'
            }}
            onMouseEnter={(e) => e.currentTarget.style.color = 'var(--color-secondary)'}
            onMouseLeave={(e) => e.currentTarget.style.color = 'var(--text-muted)'}
          >
            Privacy Policy
          </a>
        </footer>
      </div>

      {/* Legal overlays */}
      {showLegal === 'terms' && (
        <TermsOfService onBack={() => setShowLegal('none')} />
      )}
      {showLegal === 'privacy' && (
        <PrivacyPolicy onBack={() => setShowLegal('none')} />
      )}
    </>
  );
}

