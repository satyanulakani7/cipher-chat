/**
 * CIPHER CHAT — Main React Application
 *
 * Views: boot → auth (login/register) → lobby → chat
 *
 * Security flow:
 *  1. User logs in → receives JWT
 *  2. Client generates ephemeral ECDH P-256 keypair
 *  3. Public key is posted to server (private key NEVER leaves browser)
 *  4. Partner's public key is fetched from server
 *  5. Shared AES-256-GCM key is derived locally via ECDH
 *  6. Messages are encrypted before sending over Socket.IO
 *  7. Server relays & stores ONLY {iv, ciphertext} blobs
 */

import { useState, useEffect, useRef, useCallback, Component } from 'react';
import {
  generateKeyPair, exportPublicKey, importPublicKey,
  deriveSharedKey, encrypt, decrypt, fingerprint, sanitize,
  deriveKeyEncryptionKey, wrapPrivateKey, unwrapPrivateKey
} from './crypto.js';
import { api, getSocket, disconnectSocket } from './api.js';

// ─────────────────────────────────────────────
//  DESIGN TOKENS
// ─────────────────────────────────────────────
const C = {
  bg:           '#05080e',
  surface:      '#0b1221',
  surfaceHi:    '#0f1a2e',
  border:       '#162030',
  borderBt:     '#1d2e46',
  primary:      '#00e5b4',
  primaryDim:   '#00a882',
  primaryGlow:  'rgba(0,229,180,0.12)',
  blue:         '#4d8eff',
  warn:         '#ffaa00',
  danger:       '#ff4c5e',
  text:         '#c8d8ec',
  textMid:      '#6a849e',
  textDim:      '#243548',
  sentGrad:     'linear-gradient(135deg, #00c896 0%, #00a07a 100%)',
  sentText:     '#001e15',
  recvBg:       '#0d1928',
  mono:         "'JetBrains Mono','Fira Code',monospace",
  sans:         "'Sora','DM Sans',sans-serif",
};

const GLOBAL_CSS = `
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  ::-webkit-scrollbar { width: 4px; }
  ::-webkit-scrollbar-track { background: transparent; }
  ::-webkit-scrollbar-thumb { background: #162030; border-radius: 2px; }
  input:-webkit-autofill {
    -webkit-box-shadow: 0 0 0 60px #0b1221 inset !important;
    -webkit-text-fill-color: #c8d8ec !important;
  }
  @keyframes fadeUp   { from { opacity:0; transform:translateY(14px); } to { opacity:1; transform:translateY(0); } }
  @keyframes fadeIn   { from { opacity:0; } to { opacity:1; } }
  @keyframes spin     { to { transform:rotate(360deg); } }
  @keyframes pulse    { 0%,100%{opacity:1} 50%{opacity:.3} }
  @keyframes scan     { 0%{transform:translateY(-100%)} 100%{transform:translateY(100vh)} }
  @keyframes toastIn  { from{opacity:0;transform:translateX(-50%) translateY(16px)} to{opacity:1;transform:translateX(-50%) translateY(0)} }
  @keyframes msgIn    { from{opacity:0;transform:scale(.93) translateY(7px)} to{opacity:1;transform:scale(1) translateY(0)} }
  .fadeUp  { animation: fadeUp  .45s cubic-bezier(.22,1,.36,1); }
  .fadeIn  { animation: fadeIn  .3s ease; }
  .msgIn   { animation: msgIn   .28s cubic-bezier(.22,1,.36,1); }
  .btn:hover  { filter: brightness(1.12); }
  .btn:active { transform: scale(.96); }
  .row:hover  { background: #0f1a2e !important; border-color: #1d2e46 !important; }
`;

// ─────────────────────────────────────────────
//  CLIENT-SIDE RATE LIMITER (anti-spam UI gate)
// ─────────────────────────────────────────────
const rl = {
  store: {},
  check(key, max = 30, windowMs = 60000) {
    const now = Date.now();
    this.store[key] = (this.store[key] || []).filter(t => now - t < windowMs);
    if (this.store[key].length >= max) return false;
    this.store[key].push(now);
    return true;
  },
};

// ─────────────────────────────────────────────
//  ROOT COMPONENT
// ─────────────────────────────────────────────
export default function App() {
  // ── View & session ─────────────────────────
  const [view,     setView]    = useState('boot');   // boot|auth|lobby|chat
  const [authTab,  setAuthTab] = useState('login');
  const [me,       setMe]      = useState(null);
  const [token,    setToken]   = useState(null);

  // ── Contacts ───────────────────────────────
  const [users,    setUsers]   = useState([]);
  const [online,   setOnline]  = useState(new Set());
  const [typing,   setTyping]  = useState(new Set());

  // ── Chat state ─────────────────────────────
  const [partner,    setPartner]    = useState(null);
  const [msgs,       setMsgs]       = useState([]);
  const [input,      setInput]      = useState('');
  const [secOpen,    setSecOpen]    = useState(false);

  // ── E2E crypto state ───────────────────────
  const [kp,         setKp]         = useState(null);  // ECDH keypair
  const [myPK,       setMyPK]       = useState('');    // hex public key
  const [peerPK,     setPeerPK]     = useState('');
  const [sharedKey,  setSharedKey]  = useState(null);  // AES-256-GCM derived key
  const [encState,   setEncState]   = useState('none');// none|pending|active

  // ── UI state ───────────────────────────────
  const [form,  setForm]  = useState({ u: '', p: '' });
  const [err,   setErr]   = useState('');
  const [busy,  setBusy]  = useState(false);
  const [toast, setToast] = useState(null);

  // ── Refs ───────────────────────────────────
  const socketRef    = useRef(null);
  const msgEndRef    = useRef(null);
  const keyPollRef   = useRef(null);
  const typingTimer  = useRef(null);
  const sharedKeyRef = useRef(null); // sync ref for socket callbacks

  // Keep ref in sync with state
  useEffect(() => { sharedKeyRef.current = sharedKey; }, [sharedKey]);

  // ── Bootstrap ──────────────────────────────
  useEffect(() => {
    // Load fonts
    const link = document.createElement('link');
    link.href = 'https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&family=Sora:wght@300;400;500;600;700&display=swap';
    link.rel = 'stylesheet';
    document.head.appendChild(link);
    document.body.style.cssText = `margin:0;padding:0;background:${C.bg};overflow:hidden;`;

    // Inject global CSS
    const style = document.createElement('style');
    style.textContent = GLOBAL_CSS;
    document.head.appendChild(style);

    setTimeout(() => setView('auth'), 900);

    return () => {
      try { document.head.removeChild(link); document.head.removeChild(style); } catch {}
      clearInterval(keyPollRef.current);
    };
  }, []);

  // ── Auto-scroll messages ───────────────────
  useEffect(() => {
    msgEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [msgs]);

  // ─────────────────────────────────────────────
  //  SOCKET SETUP (called after login)
  // ─────────────────────────────────────────────
  const setupSocket = useCallback((tok, username) => {
    const socket = getSocket(tok);
    socketRef.current = socket;

    socket.on('connect', () => {
      console.log('[Socket] Connected:', socket.id);
    });

    socket.on('connect_error', (e) => {
      console.error('[Socket] Connection error:', e.message);
      if (e.message === 'AUTH_INVALID' || e.message === 'AUTH_REQUIRED') {
        showToast('Session expired — please sign in again', 'warn');
        logout();
      }
    });

    socket.on('online_users', (list) => {
      setOnline(new Set(list));
    });

    socket.on('user_online', ({ username: u }) => {
      setOnline(prev => new Set([...prev, u]));
    });

    socket.on('user_offline', ({ username: u }) => {
      setOnline(prev => { const s = new Set(prev); s.delete(u); return s; });
    });

    // Incoming message from partner
    socket.on('message', async (msg) => {
      const key = sharedKeyRef.current;
      if (!key) return;
      try {
        const text = await decrypt(key, { iv: msg.iv, ciphertext: msg.ciphertext });
        setMsgs(prev => {
          // Deduplicate
          if (prev.some(m => m.id === msg.id)) return prev;
          return [...prev, { ...msg, text }];
        });
        // Acknowledge read if chat is open
        socket.emit('mark_read', { messageId: msg.id, from: msg.from });
      } catch (e) {
        console.error('Decrypt incoming message:', e);
      }
    });

    // Delivery/read status updates
    socket.on('message_ack', ({ id, clientId, status }) => {
      setMsgs(prev => prev.map(m =>
        (m.id === id || m.clientId === clientId)
          ? { ...m, status }
          : m
      ));
    });

    // Typing indicator
    socket.on('typing', ({ from, typing: isTyping }) => {
      setTyping(prev => {
        const s = new Set(prev);
        if (isTyping) s.add(from); else s.delete(from);
        return s;
      });
    });

    // Server-side error
    socket.on('error_event', ({ message }) => {
      showToast(`⚠ ${message}`, 'warn');
    });

    // Key update: partner re-logged in with new key
    socket.on('key_updated', async ({ username: u, publicKey }) => {
      if (u === partner) {
        try {
          const pk = await importPublicKey(publicKey);
          setPeerPK(publicKey);
          if (kp) {
            const sk = await deriveSharedKey(kp.privateKey, pk);
            setSharedKey(sk);
            setEncState('active');
            showToast('🔑 Partner reconnected — new session key derived', 'ok');
          }
        } catch {}
      }
    });
  }, [partner, kp]);

  // ─────────────────────────────────────────────
  //  AUTHENTICATION
  // ─────────────────────────────────────────────
  async function doAuth() {
    const username = sanitize(form.u.toLowerCase().trim());
    const password = form.p;

    if (!username || !password) { setErr('Both fields are required.'); return; }
    if (!/^[a-z0-9_]{3,20}$/.test(username)) {
      setErr('Username: 3–20 lowercase alphanumeric characters.'); return;
    }
    if (authTab === 'register' && password.length < 8) {
      setErr('Password must be at least 8 characters.'); return;
    }

    // Client-side rate gate (5 attempts/5min)
    // if (!rl.check(`auth:${username}`, 5, 300000)) {
    //   setErr('Too many attempts. Please wait a few minutes.'); return;
    // }

    setBusy(true); setErr('');
    try {
      if (authTab === 'register') {
        const keypair = await generateKeyPair();
        const publicKey = await exportPublicKey(keypair.publicKey);

        // Generate a random salt for PBKDF2
        const saltBuffer = crypto.getRandomValues(new Uint8Array(16));
        const privKeySalt = Array.from(saltBuffer).map(b => b.toString(16).padStart(2, '0')).join('');

        // Derive KEK and wrap the private key
        const kek = await deriveKeyEncryptionKey(password, privKeySalt);
        const { iv: privKeyIv, ciphertext: encryptedPrivKey } = await wrapPrivateKey(keypair.privateKey, kek);

        await api.register({
          username,
          password,
          publicKey,
          encryptedPrivKey,
          privKeySalt,
          privKeyIv
        });
        showToast('✅ Account created — sign in now', 'ok');
        setAuthTab('login');
        setForm({ u: username, p: '' });
      } else {
        // Login
        const { token: tok, username: user, keyMaterial } = await api.login(username, password);

        if (!keyMaterial || !keyMaterial.encryptedPrivKey) {
            throw new Error('Your account is too old or missing encrypted key data. Please create a new account.');
        }

        // Re-derive KEK from password to decrypt the stored private key
        const kek = await deriveKeyEncryptionKey(password, keyMaterial.privKeySalt);
        let privateKey;
        try {
            privateKey = await unwrapPrivateKey(keyMaterial.encryptedPrivKey, keyMaterial.privKeyIv, kek);
        } catch (e) {
            throw new Error('Failed to unlock private key. Wrong password?');
        }

        const publicKey = await importPublicKey(keyMaterial.publicKey);
        const keypair = { publicKey, privateKey };

        // Fetch users
        const userList = await api.listUsers(tok);

        setKp(keypair);
        setMyPK(keyMaterial.publicKey);
        setMe(user);
        setToken(tok);
        setUsers(userList);
        setupSocket(tok, user);
        setView('lobby');
        showToast(`Welcome, ${user} 👋`, 'ok');
      }
    } catch (e) {
      setErr(e.message || 'Authentication failed.');
    }
    setBusy(false);
  }

  // ─────────────────────────────────────────────
  //  OPEN CONVERSATION
  // ─────────────────────────────────────────────
  async function openChat(target) {
    clearInterval(keyPollRef.current);
    setPartner(target);
    setMsgs([]);
    setInput('');
    setSharedKey(null);
    setPeerPK('');
    setEncState('pending');
    setSecOpen(false);
    setView('chat');

    // Load message history
    try {
      const history = await api.getMessages(target, token);
      // Attempt to decrypt history if we already have a key
      // (will be empty until key exchange completes)
      setMsgs(history.map(m => ({ ...m, text: null, pendingDecrypt: true })));
    } catch (e) {
      console.error('History load:', e);
    }

    // Pass target & token explicitly to avoid stale closures
    const tok = token;
    // Try immediate key exchange
    await tryExchangeKey(target, kp, tok);

    // Poll for partner key until exchange succeeds
    keyPollRef.current = setInterval(() => tryExchangeKey(target, kp, tok), 2500);
  }

  async function tryExchangeKey(target, keypair, tok) {
    if (!keypair || sharedKeyRef.current) return;
    try {
      const { publicKey: peerHexKey } = await api.getKey(target, tok);
      if (!peerHexKey) return;

      const pk = await importPublicKey(peerHexKey);
      const sk = await deriveSharedKey(keypair.privateKey, pk);

      setPeerPK(peerHexKey);
      setSharedKey(sk);
      setEncState('active');
      clearInterval(keyPollRef.current);
      showToast('🔐 End-to-end encryption active', 'ok');

      // Decrypt any pending history messages
      setMsgs(prev => prev.map(m => ({ ...m, _sk: sk })));
      decryptHistory(sk, target, tok);
    } catch (e) {
      if (e.message !== 'User not found.') console.error('Key exchange:', e.message);
    }
  }

  async function decryptHistory(sk, chatPartner, tok) {
    try {
      const raw = await api.getMessages(chatPartner, tok).catch(() => []);
      const decrypted = await Promise.all(
        raw.map(async m => {
          try {
            return {
              ...m,
              text: await decrypt(sk, { iv: m.iv, ciphertext: m.ciphertext }),
            };
          } catch {
            return { ...m, text: '🔒 [Cannot decrypt — different session key]' };
          }
        })
      );
      setMsgs(decrypted);
    } catch (e) {
      console.error('Decrypt history error:', e);
      // Don't crash — just show messages as undecryptable
    }
  }

  // ─────────────────────────────────────────────
  //  SEND MESSAGE
  // ─────────────────────────────────────────────
  async function sendMsg() {
    if (!input.trim() || !sharedKey || !socketRef.current) return;

    if (!rl.check(`msg:${me}`, 30, 60000)) {
      showToast('⚠ Sending too fast — rate limited', 'warn');
      return;
    }

    const text = input.trim();
    if (text.length > 2000) {
      showToast('Message too long (max 2000 characters)', 'warn');
      return;
    }

    const clientId = crypto.randomUUID();
    const ts       = Date.now();

    // Encrypt before sending
    const { iv, ciphertext } = await encrypt(sharedKey, text);

    // Optimistic UI — show message immediately
    setMsgs(prev => [...prev, {
      id: clientId, clientId, from: me, to: partner,
      iv, ciphertext, text, status: 'sending', timestamp: ts,
    }]);
    setInput('');

    // Stop typing indicator
    emitTyping(false);

    // Send encrypted payload over WebSocket
    socketRef.current.emit('send_message', { to: partner, iv, ciphertext, clientId });
  }

  // ── Typing indicator ──────────────────────────
  function emitTyping(isTyping) {
    if (socketRef.current && partner) {
      socketRef.current.emit('typing', { to: partner, typing: isTyping });
    }
  }

  function handleInputChange(e) {
    setInput(e.target.value);
    emitTyping(true);
    clearTimeout(typingTimer.current);
    typingTimer.current = setTimeout(() => emitTyping(false), 1500);
  }

  // ─────────────────────────────────────────────
  //  LOGOUT
  // ─────────────────────────────────────────────
  function logout() {
    clearInterval(keyPollRef.current);
    disconnectSocket();
    setMe(null); setToken(null); setKp(null);
    setSharedKey(null); setPartner(null); setMsgs([]);
    setMyPK(''); setPeerPK(''); setEncState('none');
    setForm({ u: '', p: '' });
    setView('auth');
  }

  // ── Toast ─────────────────────────────────────
  function showToast(msg, type = 'info') {
    setToast({ msg, type });
    setTimeout(() => setToast(null), 4000);
  }

  // ─────────────────────────────────────────────
  //  RENDER
  // ─────────────────────────────────────────────

  // ── BOOT ──────────────────────────────────────
  if (view === 'boot') return (
    <div style={{ height: '100vh', background: C.bg, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', gap: 22, position: 'relative', overflow: 'hidden' }}>
      <div style={{ position: 'absolute', top: 0, left: 0, right: 0, height: 2, background: `linear-gradient(transparent, ${C.primary}, transparent)`, animation: 'scan 2.5s linear infinite', opacity: .35 }} />
      <div style={{ textAlign: 'center' }}>
        <div style={{ fontFamily: C.mono, fontSize: 32, fontWeight: 700, color: C.primary, letterSpacing: -1, marginBottom: 6 }}>CIPHER</div>
        <div style={{ fontFamily: C.mono, fontSize: 9, color: C.textMid, letterSpacing: 4 }}>SECURE MESSAGING PROTOCOL v2.0</div>
      </div>
      <div style={{ width: 36, height: 36, border: `2px solid ${C.border}`, borderTopColor: C.primary, borderRadius: '50%', animation: 'spin .8s linear infinite' }} />
      <div style={{ fontFamily: C.mono, fontSize: 9.5, color: C.textMid, letterSpacing: 2 }}>Initializing…</div>
    </div>
  );

  // ── AUTH ──────────────────────────────────────
  if (view === 'auth') return (
    <div style={{ minHeight: '100vh', background: C.bg, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 20, position: 'relative', overflow: 'hidden' }}>
      {/* Grid background */}
      <div style={{ position: 'absolute', inset: 0, backgroundImage: `linear-gradient(${C.border} 1px, transparent 1px), linear-gradient(90deg, ${C.border} 1px, transparent 1px)`, backgroundSize: '52px 52px', opacity: .5 }} />
      {/* Glow */}
      <div style={{ position: 'absolute', top: '20%', left: '50%', width: 800, height: 800, transform: 'translateX(-50%)', borderRadius: '50%', background: `radial-gradient(circle, ${C.primaryGlow} 0%, transparent 60%)`, pointerEvents: 'none' }} />

      <div style={{ width: '100%', maxWidth: 400, position: 'relative' }} className="fadeUp">
        {/* Logo */}
        <div style={{ textAlign: 'center', marginBottom: 36 }}>
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 11, marginBottom: 10 }}>
            <div style={{ width: 44, height: 44, borderRadius: 13, background: `linear-gradient(135deg, ${C.primary}, ${C.blue})`, display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 22, boxShadow: `0 0 24px ${C.primaryGlow}` }}>🔐</div>
            <span style={{ fontFamily: C.mono, fontSize: 30, fontWeight: 700, color: C.primary, letterSpacing: -1.5 }}>CIPHER</span>
          </div>
          <div style={{ fontFamily: C.mono, fontSize: 8.5, color: C.textMid, letterSpacing: 4, marginBottom: 12 }}>SECURE MESSAGING PROTOCOL</div>
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 7, padding: '5px 14px', border: `1px solid rgba(0,229,180,.22)`, borderRadius: 100, background: 'rgba(0,229,180,.05)' }}>
            <span style={{ width: 5, height: 5, borderRadius: '50%', background: C.primary, display: 'inline-block', animation: 'pulse 2s infinite', boxShadow: `0 0 8px ${C.primary}` }} />
            <span style={{ fontFamily: C.mono, fontSize: 8.5, color: C.primary, letterSpacing: 1.5 }}>ECDH P-256 · AES-256-GCM · PBKDF2</span>
          </div>
        </div>

        {/* Card */}
        <div style={{ background: C.surface, border: `1px solid ${C.border}`, borderRadius: 20, padding: 30, boxShadow: '0 32px 80px rgba(0,0,0,.7)' }}>
          {/* Tabs */}
          <div style={{ display: 'flex', background: C.bg, borderRadius: 12, padding: 3, marginBottom: 28, gap: 3 }}>
            {[['login', 'Sign In'], ['register', 'Register']].map(([tab, label]) => (
              <button key={tab} onClick={() => { setAuthTab(tab); setErr(''); }} className="btn"
                style={{ flex: 1, padding: '9px 0', border: 'none', borderRadius: 10, cursor: 'pointer', fontFamily: C.sans, fontSize: 13, fontWeight: 600, transition: 'all .2s', background: authTab === tab ? C.primary : 'transparent', color: authTab === tab ? C.bg : C.textMid }}>
                {label}
              </button>
            ))}
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
            {/* Username */}
            <div>
              <label style={{ display: 'block', fontFamily: C.mono, fontSize: 8.5, color: C.textMid, letterSpacing: 3, textTransform: 'uppercase', marginBottom: 7 }}>Username</label>
              <input type="text" autoComplete="username" value={form.u} placeholder="lowercase letters, numbers, _"
                onChange={e => setForm(p => ({ ...p, u: e.target.value }))}
                onKeyDown={e => e.key === 'Enter' && doAuth()}
                style={{ width: '100%', padding: '11px 14px', background: C.bg, border: `1px solid ${C.border}`, borderRadius: 11, color: C.text, fontFamily: C.sans, fontSize: 14, outline: 'none', transition: 'border-color .2s' }}
                onFocus={e => e.target.style.borderColor = C.primary}
                onBlur={e => e.target.style.borderColor = C.border}
              />
            </div>

            {/* Password */}
            <div>
              <label style={{ display: 'block', fontFamily: C.mono, fontSize: 8.5, color: C.textMid, letterSpacing: 3, textTransform: 'uppercase', marginBottom: 7 }}>Password</label>
              <input type="password" autoComplete={authTab === 'login' ? 'current-password' : 'new-password'} value={form.p} placeholder={authTab === 'register' ? 'Minimum 8 characters' : ''}
                onChange={e => setForm(p => ({ ...p, p: e.target.value }))}
                onKeyDown={e => e.key === 'Enter' && doAuth()}
                style={{ width: '100%', padding: '11px 14px', background: C.bg, border: `1px solid ${C.border}`, borderRadius: 11, color: C.text, fontFamily: C.sans, fontSize: 14, outline: 'none', transition: 'border-color .2s' }}
                onFocus={e => e.target.style.borderColor = C.primary}
                onBlur={e => e.target.style.borderColor = C.border}
              />
            </div>

            {/* Error */}
            {err && (
              <div style={{ padding: '10px 14px', background: 'rgba(255,76,94,.09)', border: '1px solid rgba(255,76,94,.3)', borderRadius: 10, color: '#ff7080', fontFamily: C.mono, fontSize: 10.5, lineHeight: 1.55 }}>
                ⚠ {err}
              </div>
            )}

            {/* Submit */}
            <button onClick={doAuth} disabled={busy} className="btn"
              style={{ padding: '13px', background: busy ? C.textDim : C.primary, border: 'none', borderRadius: 12, color: C.bg, fontFamily: C.sans, fontSize: 14, fontWeight: 700, cursor: busy ? 'not-allowed' : 'pointer', transition: 'all .2s', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 10, marginTop: 2 }}>
              {busy
                ? <><span style={{ width: 14, height: 14, border: '2px solid rgba(0,0,0,.3)', borderTopColor: C.bg, borderRadius: '50%', animation: 'spin .7s linear infinite', display: 'inline-block' }} /> Processing…</>
                : authTab === 'login' ? 'Sign In Securely →' : 'Create Account'}
            </button>
          </div>
        </div>

        {/* Note */}
        <div style={{ marginTop: 14, padding: '12px 16px', background: 'rgba(0,229,180,.04)', border: `1px solid rgba(0,229,180,.13)`, borderRadius: 12 }}>
          <div style={{ fontFamily: C.mono, fontSize: 8.5, color: C.textMid, letterSpacing: 3, marginBottom: 7, textAlign: 'center' }}>GETTING STARTED</div>
          <div style={{ fontFamily: C.mono, fontSize: 10, color: C.textDim, lineHeight: 1.8, textAlign: 'center' }}>
            Register two accounts in separate browser windows<br />to experience real-time E2E encrypted messaging.
          </div>
        </div>
      </div>
      {toast && <Toast {...toast} />}
    </div>
  );

  // ── LOBBY ─────────────────────────────────────
  if (view === 'lobby') return (
    <div style={{ height: '100vh', background: C.bg, display: 'flex', flexDirection: 'column' }}>
      <TopBar me={me} onLogout={logout} />

      <div style={{ flex: 1, overflowY: 'auto', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 24 }}>
        <div style={{ width: '100%', maxWidth: 520 }} className="fadeUp">

          <div style={{ textAlign: 'center', marginBottom: 34 }}>
            <div style={{ fontSize: 48, marginBottom: 14 }}>🛡️</div>
            <div style={{ fontSize: 22, fontWeight: 700, color: C.text, fontFamily: C.sans, marginBottom: 8 }}>Secure Conversations</div>
            <div style={{ color: C.textMid, fontSize: 13, fontFamily: C.sans, lineHeight: 1.7 }}>
              Select a contact to start an end-to-end encrypted session.<br />
              Your ECDH key is securely unlocked using your password.
            </div>
          </div>

          {/* Contact list */}
          {users.length === 0
            ? <div style={{ textAlign: 'center', padding: 48, color: C.textMid, fontFamily: C.mono, fontSize: 12 }}>No other users registered yet.</div>
            : <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginBottom: 24 }}>
                {users.map(u => (
                  <div key={u.username} onClick={() => openChat(u.username)} className="row"
                    style={{ display: 'flex', alignItems: 'center', gap: 14, padding: '18px 20px', background: C.surface, border: `1px solid ${C.border}`, borderRadius: 16, cursor: 'pointer', transition: 'all .2s' }}>
                    <div style={{ position: 'relative' }}>
                      <Avatar name={u.username} size={48} />
                      {online.has(u.username) && (
                        <span style={{ position: 'absolute', bottom: 1, right: 1, width: 11, height: 11, borderRadius: '50%', background: C.primary, border: `2px solid ${C.surface}`, boxShadow: `0 0 8px ${C.primary}` }} />
                      )}
                    </div>
                    <div style={{ flex: 1 }}>
                      <div style={{ fontSize: 15, fontWeight: 600, color: C.text, fontFamily: C.sans, marginBottom: 3 }}>{u.username}</div>
                      <div style={{ fontFamily: C.mono, fontSize: 8.5, color: online.has(u.username) ? C.primary : C.textMid, letterSpacing: 2 }}>
                        {online.has(u.username) ? '● ONLINE' : '○ OFFLINE'}
                      </div>
                    </div>
                    <span style={{ color: C.primary, fontSize: 20, opacity: .7 }}>→</span>
                  </div>
                ))}
              </div>
          }

          {/* Security spec */}
          <div style={{ padding: '16px 18px', background: 'rgba(0,229,180,.04)', border: `1px solid rgba(0,229,180,.1)`, borderRadius: 14 }}>
            <div style={{ fontFamily: C.mono, fontSize: 8.5, color: C.primary, letterSpacing: 3, marginBottom: 13 }}>SECURITY ARCHITECTURE</div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '8px 24px' }}>
              {[
                ['Passwords', 'bcrypt cost 12 (server)'],
                ['Key Exchange', 'ECDH P-256'],
                ['Encryption', 'AES-256-GCM (AEAD)'],
                ['Transport', 'Socket.IO over HTTPS/WSS'],
                ['Sessions', 'JWT HS256 · 1h expiry'],
                ['Key Storage', 'PBKDF2 + AES-GCM (client-side)'],
                ['Server Storage', 'Encrypted blobs only'],
                ['Abuse Prevention', 'Rate limiting (auth + msg)'],
              ].map(([k, v]) => (
                <div key={k} style={{ display: 'flex', gap: 7, alignItems: 'flex-start' }}>
                  <span style={{ color: C.primary, fontSize: 9, marginTop: 1.5, flexShrink: 0 }}>✓</span>
                  <div>
                    <span style={{ fontFamily: C.mono, fontSize: 8.5, color: C.text }}>{k}: </span>
                    <span style={{ fontFamily: C.mono, fontSize: 8.5, color: C.textMid }}>{v}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
      {toast && <Toast {...toast} />}
    </div>
  );

  // ── CHAT ──────────────────────────────────────
  const isPartnerTyping = typing.has(partner);

  return (
    <div style={{ height: '100vh', background: C.bg, display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>

      {/* Chat header */}
      <div style={{ padding: '11px 18px', borderBottom: `1px solid ${C.border}`, background: C.surface, display: 'flex', alignItems: 'center', gap: 11, flexShrink: 0 }}>
        <button onClick={() => { clearInterval(keyPollRef.current); setView('lobby'); setPartner(null); setSharedKey(null); setMsgs([]); setEncState('none'); }}
          style={{ background: 'none', border: 'none', color: C.textMid, cursor: 'pointer', fontSize: 22, padding: '2px 7px', borderRadius: 7, transition: 'color .2s', lineHeight: 1 }}
          onMouseOver={e => e.target.style.color = C.text}
          onMouseOut={e => e.target.style.color = C.textMid}>←</button>

        <div style={{ position: 'relative' }}>
          <Avatar name={partner} size={38} />
          {online.has(partner) && (
            <span style={{ position: 'absolute', bottom: 0, right: 0, width: 10, height: 10, borderRadius: '50%', background: C.primary, border: `2px solid ${C.surface}` }} />
          )}
        </div>

        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ fontSize: 14, fontWeight: 600, color: C.text, fontFamily: C.sans }}>
            {partner}
            {isPartnerTyping && <span style={{ fontFamily: C.mono, fontSize: 9, color: C.textMid, marginLeft: 8, animation: 'pulse 1s infinite' }}>typing…</span>}
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 5, marginTop: 1 }}>
            <span style={{ width: 5, height: 5, borderRadius: '50%', display: 'inline-block', background: encState === 'active' ? C.primary : C.warn, animation: encState === 'pending' ? 'pulse 1.2s infinite' : 'none' }} />
            <span style={{ fontFamily: C.mono, fontSize: 8.5, color: encState === 'active' ? C.primary : C.warn, letterSpacing: 2, whiteSpace: 'nowrap' }}>
              {encState === 'active' ? 'END-TO-END ENCRYPTED' : 'ESTABLISHING SECURE CHANNEL…'}
            </span>
          </div>
        </div>

        <button onClick={() => setSecOpen(p => !p)}
          style={{ padding: '6px 11px', background: secOpen ? 'rgba(0,229,180,.1)' : 'transparent', border: `1px solid ${secOpen ? C.primary : C.border}`, borderRadius: 9, color: secOpen ? C.primary : C.textMid, fontFamily: C.mono, fontSize: 8.5, cursor: 'pointer', letterSpacing: 2, transition: 'all .2s', whiteSpace: 'nowrap' }}>
          🔑 INFO
        </button>
        <button onClick={logout} style={{ padding: '6px 11px', background: 'transparent', border: `1px solid ${C.border}`, borderRadius: 9, color: C.textMid, fontFamily: C.mono, fontSize: 8.5, cursor: 'pointer', letterSpacing: 1.5, transition: 'all .2s' }}
          onMouseOver={e => e.target.style.borderColor = C.danger}
          onMouseOut={e => e.target.style.borderColor = C.border}>
          EXIT
        </button>
      </div>

      {/* Security info panel */}
      {secOpen && (
        <div style={{ background: C.surfaceHi, borderBottom: `1px solid ${C.border}`, padding: '14px 20px', flexShrink: 0 }} className="fadeIn">
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '12px 28px', maxWidth: 740, marginBottom: 12 }}>
            {[
              ['YOUR KEY FINGERPRINT', fingerprint(myPK)],
              ['PARTNER KEY FINGERPRINT', peerPK ? fingerprint(peerPK) : '(awaiting partner connection)'],
              ['CIPHER SUITE', 'ECDH P-256 + AES-256-GCM (AEAD)'],
              ['CHANNEL STATUS', encState === 'active' ? '✓ SECURE — ALL MESSAGES ARE ENCRYPTED' : '⏳ KEY EXCHANGE IN PROGRESS'],
            ].map(([label, val]) => (
              <div key={label}>
                <div style={{ fontFamily: C.mono, fontSize: 7.5, color: C.textMid, letterSpacing: 3, marginBottom: 5, textTransform: 'uppercase' }}>{label}</div>
                <div style={{ fontFamily: C.mono, fontSize: 10.5, color: label.includes('STATUS') ? (encState === 'active' ? C.primary : C.warn) : C.text, wordBreak: 'break-all', lineHeight: 1.5 }}>{val}</div>
              </div>
            ))}
          </div>
          <div style={{ padding: '8px 12px', background: 'rgba(0,229,180,.04)', border: `1px solid rgba(0,229,180,.1)`, borderRadius: 9, fontFamily: C.mono, fontSize: 8.5, color: C.textMid, lineHeight: 1.75 }}>
            <span style={{ color: C.primary }}>ℹ</span>&nbsp;
            Your private key is securely encrypted on your device using your password (PBKDF2 + AES-GCM) before being securely backed up to the server. The server never sees your plaintext private key. Compare fingerprints out-of-band to verify no MITM.
          </div>
        </div>
      )}

      {/* Messages */}
      <div style={{ flex: 1, overflowY: 'auto', padding: '18px 20px', display: 'flex', flexDirection: 'column' }}>
        {msgs.length === 0 && (
          <div style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', gap: 16, minHeight: 200, opacity: .6 }}>
            <div style={{ fontSize: 46, animation: encState === 'pending' ? 'pulse 1.4s infinite' : 'none' }}>
              {encState === 'active' ? '💬' : '🔑'}
            </div>
            <div style={{ fontFamily: C.mono, fontSize: 10, color: C.textMid, letterSpacing: 3, textAlign: 'center' }}>
              {encState === 'active' ? 'SECURE CHANNEL READY — SEND A MESSAGE' : 'PERFORMING ECDH KEY EXCHANGE…'}
            </div>
            {encState === 'pending' && (
              <div style={{ fontFamily: C.sans, fontSize: 12.5, color: C.textMid, textAlign: 'center', maxWidth: 300, lineHeight: 1.7 }}>
                Waiting for <strong style={{ color: C.text }}>{partner}</strong> to come online so keys can be exchanged.
              </div>
            )}
          </div>
        )}

        {msgs.map((m, i) => {
          const mine    = m.from === me;
          const prev    = msgs[i - 1];
          const showMeta = !prev || prev.from !== m.from || (m.timestamp - (prev.timestamp || 0)) > 120000;
          const text    = m.text ?? (m.pendingDecrypt ? '(decrypting…)' : m.ciphertext?.slice(0, 12) + '…');
          const statusIcon = m.status === 'read' ? '✓✓' : m.status === 'delivered' ? '✓✓' : '✓';
          const statusColor = m.status === 'read' ? C.blue : m.status === 'delivered' ? C.primaryDim : C.textDim;

          return (
            <div key={m.id} className="msgIn" style={{ display: 'flex', flexDirection: 'column', alignItems: mine ? 'flex-end' : 'flex-start', marginTop: showMeta ? 18 : 3 }}>
              {showMeta && (
                <div style={{ fontFamily: C.mono, fontSize: 8.5, color: C.textMid, marginBottom: 5, letterSpacing: 1 }}>
                  {mine ? 'YOU' : m.from?.toUpperCase() || 'UNKNOWN'} · {new Date(m.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                </div>
              )}
              <div style={{ maxWidth: '66%' }}>
                <div style={{
                  padding: '9px 14px',
                  borderRadius: mine ? '16px 16px 3px 16px' : '16px 16px 16px 3px',
                  background: mine ? C.sentGrad : C.recvBg,
                  color: mine ? C.sentText : C.text,
                  fontSize: 13.5, lineHeight: 1.58, wordBreak: 'break-word', fontFamily: C.sans,
                  boxShadow: mine ? '0 3px 14px rgba(0,200,150,.2)' : '0 2px 8px rgba(0,0,0,.28)',
                  opacity: m.status === 'sending' ? .7 : 1,
                  transition: 'opacity .3s',
                }}>
                  {text}
                </div>
                {mine && (
                  <div style={{ fontFamily: C.mono, fontSize: 8, marginTop: 4, display: 'flex', gap: 6, justifyContent: 'flex-end', alignItems: 'center' }}>
                    <span style={{ color: statusColor }}>{statusIcon}</span>
                    <span style={{ color: C.textDim }}>🔒 encrypted</span>
                  </div>
                )}
              </div>
            </div>
          );
        })}

        {/* Typing indicator */}
        {isPartnerTyping && (
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 10, paddingLeft: 2 }} className="fadeIn">
            <Avatar name={partner} size={24} />
            <div style={{ padding: '8px 14px', background: C.recvBg, borderRadius: '12px 12px 12px 3px', display: 'flex', gap: 4, alignItems: 'center' }}>
              {[0, 1, 2].map(i => (
                <span key={i} style={{ width: 5, height: 5, borderRadius: '50%', background: C.textMid, display: 'inline-block', animation: `pulse 1.2s infinite ${i * 0.2}s` }} />
              ))}
            </div>
          </div>
        )}

        <div ref={msgEndRef} />
      </div>

      {/* Input area */}
      <div style={{ padding: '12px 18px 16px', borderTop: `1px solid ${C.border}`, background: C.surface, flexShrink: 0 }}>
        {!sharedKey ? (
          <div style={{ padding: '13px', background: 'rgba(255,170,0,.07)', border: '1px solid rgba(255,170,0,.25)', borderRadius: 12, textAlign: 'center', fontFamily: C.mono, fontSize: 9.5, color: C.warn, letterSpacing: 1.5 }}>
            ⏳ WAITING FOR {partner?.toUpperCase() || 'PARTNER'} TO CONNECT BEFORE MESSAGING
          </div>
        ) : (
          <div style={{ display: 'flex', gap: 10, alignItems: 'flex-end' }}>
            <div style={{ flex: 1, background: C.bg, border: `1px solid ${C.border}`, borderRadius: 14, transition: 'border-color .2s' }}
              onFocusCapture={e => e.currentTarget.style.borderColor = C.primary}
              onBlurCapture={e => e.currentTarget.style.borderColor = C.border}>
              <textarea value={input} rows={1}
                onChange={handleInputChange}
                onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendMsg(); } }}
                placeholder="Type a message… Enter to send, Shift+Enter for newline"
                style={{ width: '100%', background: 'transparent', border: 'none', outline: 'none', resize: 'none', color: C.text, fontFamily: C.sans, fontSize: 13.5, padding: '11px 16px', maxHeight: 120, overflow: 'auto', lineHeight: 1.55, display: 'block' }}
              />
            </div>
            <button onClick={sendMsg} disabled={!input.trim()} className="btn"
              style={{ width: 46, height: 46, borderRadius: 13, background: input.trim() ? C.primary : C.border, border: 'none', cursor: input.trim() ? 'pointer' : 'default', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 22, transition: 'all .2s', flexShrink: 0, color: input.trim() ? C.bg : C.textDim }}>
              ↑
            </button>
          </div>
        )}
        <div style={{ textAlign: 'center', marginTop: 8 }}>
          <span style={{ fontFamily: C.mono, fontSize: 7.5, color: C.textDim, letterSpacing: 1 }}>
            🔒 AES-256-GCM · ONLY {me?.toUpperCase() || 'YOU'} & {partner?.toUpperCase() || 'PARTNER'} HOLD THE DECRYPTION KEY
          </span>
        </div>
      </div>

      {toast && <Toast {...toast} />}
    </div>
  );
}

// ─────────────────────────────────────────────
//  SUB-COMPONENTS
// ─────────────────────────────────────────────

function TopBar({ me, onLogout }) {
  return (
    <div style={{ padding: '13px 22px', borderBottom: `1px solid ${C.border}`, background: C.surface, display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexShrink: 0 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
        <span style={{ fontFamily: C.mono, fontSize: 18, fontWeight: 700, color: C.primary, letterSpacing: -1 }}>CIPHER</span>
        <span style={{ fontFamily: C.mono, fontSize: 8, color: C.textMid, letterSpacing: 2, borderLeft: `1px solid ${C.border}`, paddingLeft: 10 }}>v2.0 · E2E SECURE</span>
      </div>
      <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <Avatar name={me} size={28} />
          <span style={{ fontFamily: C.mono, fontSize: 11, color: C.textMid }}>
            <span style={{ color: C.text }}>{me}</span>
          </span>
        </div>
        <button onClick={onLogout}
          style={{ padding: '5px 12px', background: 'transparent', border: `1px solid ${C.border}`, borderRadius: 8, color: C.textMid, fontFamily: C.mono, fontSize: 8.5, cursor: 'pointer', letterSpacing: 1.5, transition: 'all .2s' }}
          onMouseOver={e => { e.target.style.borderColor = C.danger; e.target.style.color = C.danger; }}
          onMouseOut={e => { e.target.style.borderColor = C.border; e.target.style.color = C.textMid; }}>
          SIGN OUT
        </button>
      </div>
    </div>
  );
}

function Avatar({ name, size = 40 }) {
  const palettes = [
    ['#00e5b4', '#0092ff'],
    ['#ff6b6b', '#ffa502'],
    ['#a29bfe', '#74b9ff'],
    ['#fd79a8', '#e17055'],
    ['#55efc4', '#00cec9'],
    ['#fdcb6e', '#e17055'],
  ];
  const [c1, c2] = palettes[name ? name.charCodeAt(0) % palettes.length : 0];
  return (
    <div style={{ width: size, height: size, borderRadius: '50%', background: `linear-gradient(135deg, ${c1}, ${c2})`, display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: size * .42, fontWeight: 700, color: '#001e15', fontFamily: C.mono, flexShrink: 0, userSelect: 'none' }}>
      {name?.[0]?.toUpperCase() ?? '?'}
    </div>
  );
}

function Toast({ msg, type }) {
  const col = type === 'ok' ? C.primary : type === 'warn' ? C.warn : C.blue;
  return (
    <div style={{ position: 'fixed', bottom: 26, left: '50%', background: C.surface, border: `1px solid ${col}45`, borderRadius: 100, padding: '10px 22px', fontFamily: C.mono, fontSize: 11.5, color: col, animation: 'toastIn .3s cubic-bezier(.22,1,.36,1)', zIndex: 9999, whiteSpace: 'nowrap', boxShadow: `0 10px 36px rgba(0,0,0,.65)`, pointerEvents: 'none', transform: 'translateX(-50%)' }}>
      {msg}
    </div>
  );
}

// ─────────────────────────────────────────────
//  ERROR BOUNDARY — prevents blank screen crashes
// ─────────────────────────────────────────────

export class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, error: null };
  }
  static getDerivedStateFromError(error) {
    return { hasError: true, error };
  }
  componentDidCatch(error, info) {
    console.error('ErrorBoundary caught:', error, info);
  }
  render() {
    if (this.state.hasError) {
      return (
        <div style={{ height: '100vh', background: C.bg, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', gap: 20, padding: 32 }}>
          <div style={{ fontSize: 52 }}>⚠️</div>
          <div style={{ fontFamily: C.mono, fontSize: 18, fontWeight: 700, color: C.primary, letterSpacing: -0.5 }}>CIPHER — Error Recovery</div>
          <div style={{ fontFamily: C.sans, fontSize: 14, color: C.textMid, textAlign: 'center', maxWidth: 400, lineHeight: 1.7 }}>
            Something went wrong. This is usually caused by a session key mismatch.
          </div>
          <div style={{ fontFamily: C.mono, fontSize: 10, color: C.danger, background: 'rgba(255,76,94,.08)', border: '1px solid rgba(255,76,94,.2)', borderRadius: 10, padding: '10px 16px', maxWidth: 500, wordBreak: 'break-word' }}>
            {this.state.error?.message || 'Unknown error'}
          </div>
          <button
            onClick={() => { this.setState({ hasError: false, error: null }); window.location.reload(); }}
            style={{ padding: '12px 30px', background: C.primary, border: 'none', borderRadius: 12, color: C.bg, fontFamily: C.sans, fontSize: 14, fontWeight: 700, cursor: 'pointer', transition: 'all .2s' }}>
            Reload App
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
