/**
 * CIPHER — Socket & API Layer
 *
 * Provides:
 *  - REST API helpers (register, login, keys, messages)
 *  - Socket.IO singleton with JWT auth on every connection
 */

import { io } from 'socket.io-client';

const BASE = '';  // Vite proxy handles /api and /socket.io

// ─────────────────────────────────────────────
//  REST API HELPERS
// ─────────────────────────────────────────────

async function apiFetch(path, opts = {}, token = null) {
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(`${BASE}${path}`, { ...opts, headers: { ...headers, ...opts.headers } });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

export const api = {
  register:    (payload) =>
    apiFetch('/api/auth/register', { method: 'POST', body: JSON.stringify(payload) }),

  login:       (username, password) =>
    apiFetch('/api/auth/login', { method: 'POST', body: JSON.stringify({ username, password }) }),

  listUsers:   (token) =>
    apiFetch('/api/users', {}, token),

  postKey:     (publicKey, token) =>
    apiFetch('/api/keys', { method: 'POST', body: JSON.stringify({ publicKey }) }, token),

  getKey:      (username, token) =>
    apiFetch(`/api/keys/${encodeURIComponent(username)}`, {}, token),

  getMessages: (partner, token) =>
    apiFetch(`/api/messages/${encodeURIComponent(partner)}`, {}, token),
};

// ─────────────────────────────────────────────
//  SOCKET SINGLETON
// ─────────────────────────────────────────────

let socketInstance = null;

export function getSocket(token) {
  if (socketInstance) {
    socketInstance.disconnect();
    socketInstance = null;
  }

  socketInstance = io(BASE || window.location.origin, {
    auth: { token },
    transports: ['websocket', 'polling'],
    reconnection: true,
    reconnectionDelay: 1000,
    reconnectionAttempts: 10,
    timeout: 10000,
  });

  return socketInstance;
}

export function disconnectSocket() {
  if (socketInstance) {
    socketInstance.disconnect();
    socketInstance = null;
  }
}
