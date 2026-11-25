const API_BASE = import.meta.env.VITE_API_BASE || 'http://localhost:4000';

const jsonHeaders = () => ({
  'Content-Type': 'application/json',
});

const getStoredToken = () => localStorage.getItem('secure_valt_token');

const authFetch = async (url, options = {}) => {
  const token = getStoredToken();
  const headers = { ...(options.headers || {}), ...jsonHeaders() };
  if (token) headers.Authorization = `Bearer ${token}`;

  const response = await fetch(`${API_BASE}${url}`, { credentials: 'include', ...options, headers });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.message || 'Request failed');
  }
  return data;
};

export const login = async (email, password) => {
  return authFetch('/api/auth/login', {
    method: 'POST',
    body: JSON.stringify({ email, password }),
  });
};

export const register = async (name, email, password) => {
  return authFetch('/api/auth/register', {
    method: 'POST',
    body: JSON.stringify({ name, email, password }),
  });
};

export const fetchItems = async () => {
  return authFetch('/api/items');
};

export const fetchSharedItems = async () => {
  return authFetch('/api/items/shared');
};

export const fetchOwnedShares = async () => {
  return authFetch('/api/items/shares/owned');
};

export const createItem = async (payload) => {
  return authFetch('/api/items', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
};

export const deleteItem = async (id, password) => {
  return authFetch(`/api/items/${id}`, {
    method: 'DELETE',
    body: JSON.stringify({ password }),
  });
};

export const shareItem = async (id, payload) => {
  return authFetch(`/api/items/${id}/share`, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
};

export const revokeShare = async (itemId, shareId) => {
  return authFetch(`/api/items/${itemId}/share/${shareId}`, { method: 'DELETE' });
};

export const verifyProof = async (id, fileHash) => {
  return authFetch(`/api/items/${id}/verify-proof`, {
    method: 'POST',
    body: JSON.stringify({ fileHash }),
  });
};

export const authorizeDownload = async (id, password) => {
  return authFetch(`/api/items/${id}/authorize-download`, {
    method: 'POST',
    body: JSON.stringify({ password }),
  });
};

export const fetchSecuritySummary = async () => {
  return authFetch('/api/items/security/summary');
};

export const fetchAuditLogs = async () => {
  return authFetch('/api/items/audit');
};

export const verifyAuditChain = async (startSequence = 1) => {
  return authFetch('/api/items/audit/verify', {
    method: 'POST',
    body: JSON.stringify({ startSequence }),
  });
};

export const logout = async () => {
  return authFetch('/api/auth/logout', { method: 'POST' });
};

export const saveSession = (user, token) => {
  localStorage.setItem('secure_valt_user', JSON.stringify(user));
  localStorage.setItem('secure_valt_token', token);
};

export const clearSession = () => {
  localStorage.removeItem('secure_valt_user');
  localStorage.removeItem('secure_valt_token');
};

export const getSession = () => {
  const stored = localStorage.getItem('secure_valt_user');
  return stored ? JSON.parse(stored) : null;
};
