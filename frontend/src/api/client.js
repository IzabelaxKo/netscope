import Cookies from 'js-cookie'

// Single source of truth for the API base. In development Vite proxies /api to
// http://127.0.0.1:5000 (see vite.config.js). Using relative paths lets the
// same build work in production behind a reverse proxy without code changes.
export const API_BASE = '/api'

export function getAuthHeaders() {
  const token = Cookies.get('session_token')?.trim()
  return {
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
  }
}

/**
 * Thin wrapper around fetch that:
 *  - resolves the /api base URL
 *  - attaches the session bearer token
 *  - parses JSON responses
 *  - throws a typed error on non-ok responses
 */
export async function apiFetch(path, options = {}) {
  const isFormData = options.body instanceof FormData

  const headers = {
    ...(!isFormData ? { 'Content-Type': 'application/json' } : {}),
    ...getAuthHeaders(),
    ...options.headers,
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  })

  let data
  try {
    data = await response.json()
  } catch {
    data = null
  }

  if (!response.ok) {
    const message =
      typeof data?.error === 'string' && data.error
        ? data.error
        : `Request failed with status ${response.status}.`
    const err = new Error(message)
    err.status = response.status
    err.data = data
    throw err
  }

  return data
}

/* -------------------------------------------------------------------------- */
/* Auth endpoints                                                             */
/* -------------------------------------------------------------------------- */

export const auth = {
  me: () => apiFetch('/auth/me'),
  telegramStatus: () => apiFetch('/telegram/status'),
  telegramLinkChallenge: () =>
    apiFetch('/telegram/link_challenge', { method: 'POST' }),
  telegramUnlink: () =>
    apiFetch('/telegram/link', { method: 'DELETE' }),
  telegramNotifications: (enabled) =>
    apiFetch('/telegram/notifications', {
      method: 'PATCH',
      body: JSON.stringify({ enabled }),
    }),
  login: (email, password) =>
    apiFetch('/login_user', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  register: (email, password) =>
    apiFetch('/users', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
}

/* -------------------------------------------------------------------------- */
/* Admin endpoints                                                            */
/* -------------------------------------------------------------------------- */

export const admin = {
  users: () => apiFetch('/admin/users'),
  userCreate: (body) =>
    apiFetch('/users', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  userEdit: (id, body) =>
    apiFetch(`/admin/user_edit/${id}`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  userDelete: (id) =>
    apiFetch(`/admin/users/${id}`, {
      method: 'DELETE',
    }),
  assets: () => apiFetch('/admin/assets'),
  assetCreate: (body) =>
    apiFetch('/assets', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  assetEdit: (id, body) =>
    apiFetch(`/admin/asset_edit/${id}`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  assetDelete: (id) =>
    apiFetch(`/admin/assets/${id}`, {
      method: 'DELETE',
    }),
  authRequests: () => apiFetch('/admin/authorization_requests'),
  authRequestUpdate: (id, status) =>
    apiFetch(`/admin/authorization_requests/${id}`, {
      method: 'POST',
      body: JSON.stringify({ status }),
    }),
  scanRuns: (params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([, value]) => value !== '' && value != null),
    ).toString()
    return apiFetch(`/admin/scan_runs${query ? `?${query}` : ''}`)
  },
}

/* -------------------------------------------------------------------------- */
/* User-scoped endpoints                                                      */
/* -------------------------------------------------------------------------- */

export const user = {
  assets: (uid) => apiFetch(`/user/assets/${uid}`),
  assetCreate: (body) =>
    apiFetch('/user/assets', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  assetEdit: (id, body) =>
    apiFetch(`/user/asset_edit/${id}`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  assetDelete: (id) =>
    apiFetch(`/user/assets/${id}`, {
      method: 'DELETE',
    }),
  authRequests: (uid) => apiFetch(`/user/authorization_requests/${uid}`),
  authRequestCreate: (body) =>
    apiFetch('/user/authorization_requests', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  authRequestDelete: (id) =>
    apiFetch(`/user/authorization_requests/${id}`, {
      method: 'DELETE',
    }),
  scanRuns: (uid, params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([, value]) => value !== '' && value != null),
    ).toString()
    return apiFetch(`/user/scan_runs/${uid}${query ? `?${query}` : ''}`)
  },
}
