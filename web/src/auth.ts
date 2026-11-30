const storageKey = 'path_auth'
const defaultTtlSec = 900

export type Session = {
  token: string
  expiresAt: number
}

export function consumeTokenFromUrl(): Session | null {
  const fragment = new URLSearchParams(window.location.hash.slice(1))
  const token = fragment.get('access_token')
  if (!token) {
    return null
  }

  const expiresIn = Number(fragment.get('expires_in'))
  const ttlSec = Number.isFinite(expiresIn) && expiresIn > 0 ? expiresIn : defaultTtlSec
  const session: Session = { token, expiresAt: Date.now() + ttlSec * 1000 }
  localStorage.setItem(storageKey, JSON.stringify(session))
  history.replaceState(null, '', window.location.pathname + window.location.search)
  return session
}

export function loadSession(): Session | null {
  const raw = localStorage.getItem(storageKey)
  if (!raw) {
    return null
  }
  try {
    const session = JSON.parse(raw) as Session
    if (!session.token || session.expiresAt <= Date.now()) {
      clearSession()
      return null
    }
    return session
  } catch {
    clearSession()
    return null
  }
}

export function clearSession() {
  localStorage.removeItem(storageKey)
}