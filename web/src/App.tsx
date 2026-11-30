import { useCallback, useEffect, useState } from 'react'
import { ApiError, post } from './api'
import { clearSession, consumeTokenFromUrl, loadSession, type Session } from './auth'

type User = {
  Id: string
}

export default function App() {
  const [session, setSession] = useState<Session | null>(() => consumeTokenFromUrl() ?? loadSession())

  const logout = useCallback(() => {
    clearSession()
    setSession(null)
  }, [])

  return session ? <Profile session={session} onLogout={logout} /> : <Login />
}

function Login() {
  return (
    <main className="card">
      <h1>path</h1>
      <p>Войдите через OIDC-провайдера, чтобы продолжить.</p>
      <a className="button" href="/path/auth/login">
        Войти
      </a>
    </main>
  )
}

function Profile({ session, onLogout }: { session: Session; onLogout: () => void }) {
  const [user, setUser] = useState<User | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    let cancelled = false
    post<User>('/path/auth/me', session.token)
      .then((u) => {
        if (!cancelled) setUser(u)
      })
      .catch((e: unknown) => {
        if (cancelled) return
        if (e instanceof ApiError && e.status === 401) {
          onLogout()
          return
        }
        setError(e instanceof Error ? e.message : 'Не удалось загрузить профиль')
      })
    return () => {
      cancelled = true
    }
  }, [session, onLogout])

  return (
    <main className="card">
      <h1>Профиль</h1>
      {error && <p className="error">{error}</p>}
      {!error && !user && <p>Загрузка…</p>}
      {user && (
        <dl>
          <dt>Идентификатор пользователя</dt>
          <dd className="mono">{user.Id}</dd>
        </dl>
      )}
      <button className="button secondary" onClick={onLogout}>
        Выйти
      </button>
    </main>
  )
}