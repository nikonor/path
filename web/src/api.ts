export class ApiError extends Error {
  constructor(
    public status: number,
    public code: number,
    message: string,
  ) {
    super(message)
  }
}

export async function post<T>(path: string, token?: string): Promise<T> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' }
  if (token) {
    headers.Authorization = `Bearer ${token}`
  }

  const resp = await fetch(path, { method: 'POST', headers, body: '{}' })
  if (!resp.ok) {
    let code = 0
    let message = resp.statusText
    try {
      const body = (await resp.json()) as { errorCode?: number; errorMessage?: string }
      code = body.errorCode ?? 0
      message = body.errorMessage ?? message
    } catch {
      // тело не JSON — оставляем statusText
    }
    throw new ApiError(resp.status, code, message)
  }
  return (await resp.json()) as T
}