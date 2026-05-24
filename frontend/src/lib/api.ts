import type { ConsentPayload, DebugPayload, MagicLinkRequestPayload, UiMeta, VerifyPayload } from './types'

export function getMountedAuthBase() {
  const configuredBase = import.meta.env.VITE_AUTH_BASE_PATH?.replace(/\/+$/, '')
  if (configuredBase) return configuredBase

  const path = window.location.pathname
  if (path === '/_auth' || path.startsWith('/_auth/')) {
    return '/_auth'
  }
  return ''
}

export function getAuthPath(path: string) {
  return `${getMountedAuthBase()}${path}`
}

export function getLoginPath(redirectUri: string) {
  if (getMountedAuthBase()) {
    return `${getMountedAuthBase()}/login?next=${encodeURIComponent(redirectUri)}`
  }
  return `/auth?redirect_uri=${encodeURIComponent(redirectUri)}`
}

export function getGoogleLoginPath(redirectUri: string) {
  if (getMountedAuthBase()) {
    return `${getMountedAuthBase()}/google?next=${encodeURIComponent(redirectUri)}`
  }
  return `/auth?provider=google&redirect_uri=${encodeURIComponent(redirectUri)}`
}

export function getVerifyPath() {
  if (getMountedAuthBase()) {
    return `${getMountedAuthBase()}/session`
  }
  return '/verify'
}

function getApiUrl(path: string) {
  return `${getMountedAuthBase()}${path}`
}

async function request<T>(input: string, init?: RequestInit) {
  const response = await fetch(input, {
    credentials: 'include',
    headers: {
      'content-type': 'application/json',
      ...(init?.headers ?? {}),
    },
    ...init,
  })
  const payload = await response.json().catch(() => null)
  return { response, payload: payload as T }
}

export const getMeta = () => request<UiMeta>(getApiUrl('/api/ui/meta'))
export const getVerify = () => request<VerifyPayload>(getVerifyPath())
export const getDebug = (search: string) => request<DebugPayload>(getApiUrl(`/api/ui/debug-oauth${search}`))
export const getConsent = (search: string) => request<ConsentPayload>(getApiUrl(`/api/ui/consent${search}`))
export const requestMagicLink = (input: { email: string; redirectUri: string }) =>
  request<MagicLinkRequestPayload>(getApiUrl('/api/ui/magic-link/request'), {
    method: 'POST',
    body: JSON.stringify(input),
  })
