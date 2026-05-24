export type UiMeta = {
  serviceName: string
  version: string
  productionDomain: string
  authDomain: string
  currentUrl: string
  currentPath: string
  allowedDomains: string[]
  allowedEmails: string[]
  allowedRedirectDomains: string[]
  endpoints: Record<string, string>
  googleClientConfigured: boolean
  googleClientSecretConfigured: boolean
  tokenEncryptionConfigured: boolean
  mailerConfigured: boolean
  magicLinkConfigured: boolean
  magicLinkTtlMinutes: number
  serviceStartTime: string
}

export type VerifyPayload = {
  authenticated: boolean
  error?: string
  user?: {
    id: string
    email: string
    name: string
    domain: string
  }
  token_info?: {
    issued_at: number
    expires_at: number
    issuer: string
  }
}

export type DebugPayload = UiMeta & {
  redirectUri: string
  oauthRedirectUri: string
  requestHostname: string
  requestProtocol: string
  requestPort: string
  isLocalhost: boolean
}

export type ConsentPayload = {
  ok: boolean
  serviceId: string
  serviceName: string
  redirectUri: string
  requestedScopes: string[]
  grantedScopes: string[]
  newScopes: string[]
  state: string | null
  error?: string
}

export type MagicLinkRequestPayload = {
  ok: boolean
  delivered?: boolean
  message?: string
  error?: string
  expiresAt?: string
}
