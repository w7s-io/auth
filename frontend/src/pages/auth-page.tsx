import { useEffect, useMemo, useState } from 'react'
import type { FormEvent } from 'react'
import { Mail } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { getGoogleLoginPath, getMeta, getVerify, requestMagicLink } from '@/lib/api'
import type { UiMeta, VerifyPayload } from '@/lib/types'

const DEFAULT_COPY = {
  badge: '',
  title: 'Sign in to continue',
  subtitle: 'Use Google or a magic link to continue securely.',
  note: 'Only the most recent sign-in email will work.',
}

function getRedirectUri() {
  const params = new URLSearchParams(window.location.search)
  return params.get('redirect_uri') || params.get('next') || `${window.location.origin}/test`
}

function getServiceOrigin(redirectUri: string) {
  try {
    return new URL(redirectUri).origin
  } catch {
    return null
  }
}

function getServiceHost(redirectUri: string) {
  try {
    return new URL(redirectUri).hostname
  } catch {
    return null
  }
}

function getUiCopy() {
  const params = new URLSearchParams(window.location.search)
  const badge = params.get('badge')?.trim()
  const title = params.get('title')?.trim()
  const subtitle = params.get('subtitle')?.trim()
  const note = params.get('note')?.trim()
  return {
    badge: badge || DEFAULT_COPY.badge,
    title: title || DEFAULT_COPY.title,
    subtitle: subtitle || DEFAULT_COPY.subtitle,
    note: note || DEFAULT_COPY.note,
  }
}

function getServiceLabel(hostname: string | null) {
  if (!hostname) return 'this service'
  return hostname.replace(/^www\./, '').replace(/^dev\./, '')
}

function shouldAutoRedirect(redirectUri: string) {
  try {
    const target = new URL(redirectUri, window.location.origin)
    const current = new URL(window.location.href)
    return target.toString() !== current.toString()
  } catch {
    return false
  }
}

function GoogleIcon() {
  return (
    <svg aria-hidden="true" className="h-5 w-5" viewBox="0 0 24 24">
      <path fill="#4285F4" d="M21.6 12.23c0-.68-.06-1.33-.17-1.96H12v3.7h5.39a4.6 4.6 0 0 1-2 3.02v2.5h3.24c1.9-1.76 2.97-4.35 2.97-7.26Z" />
      <path fill="#34A853" d="M12 22c2.7 0 4.97-.9 6.63-2.45l-3.24-2.5c-.9.6-2.04.96-3.39.96-2.6 0-4.8-1.76-5.58-4.12H3.07v2.58A10 10 0 0 0 12 22Z" />
      <path fill="#FBBC05" d="M6.42 13.89A6 6 0 0 1 6.1 12c0-.66.12-1.3.32-1.89V7.53H3.07A10 10 0 0 0 2 12c0 1.61.38 3.13 1.07 4.47l3.35-2.58Z" />
      <path fill="#EA4335" d="M12 5.98c1.47 0 2.8.5 3.84 1.5l2.88-2.88C16.96 2.95 14.7 2 12 2a10 10 0 0 0-8.93 5.53l3.35 2.58C7.2 7.74 9.4 5.98 12 5.98Z" />
    </svg>
  )
}

export function AuthPage() {
  const [meta, setMeta] = useState<UiMeta | null>(null)
  const [verify, setVerify] = useState<VerifyPayload | null>(null)
  const [email, setEmail] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [notice, setNotice] = useState<{ tone: 'success' | 'error'; text: string } | null>(null)
  const [logoFailed, setLogoFailed] = useState(false)

  const redirectUri = useMemo(() => getRedirectUri(), [])
  const serviceOrigin = useMemo(() => getServiceOrigin(redirectUri), [redirectUri])
  const serviceHost = useMemo(() => getServiceHost(redirectUri), [redirectUri])
  const serviceLabel = useMemo(() => getServiceLabel(serviceHost), [serviceHost])
  const googleHref = useMemo(() => getGoogleLoginPath(redirectUri), [redirectUri])
  const copy = useMemo(() => getUiCopy(), [])
  const logoUrl = serviceOrigin ? `${serviceOrigin}/logo.png` : null

  useEffect(() => {
    document.title = copy.title
  }, [copy.title])

  useEffect(() => {
    void Promise.all([getMeta(), getVerify()]).then(([metaResult, verifyResult]) => {
      const metaPayload = metaResult.payload
      const verifyPayload = verifyResult.payload
      setMeta(metaPayload && Array.isArray(metaPayload.allowedDomains) ? metaPayload : null)
      setVerify(verifyPayload && typeof verifyPayload.authenticated === 'boolean' ? verifyPayload : null)
    })
  }, [])

  useEffect(() => {
    if (!verify?.authenticated || !shouldAutoRedirect(redirectUri)) {
      return
    }
    window.location.replace(redirectUri)
  }, [redirectUri, verify])

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setSubmitting(true)
    setNotice(null)
    try {
      const { response, payload } = await requestMagicLink({ email, redirectUri })
      if (!response.ok || !payload?.ok) {
        setNotice({
          tone: 'error',
          text: payload?.error ?? 'Unable to send the sign-in link right now.',
        })
        return
      }
      setNotice({
        tone: 'success',
        text: payload.message ?? 'Check your inbox for a sign-in link.',
      })
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <main className="min-h-screen bg-[radial-gradient(circle_at_top_left,rgba(255,255,255,0.92),transparent_28%),radial-gradient(circle_at_bottom_right,rgba(202,228,255,0.85),transparent_30%),linear-gradient(135deg,#f4f1ec_0%,#edf4ff_100%)] px-6 py-12">
      <div className="mx-auto flex min-h-[calc(100vh-6rem)] max-w-3xl items-center justify-center">
        <section className="w-full max-w-[440px] rounded-[28px] border border-black/5 bg-white/96 p-8 shadow-[0_30px_80px_rgba(30,41,59,0.12)] backdrop-blur">
          <div className="flex flex-col items-center text-center">
            {logoUrl && !logoFailed ? (
              <img
                src={logoUrl}
                alt={`${serviceLabel} logo`}
                className="mb-5 max-h-14 w-auto object-contain"
                onError={() => setLogoFailed(true)}
              />
            ) : (
              <div className="mb-5 text-2xl font-semibold tracking-tight text-slate-950">{serviceLabel}</div>
            )}

            <p className="max-w-sm text-sm leading-6 text-slate-600">
              Continue securely on {serviceLabel}.
            </p>

            {copy.badge ? (
              <div className="mt-6 rounded-full border border-emerald-200 bg-emerald-50 px-4 py-1 text-sm font-semibold text-emerald-700">
                {copy.badge}
              </div>
            ) : null}

            <h1 className="mt-5 text-[2rem] font-semibold leading-tight tracking-tight text-slate-950">
              {copy.title}
            </h1>
            <p className="mt-3 max-w-sm text-base leading-7 text-slate-600">
              {copy.subtitle}
            </p>
            <p className="mt-2 max-w-sm text-sm leading-6 text-slate-500">
              {copy.note}
            </p>
          </div>

          <form className="mt-8 space-y-4" onSubmit={(event) => void handleSubmit(event)}>
            <label className="block text-sm font-semibold text-slate-900" htmlFor="email">
              Email address
            </label>
            <input
              id="email"
              type="email"
              required
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              placeholder="you@example.com"
              className="w-full rounded-[18px] border border-slate-200 bg-white px-4 py-4 text-base text-slate-900 outline-none transition focus:border-slate-400 focus:ring-4 focus:ring-slate-100"
            />
            {notice ? (
              <div className={`rounded-[18px] border px-4 py-3 text-sm ${notice.tone === 'success' ? 'border-emerald-200 bg-emerald-50 text-emerald-900' : 'border-rose-200 bg-rose-50 text-rose-900'}`}>
                {notice.text}
              </div>
            ) : null}
            <Button
              type="submit"
              className="h-12 w-full rounded-full bg-slate-950 text-base font-semibold text-white hover:bg-slate-800"
              disabled={submitting}
            >
              <Mail className="mr-2 h-4 w-4" />
              {submitting ? 'Sending...' : 'Send Magic Link'}
            </Button>
          </form>

          <div className="my-6 flex items-center gap-4 text-sm text-slate-400">
            <div className="h-px flex-1 bg-slate-200" />
            <span>or</span>
            <div className="h-px flex-1 bg-slate-200" />
          </div>

          <a href={googleHref}>
            <Button
              type="button"
              variant="secondary"
              className="h-12 w-full rounded-full border border-slate-200 bg-white text-base font-semibold text-slate-900 hover:bg-slate-50"
            >
              <GoogleIcon />
              <span className="ml-3">Continue with Google</span>
            </Button>
          </a>

          {verify?.authenticated ? (
            <div className="mt-6 rounded-[18px] border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900">
              Signed in as {verify.user?.email}. Redirecting to {serviceLabel}...
            </div>
          ) : null}

          {meta && serviceHost ? null : (
            <div className="mt-6 text-center text-xs text-slate-400">
              Powered by W7S Auth.
            </div>
          )}
        </section>
      </div>
    </main>
  )
}
