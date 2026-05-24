import { useEffect, useState } from 'react'
import { LogIn, LogOut, RefreshCcw, ShieldCheck } from 'lucide-react'
import { Shell } from '@/components/shell'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { getAuthPath, getGoogleLoginPath, getLoginPath, getMeta, getVerify, getVerifyPath } from '@/lib/api'
import type { UiMeta, VerifyPayload } from '@/lib/types'
import { formatDateTime } from '@/lib/utils'

export function TestPage() {
  const [meta, setMeta] = useState<UiMeta | null>(null)
  const [verify, setVerify] = useState<VerifyPayload | null>(null)

  async function refresh() {
    const [{ payload: metaPayload }, { payload: verifyPayload }] = await Promise.all([getMeta(), getVerify()])
    setMeta(metaPayload && Array.isArray(metaPayload.allowedDomains) ? metaPayload : null)
    setVerify(verifyPayload && typeof verifyPayload.authenticated === 'boolean' ? verifyPayload : null)
  }

  useEffect(() => {
    void refresh()
    const interval = window.setInterval(() => void refresh(), 30000)
    return () => window.clearInterval(interval)
  }, [])

  const redirectToSelf = `${window.location.origin}/test`

  return (
    <Shell
      title="Auth Test Interface"
      description="Exercise the live login, logout, and session verification flow from a frontend app backed by the same Worker endpoints."
      actions={<Button variant="secondary" className="gap-2" onClick={() => void refresh()}><RefreshCcw className="h-4 w-4" /> Refresh</Button>}
    >
      <section className="grid gap-5 xl:grid-cols-[1.2fr,0.8fr]">
        <Card>
          <Badge className="mb-4">Session</Badge>
          {verify?.authenticated ? (
            <div className="space-y-4">
              <div className="rounded-[24px] border border-emerald-200 bg-emerald-50 p-5 text-sm text-emerald-900">
                <div className="mb-3 flex items-center gap-2 font-semibold"><ShieldCheck className="h-4 w-4" /> Authenticated</div>
                <p><strong>Name:</strong> {verify.user?.name}</p>
                <p><strong>Email:</strong> {verify.user?.email}</p>
                <p><strong>Domain:</strong> {verify.user?.domain}</p>
                <p><strong>Issued:</strong> {formatDateTime((verify.token_info?.issued_at ?? 0) * 1000)}</p>
                <p><strong>Expires:</strong> {formatDateTime((verify.token_info?.expires_at ?? 0) * 1000)}</p>
              </div>
              <div className="flex flex-wrap gap-3">
                <a href={getAuthPath(`/logout?redirect_uri=${encodeURIComponent(redirectToSelf)}`)}><Button variant="secondary" className="gap-2"><LogOut className="h-4 w-4" /> Logout</Button></a>
              </div>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="rounded-[24px] border border-amber-200 bg-amber-50 p-5 text-sm text-amber-900">
                <div className="mb-3 font-semibold">No Active Session</div>
                <p>{verify?.error ?? 'No authentication token found.'}</p>
              </div>
              <a href={getGoogleLoginPath(redirectToSelf)}><Button className="gap-2"><LogIn className="h-4 w-4" /> Test Login</Button></a>
            </div>
          )}
        </Card>
        <Card>
          <Badge className="mb-4">Config</Badge>
          <div className="space-y-3 text-sm text-slate-700">
            <p><span className="font-semibold text-slate-900">Current URL:</span> {meta?.currentUrl}</p>
            <p><span className="font-semibold text-slate-900">Google Client:</span> {meta?.googleClientConfigured ? 'Configured' : 'Missing'}</p>
            <p><span className="font-semibold text-slate-900">Client Secret:</span> {meta?.googleClientSecretConfigured ? 'Configured' : 'Missing'}</p>
            <p><span className="font-semibold text-slate-900">Allowed Domains:</span> {meta?.allowedDomains?.join(', ') || 'n/a'}</p>
            <div className="pt-2">
              <a href={getVerifyPath()}><Button variant="secondary">Raw Verify JSON</Button></a>
            </div>
          </div>
        </Card>
      </section>
    </Shell>
  )
}
