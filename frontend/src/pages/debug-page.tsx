import { useEffect, useState } from 'react'
import { Bug, ExternalLink } from 'lucide-react'
import { Shell } from '@/components/shell'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { getDebug, getGoogleLoginPath } from '@/lib/api'
import type { DebugPayload } from '@/lib/types'

export function DebugPage() {
  const [payload, setPayload] = useState<DebugPayload | null>(null)

  useEffect(() => {
    void getDebug(window.location.search).then(({ payload }) => setPayload(payload))
  }, [])

  return (
    <Shell
      title="OAuth Debug"
      description="Inspect the exact redirect URI and host details the auth service will send to Google."
      actions={<a href={getGoogleLoginPath(payload?.redirectUri ?? `${window.location.origin}/test`)}><Button className="gap-2"><ExternalLink className="h-4 w-4" /> Test OAuth</Button></a>}
    >
      <section className="grid gap-5 lg:grid-cols-2">
        <Card>
          <Badge className="mb-4">Request</Badge>
          <div className="space-y-3 text-sm text-slate-700">
            <p><strong>Hostname:</strong> {payload?.requestHostname}</p>
            <p><strong>Protocol:</strong> {payload?.requestProtocol}</p>
            <p><strong>Port:</strong> {payload?.requestPort || '(default)'}</p>
            <p><strong>Is localhost:</strong> {String(payload?.isLocalhost)}</p>
          </div>
        </Card>
        <Card>
          <Badge className="mb-4">OAuth</Badge>
          <div className="space-y-3 text-sm text-slate-700">
            <p><strong>OAuth Redirect URI:</strong> {payload?.oauthRedirectUri}</p>
            <p><strong>Final Redirect URI:</strong> {payload?.redirectUri}</p>
            <p><strong>Google Client Secret:</strong> {payload?.googleClientSecretConfigured ? 'Configured' : 'Missing'}</p>
          </div>
        </Card>
      </section>

      <section className="mt-6">
        <Card>
          <Badge className="mb-4">Checklist</Badge>
          <div className="space-y-3 text-sm text-slate-700">
            <p className="font-semibold text-slate-900"><Bug className="mr-2 inline h-4 w-4" /> Add this exact URI to Google:</p>
            <div className="rounded-2xl border border-slate-200 bg-slate-50 p-4 font-mono text-xs text-slate-800">{payload?.oauthRedirectUri}</div>
          </div>
        </Card>
      </section>
    </Shell>
  )
}
