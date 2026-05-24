import { useEffect, useState } from 'react'
import { BookOpen, HeartPulse, Settings2, TestTube2 } from 'lucide-react'
import { Shell } from '@/components/shell'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { getAuthPath, getMeta } from '@/lib/api'
import type { UiMeta } from '@/lib/types'

export function InfoPage() {
  const [meta, setMeta] = useState<UiMeta | null>(null)

  useEffect(() => {
    void getMeta().then(({ payload }) => setMeta(payload && Array.isArray(payload.allowedDomains) ? payload : null))
  }, [])

  return (
    <Shell
      title="Authentication Service"
      description="Google OAuth, JWT session verification, and delegated consent flows for W7S services."
      actions={
        <>
          <a href={getAuthPath('/health')}><Button variant="secondary" className="gap-2"><HeartPulse className="h-4 w-4" /> Health</Button></a>
          <a href={getAuthPath('/config')}><Button variant="secondary" className="gap-2"><Settings2 className="h-4 w-4" /> Config</Button></a>
          <a href={getAuthPath('/docs')}><Button variant="secondary" className="gap-2"><BookOpen className="h-4 w-4" /> Docs</Button></a>
          <a href={getAuthPath('/test')}><Button className="gap-2"><TestTube2 className="h-4 w-4" /> Test Interface</Button></a>
        </>
      }
    >
      <section className="grid gap-5 lg:grid-cols-[1.2fr,0.8fr]">
        <Card>
          <Badge className="mb-4">Allowed Access</Badge>
          <div className="grid gap-3 md:grid-cols-2">
            <div>
              <p className="mb-2 text-sm font-semibold text-slate-900">Allowed Domains</p>
              <div className="space-y-2">{meta?.allowedDomains?.length ? meta.allowedDomains.map((domain) => <div key={domain} className="rounded-2xl border border-slate-200 bg-slate-50 px-4 py-3 text-sm text-slate-700">@{domain}</div>) : <p className="text-sm text-slate-500">No domain restrictions configured.</p>}</div>
            </div>
            <div>
              <p className="mb-2 text-sm font-semibold text-slate-900">Allowed Emails</p>
              <div className="space-y-2">{meta?.allowedEmails?.length ? meta.allowedEmails.map((email) => <div key={email} className="rounded-2xl border border-slate-200 bg-slate-50 px-4 py-3 text-sm text-slate-700">{email}</div>) : <p className="text-sm text-slate-500">No specific emails configured.</p>}</div>
            </div>
          </div>
        </Card>
        <Card>
          <Badge className="mb-4">Service</Badge>
          <div className="space-y-3 text-sm text-slate-700">
            <p><span className="font-semibold text-slate-900">Version:</span> {meta?.version ?? '...'}</p>
            <p><span className="font-semibold text-slate-900">Auth Domain:</span> {meta?.authDomain ?? '...'}</p>
            <p><span className="font-semibold text-slate-900">Current Origin:</span> {meta?.currentUrl ?? '...'}</p>
            <p><span className="font-semibold text-slate-900">Google Client:</span> {meta?.googleClientConfigured ? 'Configured' : 'Missing'}</p>
            <p><span className="font-semibold text-slate-900">Token Encryption:</span> {meta?.tokenEncryptionConfigured ? 'Configured' : 'Missing'}</p>
          </div>
        </Card>
      </section>
    </Shell>
  )
}
