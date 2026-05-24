import { useEffect, useState } from 'react'
import { CheckCircle2, ShieldAlert } from 'lucide-react'
import { Shell } from '@/components/shell'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { getAuthPath, getConsent, getLoginPath } from '@/lib/api'
import type { ConsentPayload } from '@/lib/types'

export function ConsentPage() {
  const [payload, setPayload] = useState<ConsentPayload | null>(null)

  useEffect(() => {
    void getConsent(window.location.search).then(({ payload, response }) => {
      if (response.status === 401) {
        window.location.href = getLoginPath(window.location.href)
        return
      }
      setPayload(payload)
    })
  }, [])

  if (!payload) {
    return <Shell title="Loading Consent" description="Preparing the OAuth consent request..." ><div /></Shell>
  }

  if (!payload.ok) {
    return <Shell title="Consent Error" description={payload.error ?? 'Unable to load consent context.'}><div /></Shell>
  }

  return (
    <Shell title="Grant Access" description={`${payload.serviceName} is requesting access to your Google account so it can act on your behalf for the approved scopes.`}>
      <section className="mx-auto max-w-3xl">
        <Card>
          <Badge className="mb-4">Consent</Badge>
          <div className="space-y-6">
            {payload.newScopes.length ? (
              <div className="space-y-3">
                <p className="text-sm font-semibold text-slate-900">This application will be able to:</p>
                {payload.newScopes.map((scope) => (
                  <div key={scope} className="flex items-start gap-3 rounded-2xl border border-slate-200 bg-slate-50 p-4 text-sm text-slate-700">
                    <CheckCircle2 className="mt-0.5 h-4 w-4 flex-none text-emerald-600" />
                    <span>{scope}</span>
                  </div>
                ))}
              </div>
            ) : null}

            {payload.grantedScopes.length ? (
              <div className="rounded-2xl border border-amber-200 bg-amber-50 p-4 text-sm text-amber-900">
                <div className="mb-2 flex items-center gap-2 font-semibold"><ShieldAlert className="h-4 w-4" /> Previously granted scopes</div>
                <p>{payload.grantedScopes.join(', ')}</p>
              </div>
            ) : null}

            <form method="POST" action={getAuthPath('/oauth/authorize/consent')} className="flex flex-wrap gap-3">
              <input type="hidden" name="client_id" value={payload.serviceId} />
              <input type="hidden" name="redirect_uri" value={payload.redirectUri} />
              <input type="hidden" name="scope" value={payload.requestedScopes.join(' ')} />
              {payload.state ? <input type="hidden" name="state" value={payload.state} /> : null}
              <Button name="action" value="deny" variant="secondary" type="submit">Deny</Button>
              <Button name="action" value="approve" type="submit">Allow Access</Button>
            </form>
          </div>
        </Card>
      </section>
    </Shell>
  )
}
