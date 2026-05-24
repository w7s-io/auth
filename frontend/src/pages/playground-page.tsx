import { useState } from 'react'
import { KeyRound } from 'lucide-react'
import { Shell } from '@/components/shell'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { decodeJwtPart } from '@/lib/utils'

export function PlaygroundPage() {
  const [token, setToken] = useState('')
  const [header, setHeader] = useState<string>('Paste a token to inspect the header.')
  const [payload, setPayload] = useState<string>('Paste a token to inspect the payload.')

  function decode() {
    try {
      const parts = token.trim().split('.')
      if (parts.length !== 3) {
        throw new Error('JWT must have exactly 3 parts')
      }
      setHeader(JSON.stringify(JSON.parse(decodeJwtPart(parts[0])), null, 2))
      setPayload(JSON.stringify(JSON.parse(decodeJwtPart(parts[1])), null, 2))
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Unable to decode token'
      setHeader(message)
      setPayload(message)
    }
  }

  return (
    <Shell title="JWT Playground" description="Decode session tokens locally in the browser while still using the live auth service for JWKS and verification endpoints.">
      <section className="grid gap-5">
        <Card>
          <Badge className="mb-4">Token</Badge>
          <textarea value={token} onChange={(event) => setToken(event.target.value)} className="min-h-44 w-full rounded-[24px] border border-slate-200 bg-slate-50 p-4 font-mono text-xs text-slate-800 outline-none" placeholder="Paste a JWT here..." />
          <div className="mt-4 flex flex-wrap gap-3">
            <Button className="gap-2" onClick={decode}><KeyRound className="h-4 w-4" /> Decode</Button>
            <Button variant="secondary" onClick={() => { setToken(''); setHeader('Paste a token to inspect the header.'); setPayload('Paste a token to inspect the payload.') }}>Clear</Button>
          </div>
        </Card>
        <section className="grid gap-5 lg:grid-cols-2">
          <Card><Badge className="mb-4">Header</Badge><pre className="overflow-x-auto whitespace-pre-wrap text-xs text-slate-800">{header}</pre></Card>
          <Card><Badge className="mb-4">Payload</Badge><pre className="overflow-x-auto whitespace-pre-wrap text-xs text-slate-800">{payload}</pre></Card>
        </section>
      </section>
    </Shell>
  )
}
