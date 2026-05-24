import { AuthPage } from '@/pages/auth-page'
import { ConsentPage } from '@/pages/consent-page'
import { DebugPage } from '@/pages/debug-page'
import { InfoPage } from '@/pages/info-page'
import { PlaygroundPage } from '@/pages/playground-page'
import { TestPage } from '@/pages/test-page'

export function App() {
  const path = window.location.pathname

  if (path === '/auth' || path === '/_auth/login') return <AuthPage />
  if (path === '/test' || path === '/_auth/test') return <TestPage />
  if (path === '/debug-oauth' || path === '/_auth/debug-oauth') return <DebugPage />
  if (path === '/playground' || path === '/_auth/playground') return <PlaygroundPage />
  if (path === '/consent' || path === '/_auth/consent') return <ConsentPage />
  return <InfoPage />
}
