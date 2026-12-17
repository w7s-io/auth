# W7S Auth

Reusable Google authentication service for W7S apps.

This repo is designed to be cloned and deployed with `w7s-io/w7s-deploy@v1`. A clone deployed as `github.com/<owner>/auth` is served at:

```text
https://<owner>.w7s.cloud/auth/
```

For example, `github.com/guerrerocarlos/auth` deploys to:

```text
https://guerrerocarlos.w7s.cloud/auth/
```

## What It Provides

- Google OAuth login.
- RS256 session JWTs.
- Host cookies for apps served on the same W7S owner domain.
- `/verify` and `/session` endpoints for checking the current user.
- JWKS and OpenID discovery endpoints.
- Optional OAuth token broker and magic-link routes copied from the original service.

## Deploy

```yaml
name: Deploy

on: push

permissions:
  contents: read

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5

      - uses: actions/setup-node@v5
        with:
          node-version: 22
          cache: npm

      - run: npm ci
      - run: npm --prefix frontend ci
      - run: npm run build
        env:
          VITE_AUTH_BASE_PATH: /auth

      - uses: w7s-io/w7s-deploy@v1
        with:
          token: ${{ github.token }}
```

The included workflow already does this. `w7s.json` declares the storage bindings and runtime values that the action should pass to W7S.

## GitHub Variables And Secrets

Set these in the cloned repo.

Variables:

- `GOOGLE_CLIENT_ID`
- `AUTH_PUBLIC_BASE_URL`, optional. Defaults to `https://<owner>.w7s.cloud/<repo>`.
- `ALLOWED_EMAILS`, for example `person@example.com`.
- `ALLOWED_DOMAINS`, for example `example.com`.
- `ALLOWED_REDIRECT_DOMAINS`, for example `<owner>.w7s.cloud`.

Secrets:

- `GOOGLE_CLIENT_SECRET`
- `TOKEN_ENCRYPTION_SECRET`, optional unless using the OAuth token broker.

For `guerrerocarlos/auth`, the Google OAuth authorized redirect URI should include:

```text
https://guerrerocarlos.w7s.cloud/auth/callback
```

## App Integration

Redirect unauthenticated users to:

```text
https://guerrerocarlos.w7s.cloud/auth/auth?redirect_uri=https%3A%2F%2Fguerrerocarlos.w7s.cloud%2Fnotepad%2F
```

Verify a session from another service on the same owner domain:

```ts
const response = await fetch('https://guerrerocarlos.w7s.cloud/auth/verify', {
  credentials: 'include',
});

const session = await response.json();
```

For backend verification, forward the incoming `Cookie` header to `/auth/verify`.

## Storage

This repo declares first-class W7S storage in `w7s.json`:

- `AUTH_KEYS` and `TOKEN_STORAGE` are R2 buckets.
- `GITHUB_TOKENS` and `OAUTH_TOKEN_CACHE` are KV namespaces.

W7S creates one durable set of resources per repository and environment, then reuses those resources on later deploys. The in-memory compatibility layer remains only as a local/fallback path when those bindings are absent.
