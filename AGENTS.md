# W7S Auth Agent Notes

W7S Auth provides Google OAuth login, RS256 JWT sessions, JWKS discovery, and `/verify` session checks for services deployed on W7S.

Use the public auth base URL for this deployment:

```text
{{TOKEN_ISSUER}}
```

Login:

```text
{{TOKEN_ISSUER}}/auth?redirect_uri=<YOUR_APP_URL>
```

Verify:

```text
{{TOKEN_ISSUER}}/verify
```

JWKS:

```text
{{TOKEN_ISSUER}}/.well-known/jwks.json
```

Allowed identities: {{ALLOWED_IDENTITIES}}.

Services should validate `iss === "{{TOKEN_ISSUER}}"`, `exp > now`, and the user/domain policy appropriate for the service.
