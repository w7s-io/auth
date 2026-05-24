export type GeneratedAuthConfig = {
    AUTH_PUBLIC_BASE_URL?: string;
    AUTH_DOMAIN?: string;
    TOKEN_ISSUER?: string;
    GOOGLE_CLIENT_ID?: string;
    GOOGLE_CLIENT_SECRET?: string;
    TOKEN_ENCRYPTION_SECRET?: string;
    ALLOWED_DOMAINS?: string;
    ALLOWED_EMAILS?: string;
    ALLOWED_REDIRECT_DOMAINS?: string;
    ALLOW_ANY_EMAIL_FOR_REDIRECT?: string;
    GIT_BRANCH?: string;
    GIT_COMMIT_HASH?: string;
    DEPLOYED_AT?: string;
    AUTH_KEY_ID?: string;
    AUTH_PRIVATE_JWK?: JsonWebKey;
    AUTH_PUBLIC_JWK?: JsonWebKey;
};

export const GENERATED_CONFIG: GeneratedAuthConfig = {};
