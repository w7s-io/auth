/**
 * Type definitions for the CloudFlare Workers OAuth Authentication Service
 */

export interface Environment {
    GOOGLE_CLIENT_ID: string;
    GOOGLE_CLIENT_SECRET: string;
    GITHUB_CLIENT_ID?: string;
    GITHUB_CLIENT_SECRET?: string;
    AUTH_DOMAIN?: string;
    AUTH_PUBLIC_BASE_URL?: string;
    TOKEN_ISSUER?: string;
    ALLOWED_DOMAINS: string;
    ALLOWED_EMAILS: string;
    ALLOWED_REDIRECT_DOMAINS?: string;
    ALLOW_ANY_EMAIL_FOR_REDIRECT?: string;
    JWT_SECRET?: string; // Optional: For backward compatibility with HS256 tokens
    TOKEN_ENCRYPTION_SECRET?: string; // For encrypting OAuth tokens at rest
    GIT_COMMIT?: string;
    BUILD_ID?: string;
    BRANCH_NAME?: string;
    GIT_BRANCH?: string;
    GIT_COMMIT_HASH?: string;
    DEPLOYED_AT?: string;
    // R2 buckets
    AUTH_KEYS: R2Bucket; // Key storage
    TOKEN_STORAGE?: R2Bucket; // OAuth token storage
    GITHUB_TOKENS?: KVNamespace; // GitHub OAuth token storage (KV)
    OAUTH_TOKEN_CACHE?: KVNamespace; // OAuth token cache (KV)
    ASSETS?: Fetcher;
    MAILER_SERVICE?: Fetcher;
    MAILER_SERVICE_ORIGIN?: string;
    MAILER_TEMPLATE_MAGIC_LINK?: string;
    INTERNAL_API_TOKEN?: string;
    MAGIC_LINK_TTL_MINUTES?: string;
}

export interface KVNamespace {
    get(key: string): Promise<string | null>;
    put(
        key: string,
        value: string,
        options?: {
            expirationTtl?: number;
        }
    ): Promise<void>;
    delete(key: string): Promise<void>;
}

// CloudFlare R2 types
export interface R2Bucket {
    get(key: string): Promise<R2Object | null>;
    put(key: string, value: ArrayBuffer | string | ReadableStream, options?: {
        httpMetadata?: {
            contentType?: string;
            contentLanguage?: string;
            contentDisposition?: string;
            contentEncoding?: string;
            cacheControl?: string;
            cacheExpiry?: Date;
        };
        customMetadata?: Record<string, string>;
    }): Promise<void>;
    delete(key: string): Promise<void>;
    list(options?: { prefix?: string; limit?: number }): Promise<R2Objects>;
}

export interface R2Object {
    key: string;
    version: string;
    size: number;
    etag: string;
    httpEtag: string;
    checksums: R2Checksums;
    uploaded: Date;
    writeHttpMetadata(headers: Headers): void;
    arrayBuffer(): Promise<ArrayBuffer>;
    text(): Promise<string>;
    json<T>(): Promise<T>;
}

export interface R2Objects {
    objects: R2Object[];
    truncated: boolean;
    delimitedPrefixes: string[];
}

export interface R2Checksums {
    md5?: ArrayBuffer;
    sha1?: ArrayBuffer;
    sha256?: ArrayBuffer;
    sha384?: ArrayBuffer;
    sha512?: ArrayBuffer;
}

export interface JWTPayload {
    sub: string;
    email: string;
    name: string;
    domain: string;
    iat: number;
    exp: number;
    iss: string;
}

export interface JWTHeader {
    alg: string;
    typ: string;
    kid?: string; // Key ID for identifying which public key to use (RS256 only)
}

// Cryptographic key types
export interface KeyPair {
    kid: string; // Key ID (unique identifier)
    publicKey: CryptoKey;
    privateKey: CryptoKey;
    algorithm: 'RS256' | 'RS384' | 'RS512';
    createdAt: number;
    expiresAt?: number; // Optional expiration for key rotation
}

export interface StoredKeyPair {
    kid: string;
    publicKeyJwk: JsonWebKey;
    privateKeyJwk: JsonWebKey;
    algorithm: 'RS256' | 'RS384' | 'RS512';
    createdAt: number;
    expiresAt?: number;
}

export interface JWK {
    kty: string;
    kid: string;
    use: string;
    alg: string;
    n?: string; // RSA modulus
    e?: string; // RSA exponent
}

export interface JWKS {
    keys: JWK[];
}

export interface UserInfo {
    id: string;
    email: string;
    name: string;
    picture?: string;
    verified_email?: boolean;
}

export interface GoogleTokenResponse {
    access_token: string;
    refresh_token?: string;
    expires_in: number;
    token_type: string;
    scope: string;
    id_token?: string;
}

export interface AuthVerificationResult {
    isValid: boolean;
    user?: {
        id: string;
        email: string;
        name: string;
        domain: string;
    };
    token?: JWTPayload;
    error?: string;
}

export interface ServiceConfig {
    service: string;
    version: string;
    oauth_provider: string;
    client_id: string;
    allowed_domains: string[];
    allowed_emails: string[];
    redirect_uri: string;
    deployment?: {
        commit?: string;
        build_id?: string;
        branch?: string;
        deployed_at?: string;
    };
    endpoints: {
        auth: string;
        callback: string;
        logout: string;
        verify: string;
        config: string;
        health: string;
    };
}

export interface VerifyResponse {
    authenticated: boolean;
    user?: {
        id: string;
        email: string;
        name: string;
        domain: string;
    };
    token?: string;
    token_info?: {
        issued_at: number;
        expires_at: number;
        issuer: string;
    };
    error?: string;
}

export interface CookieOptions {
    domain?: string;
    path?: string;
    httpOnly?: boolean;
    secure?: boolean;
    sameSite?: 'Strict' | 'Lax' | 'None';
    maxAge?: number;
}

export interface CORSHeaders extends Record<string, string> {
    'Access-Control-Allow-Origin': string;
    'Access-Control-Allow-Methods': string;
    'Access-Control-Allow-Headers': string;
    'Access-Control-Allow-Credentials': string;
}

// OAuth Token Management Types

export interface UserTokens {
    userId: string;
    email: string;
    googleRefreshToken: string; // Encrypted
    googleAccessToken?: string; // Cached, short-lived
    tokenExpiry?: number; // Unix timestamp
    grantedScopes: string[]; // Array of granted scope strings
    consentDate: number; // Unix timestamp
    lastRefreshed: number; // Unix timestamp
    metadata?: {
        ipAddress?: string;
        userAgent?: string;
    };
}

export interface GitHubUserTokens {
    userId: string;
    githubUserId: string;
    login: string;
    name?: string;
    email?: string;
    avatarUrl?: string;
    accessToken: string; // Encrypted
    refreshToken?: string; // Encrypted
    tokenExpiry?: number; // Unix timestamp (ms)
    scopes: string[];
    createdAt: number;
    updatedAt: number;
}

export interface RegisteredService {
    serviceId: string;
    serviceName: string;
    allowedScopes: string[]; // Scopes this service can request
    secretKey: string; // For service authentication
    callbackUrls?: string[];
    active: boolean;
    createdAt: number;
}

export interface TokenRequest {
    grantType: 'authorization_code' | 'refresh_token' | 'client_credentials';
    clientId: string;
    clientSecret: string;
    code?: string; // For authorization_code grant
    refreshToken?: string; // For refresh_token grant
    userId?: string; // For client_credentials grant
    scopes?: string[];
    redirectUri?: string;
}

export interface TokenResponse {
    access_token: string;
    token_type: 'Bearer';
    expires_in: number;
    scope: string;
    refresh_token?: string;
}

export interface GoogleScope {
    id: string;
    name: string;
    description: string;
    googleScope: string;
}

export interface UserConsent {
    userId: string;
    serviceId: string;
    grantedScopes: string[];
    consentDate: number;
    expiresAt?: number;
}

export interface AuthorizationCode {
    code: string;
    userId: string;
    serviceId: string;
    scopes: string[];
    redirectUri: string;
    expiresAt: number;
    createdAt: number;
}

export interface ScopeCheckRequest {
    userId: string;
    scopes: string[];
}

export interface ScopeCheckResponse {
    hasScopes: boolean;
    grantedScopes: string[];
    missingScopes: string[];
}

export interface OAuthAuthorizeRequest {
    serviceId: string;
    scopes: string[];
    redirectUri: string;
    state?: string;
}

export interface OAuthTokenRequest {
    grant_type: 'authorization_code' | 'refresh_token';
    code?: string;
    refresh_token?: string;
    client_id: string;
    client_secret: string;
    redirect_uri?: string;
}

export interface OAuthTokenResponse {
    access_token: string;
    token_type: 'Bearer';
    expires_in: number;
    scope: string;
    refresh_token?: string;
}

export interface OAuthErrorResponse {
    error: 'invalid_request' | 'invalid_client' | 'invalid_grant' | 'unauthorized_client' | 'unsupported_grant_type' | 'invalid_scope' | 'access_denied' | 'consent_required';
    error_description?: string;
    error_uri?: string;
}
