/**
 * Configuration constants for the authentication service
 */

export const CONFIG = {
    // Service information
    SERVICE_NAME: 'W7S Auth',
    VERSION: '1.0.0',
    OAUTH_PROVIDER: 'Google',

    // Domain settings
    PRODUCTION_DOMAIN: 'w7s.cloud',
    AUTH_DOMAIN: 'auth.w7s.cloud',
    COOKIE_DOMAIN: '',

    // Default allowed domains (can be overridden by environment)
    DEFAULT_ALLOWED_DOMAINS: '',

    // Token settings
    TOKEN_EXPIRY_SECONDS: 24 * 60 * 60, // 24 hours
    TOKEN_ISSUER: 'https://auth.w7s.cloud',

    // Cookie settings
    COOKIE_NAME: 'session_token',
    COOKIE_PATH: '/',
    COOKIE_SAME_SITE: 'None' as const,

    // OAuth settings
    OAUTH_SCOPE: 'email profile openid',
    OAUTH_RESPONSE_TYPE: 'code',
    OAUTH_ACCESS_TYPE: 'offline',
    OAUTH_PROMPT: 'consent',

    // Security
    STATE_LENGTH: 32,

    // Ports
    DEFAULT_DEV_PORT: 5001,

    // Rate limiting (requests per window)
    RATE_LIMIT_WINDOW_MS: 15 * 60 * 1000, // 15 minutes
    RATE_LIMIT_MAX_REQUESTS: 100, // 100 requests per 15 minutes per IP
    RATE_LIMIT_AUTH_MAX: 10, // 10 auth attempts per 15 minutes per IP

    // Endpoints
    ENDPOINTS: {
        AUTH: '/auth',
        CALLBACK: '/callback',
        MAGIC_LINK_EXCHANGE: '/magic-link/exchange',
        MAGIC_LINK_VERIFY: '/magic-link/verify',
        LOGOUT: '/logout',
        VERIFY: '/verify',
        SESSION: '/session',
        CONFIG: '/config',
        HEALTH: '/health',
        DOCS: '/docs',
        TEST: '/test',
        INFO: '/info',
        DEBUG_OAUTH: '/debug-oauth'
    },

    // Google OAuth URLs
    GOOGLE_OAUTH_URL: 'https://accounts.google.com/o/oauth2/v2/auth',
    GOOGLE_TOKEN_URL: 'https://oauth2.googleapis.com/token',
    GOOGLE_USERINFO_URL: 'https://www.googleapis.com/oauth2/v2/userinfo',

    // GitHub OAuth URLs
    GITHUB_OAUTH_URL: 'https://github.com/login/oauth/authorize',
    GITHUB_TOKEN_URL: 'https://github.com/login/oauth/access_token',
    GITHUB_API_URL: 'https://api.github.com'
} as const;

export const ERROR_MESSAGES = {
    NO_REDIRECT_URI: 'No valid redirect_uri provided and unable to determine origin',
    INVALID_REDIRECT_URI: 'Invalid redirect_uri parameter',
    MISSING_CODE_STATE: 'Missing code or state parameter',
    INVALID_STATE: 'Invalid state parameter',
    TOKEN_EXCHANGE_FAILED: 'Token exchange failed',
    USERINFO_FAILED: 'User info request failed',
    ACCESS_DENIED: 'Access denied',
    AUTHENTICATION_FAILED: 'Authentication failed',
    NO_TOKEN: 'No authentication token found',
    INVALID_TOKEN: 'Invalid or expired token',
    TOKEN_EXPIRED: 'Token has expired',
    VERIFICATION_FAILED: 'Token verification failed'
} as const;

export const HTTP_STATUS = {
    OK: 200,
    FOUND: 302,
    BAD_REQUEST: 400,
    UNAUTHORIZED: 401,
    FORBIDDEN: 403,
    INTERNAL_ERROR: 500
} as const;
