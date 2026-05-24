/**
 * Hono OAuth Authentication Service
 * Handles Google OAuth authentication and redirects users back to their origin
 * Compatible with CloudFlare Workers, Node.js, and other cloud platforms
 */

import { Hono, type Context } from 'hono';
import { cors } from 'hono/cors';
import type {
    Environment,
    JWTPayload,
    UserInfo,
    GoogleTokenResponse,
    ServiceConfig,
    VerifyResponse,
    RegisteredService,
    KeyPair
} from './types';
import { createJWT, verifyJWT, verifyJWTHS256, extractKid } from './jwt';
import { CONFIG, ERROR_MESSAGES, HTTP_STATUS } from './constants';
import { logger } from './logger';
import { createRateLimitMiddleware } from './rateLimit';
import { revocationStore, generateTokenId } from './revocation';
import {
    initializeKeys,
    loadKeyPair,
    loadPublicKey,
    getJWKS,
    rotateKeys,
    listKeyIds,
    getActiveKeyId
} from './keyManager';
import agentsDocTemplate from '../AGENTS.md';
import { handleCheckScopes, handleAuthorize, handleConsentSubmit, handleTokenExchange, handleDirectToken, loadAuthorizationConsentContext } from './oauthHandlers';
import { handleGitHubAuthorize, handleGitHubLogin, handleGitHubCallback, handleGitHubToken, handleGitHubStatus } from './githubOAuth';
import { createRuntimeEnv } from './w7sRuntime';

const app = new Hono<{ Bindings: Environment }>();

// Store service startup time
const SERVICE_START_TIME = new Date().toISOString();

// Cache for the active key pair (to avoid R2 lookups on every request)
let cachedKeyPair: KeyPair | null = null;
let keyPairCacheExpiry = 0;
const KEY_CACHE_TTL = 5 * 60 * 1000; // 5 minutes
const MAGIC_LINK_TEMPLATE_SLUG = 'auth-magic-link';
const MAGIC_LINK_DEFAULT_TTL_MINUTES = 30;

type MagicLinkRecord = {
    email: string;
    redirectUri: string;
    createdAt: number;
    expiresAt: number;
    usedAt?: number;
    requestIp?: string;
    userAgent?: string;
};

type MagicLinkExchange = {
    token: string;
    redirectUri: string;
    user: {
        id: string;
        email: string;
        name: string;
        domain: string;
    };
};

function getAuthDomain(env: Environment): string {
    return env.AUTH_DOMAIN || CONFIG.AUTH_DOMAIN;
}

function getTokenIssuer(env: Environment): string {
    return env.TOKEN_ISSUER || `https://${getAuthDomain(env)}`;
}

function getPublicBaseUrl(c: Context<{ Bindings: Environment }>): string {
    const configured = c.env.AUTH_PUBLIC_BASE_URL?.trim().replace(/\/+$/, '');
    if (configured) return configured;
    return getCorrectBaseUrl(new URL(c.req.url));
}

function getPublicEndpointUrl(c: Context<{ Bindings: Environment }>, pathname: string): string {
    const normalizedPath = pathname.startsWith('/') ? pathname : `/${pathname}`;
    return `${getPublicBaseUrl(c)}${normalizedPath}`;
}

const DEV_QA_API_TOKEN = '3d9bd1162505102593df0b59444';

function isDevAuthEnvironment(env: Environment, requestUrl?: string): boolean {
    const authDomain = (env.AUTH_DOMAIN ?? '').trim().toLowerCase();
    if (authDomain.startsWith('dev--')) {
        return true;
    }
    if (!requestUrl) {
        return false;
    }
    try {
        return new URL(requestUrl).hostname.toLowerCase().startsWith('dev--auth.');
    } catch {
        return false;
    }
}

function getApiToken(c: Context<{ Bindings: Environment }>): string | null {
    const authHeader = c.req.header('Authorization');
    if (authHeader?.startsWith('Bearer ')) {
        return authHeader.slice(7).trim();
    }
    return c.req.header('X-Api-Token')?.trim() || null;
}

/**
 * Get the correct base URL for the current environment
 * Forces HTTPS for production environments (non-localhost)
 */
function getCorrectBaseUrl(url: URL): string {
    const isLocalhost = url.hostname === 'localhost' || url.hostname === '127.0.0.1';

    if (isLocalhost) {
        return `${url.protocol}//${url.host}`;
    } else {
        return `https://${url.host}`;
    }
}

async function serveFrontendRoute(c: Context<{ Bindings: Environment }>, pathname: string): Promise<Response | null> {
    if (!c.env.ASSETS) {
        return null;
    }
    return c.env.ASSETS.fetch(new Request(new URL(pathname, c.req.url).toString(), c.req.raw));
}

function getUiMetadata(c: Context<{ Bindings: Environment }>) {
    const env = c.env;
    const url = new URL(c.req.url);
    const allowedDomainsStr = env.ALLOWED_DOMAINS || CONFIG.DEFAULT_ALLOWED_DOMAINS;
    const allowedEmailsStr = env.ALLOWED_EMAILS || '';
    return {
        serviceName: CONFIG.SERVICE_NAME,
        version: CONFIG.VERSION,
        productionDomain: CONFIG.PRODUCTION_DOMAIN,
        authDomain: getAuthDomain(env),
        currentUrl: getCorrectBaseUrl(url),
        currentPath: url.pathname,
        allowedDomains: allowedDomainsStr.split(',').map((domain: string) => domain.trim()).filter((domain: string) => domain.length > 0),
        allowedEmails: allowedEmailsStr.split(',').map((email: string) => email.trim()).filter((email: string) => email.length > 0),
        allowedRedirectDomains: getAllowedRedirectDomains(env),
        endpoints: CONFIG.ENDPOINTS,
        googleClientConfigured: Boolean(env.GOOGLE_CLIENT_ID),
        googleClientSecretConfigured: Boolean(env.GOOGLE_CLIENT_SECRET),
        tokenEncryptionConfigured: Boolean(env.TOKEN_ENCRYPTION_SECRET),
        mailerConfigured: Boolean((env.MAILER_SERVICE || env.MAILER_SERVICE_ORIGIN) && env.INTERNAL_API_TOKEN),
        magicLinkConfigured: Boolean(env.TOKEN_STORAGE && (env.MAILER_SERVICE || env.MAILER_SERVICE_ORIGIN) && env.INTERNAL_API_TOKEN),
        magicLinkTtlMinutes: getMagicLinkTtlMinutes(env),
        serviceStartTime: SERVICE_START_TIME
    };
}

function getAllowedDomains(env: Environment): string[] {
    const allowedDomainsStr = env.ALLOWED_DOMAINS || CONFIG.DEFAULT_ALLOWED_DOMAINS;
    return allowedDomainsStr
        .split(',')
        .map((domain: string) => domain.trim().toLowerCase())
        .filter((domain: string) => domain.length > 0);
}

function getAllowedRedirectDomains(env: Environment): string[] {
    const redirectDomainsStr = env.ALLOWED_REDIRECT_DOMAINS || env.ALLOWED_DOMAINS || CONFIG.DEFAULT_ALLOWED_DOMAINS;
    return redirectDomainsStr
        .split(',')
        .map((domain: string) => domain.trim().toLowerCase())
        .filter((domain: string) => domain.length > 0);
}

function getAllowedEmails(env: Environment): string[] {
    const allowedEmailsStr = env.ALLOWED_EMAILS || '';
    return allowedEmailsStr
        .split(',')
        .map((email: string) => email.trim().toLowerCase())
        .filter((email: string) => email.length > 0);
}

function shouldAllowAnyEmailForRedirect(redirectUri: string | null | undefined, env: Environment): boolean {
    if ((env.ALLOW_ANY_EMAIL_FOR_REDIRECT || '').toLowerCase() !== 'true') {
        return false;
    }

    if (!redirectUri) {
        return false;
    }

    try {
        const parsedUrl = new URL(redirectUri);
        return isHostnameAllowed(parsedUrl.hostname, env);
    } catch {
        return false;
    }
}

function isEmailAllowed(email: string, env: Environment, redirectUri?: string | null): boolean {
    const normalizedEmail = email.trim().toLowerCase();
    const domain = normalizedEmail.split('@')[1]?.toLowerCase();
    const allowedDomains = getAllowedDomains(env);
    const allowedEmails = getAllowedEmails(env);
    const allowAnyEmail = allowedEmails.includes('*');

    if (allowAnyEmail || shouldAllowAnyEmailForRedirect(redirectUri, env)) {
        return true;
    }

    if (allowedEmails.includes(normalizedEmail)) {
        return true;
    }

    if (domain && allowedDomains.includes(domain)) {
        return true;
    }

    return false;
}

function getMagicLinkTtlMinutes(env: Environment): number {
    const parsed = Number(env.MAGIC_LINK_TTL_MINUTES);
    if (Number.isFinite(parsed) && parsed > 0) {
        return Math.floor(parsed);
    }
    return MAGIC_LINK_DEFAULT_TTL_MINUTES;
}

async function sha256Hex(value: string): Promise<string> {
    const buffer = new TextEncoder().encode(value);
    const digest = await crypto.subtle.digest('SHA-256', buffer);
    return Array.from(new Uint8Array(digest))
        .map((byte) => byte.toString(16).padStart(2, '0'))
        .join('');
}

function getMagicLinkStorageKey(tokenHash: string): string {
    return `magic-links/${tokenHash}.json`;
}

function deriveDisplayNameFromEmail(email: string): string {
    const localPart = email.split('@')[0] || 'User';
    return localPart
        .split(/[._-]+/)
        .filter(Boolean)
        .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
        .join(' ') || email;
}

function getMagicLinkBaseUrl(c: Context<{ Bindings: Environment }>): string {
    const currentUrl = new URL(c.req.url);
    const isLocalhost = currentUrl.hostname === 'localhost' || currentUrl.hostname === '127.0.0.1';
    if (isLocalhost) {
        return getCorrectBaseUrl(currentUrl);
    }
    return getPublicBaseUrl(c);
}

function isAuthHostRequest(url: URL, env: Environment): boolean {
    return url.hostname === getAuthDomain(env);
}

function getMountedAuthPath(pathname: string): string {
    if (pathname === CONFIG.ENDPOINTS.AUTH) {
        return '/_auth/login';
    }

    if (pathname.startsWith(`${CONFIG.ENDPOINTS.AUTH}/`)) {
        return `/_auth/login${pathname.slice(CONFIG.ENDPOINTS.AUTH.length)}`;
    }

    return pathname;
}

function buildMountedAwareAuthUrl(c: Context<{ Bindings: Environment }>, pathname: string): URL {
    const currentUrl = new URL(c.req.url);
    const isLocalhost = currentUrl.hostname === 'localhost' || currentUrl.hostname === '127.0.0.1';

    if (isLocalhost || isAuthHostRequest(currentUrl, c.env)) {
        return new URL(pathname, getMagicLinkBaseUrl(c));
    }

    return new URL(getMountedAuthPath(pathname), getCorrectBaseUrl(currentUrl));
}

function getOAuthCallbackPath(url: URL): string {
    if (
        url.pathname === '/_auth/google' ||
        url.pathname.startsWith('/_auth/') ||
        url.searchParams.get('_mounted') === '1'
    ) {
        return '/_auth/callback';
    }

    return CONFIG.ENDPOINTS.CALLBACK;
}

function decodeLoginCopySegment(value: string | undefined): string | null {
    if (!value) return null;
    try {
        const decoded = decodeURIComponent(value).trim();
        return decoded || null;
    } catch {
        const fallback = value.trim();
        return fallback || null;
    }
}

function normalizeAuthLoginUrl(url: URL): string | null {
    if (!url.pathname.startsWith('/auth/')) {
        return null;
    }

    const suffix = url.pathname.slice('/auth/'.length);
    if (!suffix) {
        return null;
    }

    const params = new URLSearchParams(url.search);
    const [badge, title, subtitle, note] = suffix.split('/').map((segment) => decodeLoginCopySegment(segment));
    if (badge && !params.has('badge')) params.set('badge', badge);
    if (title && !params.has('title')) params.set('title', title);
    if (subtitle && !params.has('subtitle')) params.set('subtitle', subtitle);
    if (note && !params.has('note')) params.set('note', note);

    const normalized = new URL(url.toString());
    normalized.pathname = '/auth';
    normalized.search = params.toString();
    return normalized.toString();
}

function normalizeMountedAuthUrl(url: URL): URL | null {
    if (url.pathname === '/_auth' || url.pathname === '/_auth/') {
        const normalized = new URL(url.toString());
        normalized.pathname = '/';
        return normalized;
    }

    if (!url.pathname.startsWith('/_auth/')) {
        return null;
    }

    const normalized = new URL(url.toString());
    const mountedPath = url.pathname.slice('/_auth'.length);

    if (mountedPath === '/login' || mountedPath.startsWith('/login/')) {
        normalized.pathname = mountedPath === '/login'
            ? '/auth'
            : `/auth${mountedPath.slice('/login'.length)}`;
        normalized.searchParams.set('_mounted', '1');
        const next = normalized.searchParams.get('next');
        if (next && !normalized.searchParams.has('redirect_uri')) {
            normalized.searchParams.set('redirect_uri', next);
        }
        normalized.searchParams.delete('next');
        return normalized;
    }

    if (mountedPath === '/google') {
        normalized.pathname = '/auth';
        normalized.searchParams.set('_mounted', '1');
        normalized.searchParams.set('provider', 'google');
        const next = normalized.searchParams.get('next');
        if (next && !normalized.searchParams.has('redirect_uri')) {
            normalized.searchParams.set('redirect_uri', next);
        }
        normalized.searchParams.delete('next');
        return normalized;
    }

    if (mountedPath === '/logout') {
        normalized.pathname = '/logout';
        normalized.searchParams.set('_mounted', '1');
        const next = normalized.searchParams.get('next');
        if (next && !normalized.searchParams.has('redirect_uri')) {
            normalized.searchParams.set('redirect_uri', next);
        }
        normalized.searchParams.delete('next');
        return normalized;
    }

    if (mountedPath === '/session') {
        normalized.pathname = '/session';
        return normalized;
    }

    if (mountedPath === '/verify') {
        normalized.pathname = '/verify';
        return normalized;
    }

    if (mountedPath === '/magic-link/verify') {
        normalized.pathname = '/magic-link/verify';
        return normalized;
    }

    if (mountedPath.startsWith('/api/ui/')) {
        normalized.pathname = mountedPath;
        return normalized;
    }

    if (mountedPath.startsWith('/assets/')) {
        normalized.pathname = mountedPath;
        return normalized;
    }

    if (
        mountedPath === '/test' ||
        mountedPath === '/debug-oauth' ||
        mountedPath === '/playground' ||
        mountedPath === '/consent'
    ) {
        normalized.pathname = mountedPath;
        return normalized;
    }

    return null;
}

function escapeHtml(value: string): string {
    return value
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function parseEmailFromAddress(input: string | null | undefined): string {
    const value = String(input ?? '').trim();
    const match = value.match(/<([^>]+)>/);
    if (match?.[1]) {
        return match[1].trim();
    }
    return value || 'noreply@example.com';
}

function getServiceBranding(redirectUri: string) {
    const redirectUrl = new URL(redirectUri);
    const serviceHost = redirectUrl.hostname;
    const serviceOrigin = redirectUrl.origin;
    const isServiceDomain = true;
    const brandName = serviceHost || 'W7S Auth';
    const headlineName = serviceHost || 'W7S Auth';
    const eyebrow = isServiceDomain ? 'Secure sign-in link' : 'Magic sign-in link';
    const footer = isServiceDomain
        ? `If you did not request this sign-in link for ${serviceHost}, you can ignore this email.`
        : 'If you did not request this sign-in link, you can ignore this email.';
    const fromAddress = `${brandName} <${parseEmailFromAddress('W7S Auth <noreply@example.com>')}>`;

    return {
        serviceHost,
        serviceOrigin,
        isServiceDomain,
        brandName,
        headlineName,
        eyebrow,
        footer,
        fromAddress,
    };
}

function buildServiceMagicLinkHtml(input: {
    brandName: string;
    serviceHost: string;
    recipientEmail: string;
    signInUrl: string;
    expiresMinutes: number;
    footer: string;
}) {
    const brandName = escapeHtml(input.brandName);
    const serviceHost = escapeHtml(input.serviceHost);
    const recipientEmail = escapeHtml(input.recipientEmail);
    const signInUrl = escapeHtml(input.signInUrl);
    const footer = escapeHtml(input.footer);
    const expiresMinutes = String(input.expiresMinutes);

    return `<!doctype html>
<html lang="en">
  <body style="margin:0;background:#f5efe5;font-family:Inter,Arial,sans-serif;color:#162033;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f5efe5;padding:24px 12px;">
      <tr>
        <td align="center">
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:#fffdf8;border-radius:20px;overflow:hidden;">
            <tr>
              <td style="padding:28px 28px 10px;font-size:18px;font-weight:700;">${brandName}</td>
            </tr>
            <tr>
              <td style="padding:0 28px 12px;font-size:12px;font-weight:700;color:#8a5d00;text-transform:uppercase;letter-spacing:0.08em;">Secure sign-in link</td>
            </tr>
            <tr>
              <td style="padding:0 28px 12px;font-size:30px;line-height:1.2;font-weight:700;">Sign in to ${serviceHost}</td>
            </tr>
            <tr>
              <td style="padding:0 28px 18px;font-size:16px;line-height:1.7;color:#334155;">
                Use the secure link below to continue as ${recipientEmail}. The link is single-use and expires in ${expiresMinutes} minutes.
              </td>
            </tr>
            <tr>
              <td style="padding:0 28px 18px;">
                <a href="${signInUrl}" style="display:inline-block;background:#0f62fe;color:#ffffff;text-decoration:none;padding:14px 22px;border-radius:999px;font-weight:700;">Sign in securely</a>
              </td>
            </tr>
            <tr>
              <td style="padding:0 28px 18px;font-size:14px;line-height:1.7;color:#475569;word-break:break-word;">
                If the button does not open, copy and paste this URL into your browser:<br />
                <a href="${signInUrl}" style="color:#0f62fe;">${signInUrl}</a>
              </td>
            </tr>
            <tr>
              <td style="padding:0 28px 30px;font-size:13px;line-height:1.7;color:#6b7280;">${footer}</td>
            </tr>
          </table>
        </td>
      </tr>
    </table>
  </body>
</html>`;
}

function buildMagicLinkUrl(c: Context<{ Bindings: Environment }>, token: string, redirectUri: string): string {
    const redirectUrl = new URL(redirectUri);
    const authDomain = getAuthDomain(c.env);
    const isAuthHost = redirectUrl.hostname === authDomain;
    const baseUrl = isAuthHost ? getMagicLinkBaseUrl(c) : redirectUrl.origin;
    const pathname = isAuthHost ? CONFIG.ENDPOINTS.MAGIC_LINK_VERIFY : '/_auth/magic-link/verify';
    const url = new URL(pathname, baseUrl);
    url.searchParams.set('token', token);
    return url.toString();
}

async function resolveRedirectUri(
    c: Context<{ Bindings: Environment }>,
    explicitRedirectUri?: string | null,
    defaultRedirectUri: string | null = null
): Promise<string | null> {
    const env = c.env;
    let finalRedirectUri = explicitRedirectUri || defaultRedirectUri;

    if (!finalRedirectUri) {
        const referer = c.req.header('Referer');
        if (referer) {
            try {
                const refererUrl = new URL(referer);
                if (isHostnameAllowed(refererUrl.hostname, env)) {
                    finalRedirectUri = referer;
                }
            } catch {
                finalRedirectUri = null;
            }
        }
    }

    if (!finalRedirectUri) {
        const origin = c.req.header('Origin');
        if (origin) {
            try {
                const originUrl = new URL(origin);
                if (isHostnameAllowed(originUrl.hostname, env)) {
                    finalRedirectUri = origin;
                }
            } catch {
                finalRedirectUri = null;
            }
        }
    }

    if (!finalRedirectUri) {
        const currentUrl = new URL(c.req.url);
        const requestHost = c.req.header('Host') || currentUrl.hostname;

        if (isHostnameAllowed(requestHost, env)) {
            const protocol = c.req.header('X-Forwarded-Proto') || currentUrl.protocol.replace(':', '');
            finalRedirectUri = `${protocol}://${requestHost}`;
        }
    }

    if (!finalRedirectUri) {
        return null;
    }

    try {
        const parsedUrl = new URL(finalRedirectUri);
        if (!isHostnameAllowed(parsedUrl.hostname, env)) {
            return null;
        }
        return parsedUrl.toString();
    } catch {
        return null;
    }
}

async function sendMagicLinkEmail(
    c: Context<{ Bindings: Environment }>,
    email: string,
    redirectUri: string,
    magicLinkUrl: string
): Promise<void> {
    const env = c.env;
    const serviceOrigin = env.MAILER_SERVICE_ORIGIN || '';
    if (!serviceOrigin && !env.MAILER_SERVICE) {
        throw new Error('Mailer service is not configured');
    }
    const endpoint = new URL('/send-email', serviceOrigin || 'https://mailer.service');
    const ttlMinutes = getMagicLinkTtlMinutes(env);
    const branding = getServiceBranding(redirectUri);
    const serviceDomainHtml = branding.isServiceDomain
        ? buildServiceMagicLinkHtml({
            brandName: branding.brandName,
            serviceHost: branding.serviceHost,
            recipientEmail: email,
            signInUrl: magicLinkUrl,
            expiresMinutes: ttlMinutes,
            footer: branding.footer,
        })
        : null;
    const payload = {
        template: branding.isServiceDomain ? undefined : (env.MAILER_TEMPLATE_MAGIC_LINK || MAGIC_LINK_TEMPLATE_SLUG),
        account: {
            info: {
                email,
                firstName: deriveDisplayNameFromEmail(email),
                name: deriveDisplayNameFromEmail(email)
            }
        },
        browser: {
            origin: getMagicLinkBaseUrl(c),
            host: getAuthDomain(env),
            redirectTo: redirectUri
        },
        payload: {
            transactional: true
        },
        emailFrom: branding.fromAddress,
        subject: `Your secure sign-in link to ${branding.headlineName}`,
        html: serviceDomainHtml ?? undefined,
        text: branding.isServiceDomain
            ? `Sign in to ${branding.serviceHost}\n\nUse the secure link below to continue as ${email}. The link is single-use and expires in ${ttlMinutes} minutes.\n\n${magicLinkUrl}\n\n${branding.footer}`
            : undefined,
        templateData: {
            recipient_email: email,
            sign_in_url: magicLinkUrl,
            expires_minutes: ttlMinutes,
            service_name: branding.headlineName,
            service_host: branding.serviceHost,
            service_origin: branding.serviceOrigin,
            brand_name: branding.brandName,
            eyebrow: branding.eyebrow,
            footer_text: branding.footer,
        }
    };

    const headers = new Headers({
        'Content-Type': 'application/json'
    });

    if (env.INTERNAL_API_TOKEN) {
        headers.set('Authorization', `Bearer ${env.INTERNAL_API_TOKEN}`);
    }

    const request = new Request(endpoint.toString(), {
        method: 'POST',
        headers,
        body: JSON.stringify(payload)
    });

    const response = env.MAILER_SERVICE
        ? await env.MAILER_SERVICE.fetch(request)
        : await fetch(request);

    if (!response.ok) {
        const text = await response.text();
        throw new Error(`Mailer request failed: ${response.status} ${text}`);
    }
}

async function exchangeMagicLinkToken(
    c: Context<{ Bindings: Environment }>,
    rawToken: string
): Promise<MagicLinkExchange> {
    const env = c.env;
    if (!env.TOKEN_STORAGE) {
        throw new Error('Magic link storage is not configured.');
    }

    const tokenHash = await sha256Hex(rawToken);
    const object = await env.TOKEN_STORAGE.get(getMagicLinkStorageKey(tokenHash));
    if (!object) {
        throw new Error('This magic link is invalid or has already been used.');
    }

    const record = await object.json<MagicLinkRecord>();

    if (record.usedAt) {
        throw new Error('This magic link has already been used.');
    }

    if (record.expiresAt < Date.now()) {
        throw new Error('This magic link has expired.');
    }

    if (!isEmailAllowed(record.email, env, record.redirectUri)) {
        logger.accessDenied(record.email, 'Magic link verified after email policy changed');
        throw new Error(ERROR_MESSAGES.ACCESS_DENIED);
    }

    try {
        const redirectUrl = new URL(record.redirectUri);
        if (!isHostnameAllowed(redirectUrl.hostname, env)) {
            throw new Error(ERROR_MESSAGES.INVALID_REDIRECT_URI);
        }
    } catch (error) {
        if (error instanceof Error && error.message === ERROR_MESSAGES.INVALID_REDIRECT_URI) {
            throw error;
        }
        throw new Error(ERROR_MESSAGES.INVALID_REDIRECT_URI);
    }

    record.usedAt = Date.now();
    await env.TOKEN_STORAGE.put(
        getMagicLinkStorageKey(tokenHash),
        JSON.stringify(record),
        {
            httpMetadata: {
                contentType: 'application/json'
            }
        }
    );

    const keyPair = await getActiveKeyPair(env.AUTH_KEYS);
    const now = Math.floor(Date.now() / 1000);
    const emailDomain = record.email.split('@')[1]?.toLowerCase() || '';
    const payload: JWTPayload = {
        sub: `email:${record.email.toLowerCase()}`,
        email: record.email,
        name: deriveDisplayNameFromEmail(record.email),
        domain: emailDomain,
        iat: now,
        exp: now + CONFIG.TOKEN_EXPIRY_SECONDS,
        iss: getTokenIssuer(env)
    };
    const jwtToken = await createJWT(payload, keyPair.privateKey, keyPair.kid);

    logger.tokenCreated(payload.sub, payload.email);

    return {
        token: jwtToken,
        redirectUri: record.redirectUri,
        user: {
            id: payload.sub,
            email: payload.email,
            name: payload.name,
            domain: payload.domain
        }
    };
}

// CORS middleware
app.use('*', cors({
    origin: (origin, c) => {
        // Allow all origins for public JWKS and OpenID Discovery endpoints
        const url = new URL(c.req.url);
        if (url.pathname === '/.well-known/jwks.json' ||
            url.pathname === '/.well-known/openid-configuration' ||
            url.pathname === '/jwks.json') {
            return '*';
        }

        // Allow configured application origins and local dev hosts.
        if (origin && (
            origin.endsWith(`.${CONFIG.PRODUCTION_DOMAIN}`) ||
            origin === `https://${CONFIG.PRODUCTION_DOMAIN}` ||
            origin.includes('localhost') ||
            origin.includes('127.0.0.1') ||
            origin.includes('beelink')
        )) {
            return origin;
        }
        return origin || `https://${CONFIG.PRODUCTION_DOMAIN}`;
    },
    allowMethods: ['GET', 'POST', 'OPTIONS'],
    allowHeaders: ['Content-Type', 'Authorization', 'Cookie'],
    credentials: true
}));

app.use('*', async (c, next) => {
    const normalizedUrl = normalizeMountedAuthUrl(new URL(c.req.url));
    if (normalizedUrl) {
        return app.fetch(new Request(normalizedUrl.toString(), c.req.raw), c.env, c.executionCtx);
    }
    await next();
});

// Rate limiting middleware for auth endpoints
app.use('/auth', createRateLimitMiddleware());
app.use('/callback', createRateLimitMiddleware());
app.use('/_auth/callback', createRateLimitMiddleware());
app.use('/api/ui/magic-link/request', createRateLimitMiddleware());

// Routes
app.get('/', async (c) => {
    const url = new URL(c.req.url);
    if (url.searchParams.has('code')) {
        return handleCallback(c);
    }
    // Auto-redirect to login flow with default
    return handleAuth(c, getPublicBaseUrl(c));
});

app.get('/callback', (c) => handleCallback(c));
app.get('/_auth/callback', (c) => handleCallback(c));

/**
 * Determine cookie settings based on the current environment
 */
type CookieSettings = { domain?: string; secure: boolean; sameSite: 'None' | 'Lax' | 'Strict' };

const isLocalHost = (hostname: string) => hostname === 'localhost' || hostname === '127.0.0.1';
const isBeelinkHost = (hostname: string) =>
    hostname === 'beelink' ||
    hostname.endsWith('.beelink') ||
    hostname === `beelink.${CONFIG.PRODUCTION_DOMAIN}`;

function getCookieSettings(url: URL, redirectUri?: string): CookieSettings {
    let redirectUrl: URL | null = null;
    if (redirectUri) {
        try {
            redirectUrl = new URL(redirectUri);
        } catch {
            redirectUrl = null;
        }
    }

    const targetUrl = redirectUrl ?? url;
    const hostname = targetUrl.hostname;
    const isLocalhost = isLocalHost(hostname);
    const isBeelink = isBeelinkHost(hostname);
    const isInsecureTarget = targetUrl.protocol === 'http:';

    if (isLocalhost) {
        return {
            secure: false, // HTTP is allowed for localhost
            sameSite: 'Lax'
        };
    }

    if (isBeelink && isInsecureTarget) {
        return {
            domain: CONFIG.COOKIE_DOMAIN,
            secure: false,
            sameSite: 'Lax'
        };
    }

    const isSharedCookieHost =
        hostname === CONFIG.PRODUCTION_DOMAIN ||
        hostname.endsWith(`.${CONFIG.PRODUCTION_DOMAIN}`);

    if (!isSharedCookieHost) {
        return {
            secure: true,
            sameSite: 'Lax'
        };
    }

    return {
        domain: CONFIG.COOKIE_DOMAIN,
        secure: true,
        sameSite: CONFIG.COOKIE_SAME_SITE
    };
}

/**
 * Create a cookie header string with appropriate settings
 */
function createCookieHeader(name: string, value: string, url: URL, maxAge?: number, redirectUri?: string): string {
    const settings = getCookieSettings(url, redirectUri);
    let cookie = `${name}=${value}; Path=${CONFIG.COOKIE_PATH}; HttpOnly; SameSite=${settings.sameSite}`;

    if (settings.domain) {
        cookie += `; Domain=${settings.domain}`;
    }

    if (settings.secure) {
        cookie += '; Secure';
    }

    if (maxAge !== undefined) {
        cookie += `; Max-Age=${maxAge}`;
    }

    return cookie;
}

/**
 * Get the active key pair (with caching to reduce R2 lookups)
 */
async function getActiveKeyPair(bucket: R2Bucket): Promise<KeyPair> {
    const now = Date.now();

    // Return cached key pair if still valid
    if (cachedKeyPair && now < keyPairCacheExpiry) {
        return cachedKeyPair;
    }

    // Initialize or load key pair
    const keyPair = await initializeKeys(bucket);
    cachedKeyPair = keyPair;
    keyPairCacheExpiry = now + KEY_CACHE_TTL;

    return keyPair;
}

app.get('/info', (c) => handleRoot(c));
app.get('/test', (c) => handleTestInterface(c));
app.get('/playground', (c) => handlePlayground(c));
app.get('/consent', async (c) => {
    const assetResponse = await serveFrontendRoute(c, '/consent');
    if (assetResponse) {
        return assetResponse;
    }
    return c.redirect('/info', HTTP_STATUS.FOUND);
});
app.get('/assets/*', async (c) => {
    const assetResponse = await serveFrontendRoute(c, new URL(c.req.url).pathname);
    if (assetResponse) {
        return assetResponse;
    }
    return c.notFound();
});
app.get('/auth', (c) => handleAuth(c));
app.get('/auth/*', (c) => handleAuth(c));
app.get('/magic-link/exchange', (c) => handleMagicLinkExchange(c));
app.get('/magic-link/verify', (c) => handleMagicLinkVerify(c));
app.get('/logout', (c) => handleLogout(c));
app.get('/verify', (c) => handleVerify(c));
app.get('/session', (c) => handleVerify(c));
app.get('/config', (c) => handleConfig(c));
app.get('/debug-oauth', (c) => handleDebugOAuth(c));
app.get('/agents.md', (c) => handleAgentDocs(c));
app.get('/docs', (c) => c.redirect('/agents.md', HTTP_STATUS.FOUND));
app.get('/health', (c) => c.json({
    service: 'w7s-auth',
    environment: c.env.GIT_BRANCH && c.env.GIT_BRANCH !== 'main' ? c.env.GIT_BRANCH : 'production',
    status: 'ok',
    publicBaseUrl: getPublicBaseUrl(c),
    branch: c.env.GIT_BRANCH || c.env.BRANCH_NAME || 'unknown',
    commitHash: c.env.GIT_COMMIT_HASH || c.env.GIT_COMMIT || 'unknown',
    deployedAt: c.env.DEPLOYED_AT || c.env.BUILD_ID || 'unknown',
}));
app.get('/favicon.ico', (c) => c.redirect('https://github.com/w7s-io.png', HTTP_STATUS.FOUND));

app.get('/api/ui/meta', (c) => c.json(getUiMetadata(c)));
app.get('/api/ui/debug-oauth', (c) => {
    const env = c.env;
    const url = new URL(c.req.url);
    const redirectUri = url.searchParams.get('redirect_uri') || 'http://localhost:5001/test';
    const currentUrl = new URL(c.req.url);
    const isLocalhost = currentUrl.hostname === 'localhost' || currentUrl.hostname === '127.0.0.1';
    const oauthRedirectUri = isLocalhost
        ? `${currentUrl.protocol}//${currentUrl.host}${CONFIG.ENDPOINTS.CALLBACK}`
        : getPublicEndpointUrl(c, CONFIG.ENDPOINTS.CALLBACK);

    return c.json({
        ...getUiMetadata(c),
        redirectUri,
        oauthRedirectUri,
        requestHostname: currentUrl.hostname,
        requestProtocol: currentUrl.protocol,
        requestPort: currentUrl.port,
        isLocalhost
    });
});
app.get('/api/ui/consent', async (c) => {
    try {
        const context = await loadAuthorizationConsentContext(c);
        return c.json({
            ok: true,
            ...context,
            newScopes: context.requestedScopes.filter(scope => !context.grantedScopes.includes(scope))
        });
    } catch (error) {
        const message = error instanceof Error ? error.message : 'Unable to load consent context';
        const status = message === 'Not authenticated' ? HTTP_STATUS.UNAUTHORIZED : HTTP_STATUS.BAD_REQUEST;
        return c.json({ ok: false, error: message }, status);
    }
});
app.post('/api/ui/magic-link/request', async (c) => handleMagicLinkRequest(c));
app.post('/api/dev/qa-session', (c) => handleDevQaSession(c));

// OpenID Discovery endpoint - helps tools like jwt.io find the JWKS endpoint
app.get('/.well-known/openid-configuration', (c) => {
    const baseUrl = getPublicBaseUrl(c);
    return c.json({
        issuer: getTokenIssuer(c.env),
        jwks_uri: `${baseUrl}/.well-known/jwks.json`,
        response_types_supported: ['code'],
        subject_types_supported: ['public'],
        id_token_signing_alg_values_supported: ['RS256'],
        token_endpoint_auth_methods_supported: ['client_secret_basic']
    }, HTTP_STATUS.OK, {
        'Cache-Control': 'public, max-age=3600',
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type'
    });
});

// JWKS endpoint - public keys for JWT verification (standard endpoint)
app.get('/.well-known/jwks.json', async (c) => {
    try {
        const jwks = await getJWKS(c.env.AUTH_KEYS);
        return c.json(jwks, HTTP_STATUS.OK, {
            'Cache-Control': 'public, max-age=3600', // Cache for 1 hour
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': '*', // Allow any origin to fetch public keys
            'Access-Control-Allow-Methods': 'GET, OPTIONS',
            'Access-Control-Allow-Headers': 'Content-Type'
        });
    } catch (error) {
        logger.error('Failed to get JWKS', error);
        return c.json({ error: 'Failed to retrieve public keys' }, HTTP_STATUS.INTERNAL_ERROR);
    }
});

// Alternative JWKS endpoint
app.get('/jwks.json', async (c) => {
    return app.fetch(new Request(`${new URL(c.req.url).origin}/.well-known/jwks.json`), c.env);
});

// Admin endpoint for key rotation (protect this in production!)
app.post('/admin/rotate-keys', async (c) => {
    try {
        const newKeyPair = await rotateKeys(c.env.AUTH_KEYS);

        // Invalidate cache
        cachedKeyPair = null;
        keyPairCacheExpiry = 0;

        return c.json({
            success: true,
            message: 'Keys rotated successfully',
            kid: newKeyPair.kid
        });
    } catch (error) {
        logger.error('Failed to rotate keys', error);
        return c.json({ error: 'Failed to rotate keys' }, HTTP_STATUS.INTERNAL_ERROR);
    }
});

// Admin endpoint for listing keys
app.get('/admin/keys', async (c) => {
    try {
        const keyIds = await listKeyIds(c.env.AUTH_KEYS);
        const activeKeyId = await getActiveKeyId(c.env.AUTH_KEYS);

        return c.json({
            keys: keyIds,
            activeKey: activeKeyId
        });
    } catch (error) {
        logger.error('Failed to list keys', error);
        return c.json({ error: 'Failed to list keys' }, HTTP_STATUS.INTERNAL_ERROR);
    }
});

// Admin endpoint for session revocation (protect this in production!)
app.post('/admin/revoke/:userId', async (c) => {
    const userId = c.req.param('userId');
    const reason = (await c.req.json()).reason || 'admin_action';

    revocationStore.revokeAllUserTokens(userId, reason);

    return c.json({ success: true, message: `All tokens revoked for user ${userId}` });
});

// Admin endpoint for service registration
app.post('/admin/register-service', async (c) => {
    const env = c.env;
    const body = await c.req.json();

    const { serviceId, serviceName, allowedScopes, callbackUrls } = body;

    if (!serviceId || !serviceName || !allowedScopes) {
        return c.json({ error: 'Missing required fields: serviceId, serviceName, allowedScopes' }, HTTP_STATUS.BAD_REQUEST);
    }

    // Generate secret key for the service
    const { generateSecureRandomString } = await import('./encryption');
    const secretKey = generateSecureRandomString(32);

    const { storeService } = await import('./tokenStorage');
    const service: RegisteredService = {
        serviceId,
        serviceName,
        allowedScopes,
        secretKey,
        callbackUrls: callbackUrls || [],
        active: true,
        createdAt: Date.now()
    };

    await storeService(env.TOKEN_STORAGE!, service);

    return c.json({
        success: true,
        service: {
            serviceId: service.serviceId,
            serviceName: service.serviceName,
            secretKey: service.secretKey, // Return secret only once during creation
            allowedScopes: service.allowedScopes,
            callbackUrls: service.callbackUrls
        }
    });
});

// Admin endpoint to list all services
app.get('/admin/services', async (c) => {
    const env = c.env;
    const { listServices } = await import('./tokenStorage');
    const services = await listServices(env.TOKEN_STORAGE!);

    // Don't expose secret keys in list
    const sanitizedServices = services.map(s => ({
        serviceId: s.serviceId,
        serviceName: s.serviceName,
        allowedScopes: s.allowedScopes,
        callbackUrls: s.callbackUrls,
        active: s.active,
        createdAt: s.createdAt
    }));

    return c.json({ services: sanitizedServices });
});

// Admin endpoint to delete a service
app.delete('/admin/services/:serviceId', async (c) => {
    const env = c.env;
    const serviceId = c.req.param('serviceId');

    const { deleteService } = await import('./tokenStorage');
    await deleteService(env.TOKEN_STORAGE!, serviceId);

    return c.json({ success: true, message: `Service ${serviceId} deleted` });
});

app.get('/oauth/check-scopes', (c) => handleCheckScopes(c));

app.get('/github/authorize', (c) => handleGitHubAuthorize(c));
app.get('/github/login', (c) => handleGitHubLogin(c));
app.get('/github/callback', (c) => handleGitHubCallback(c));
app.get('/github/token', (c) => handleGitHubToken(c));
app.get('/github/status', (c) => handleGitHubStatus(c));

app.get('/oauth/authorize', (c) => handleAuthorize(c));
app.post('/oauth/authorize/consent', (c) => handleConsentSubmit(c));
app.post('/oauth/token', (c) => handleTokenExchange(c));
app.post('/oauth/token/direct', (c) => handleDirectToken(c));
app.get('/oauth/google-callback', (c) => handleGoogleOAuthCallback(c));

/**
 * Handle root path - show service information
 */
async function handleRoot(c: Context<{ Bindings: Environment }>): Promise<Response> {
    const assetResponse = await serveFrontendRoute(c, '/info');
    if (assetResponse) {
        return assetResponse;
    }
    const env = c.env;
    const allowedDomainsStr = env.ALLOWED_DOMAINS || CONFIG.DEFAULT_ALLOWED_DOMAINS;
    const allowedDomains = allowedDomainsStr.split(',').map((domain: string) => domain.trim()).filter((domain: string) => domain.length > 0);
    const allowedEmailsStr = env.ALLOWED_EMAILS || '';
    const allowedEmails = allowedEmailsStr.split(',').map((email: string) => email.trim()).filter((email: string) => email.length > 0);

    const html = `
    <!DOCTYPE html>
    <html>
    <head>
        <title>${CONFIG.SERVICE_NAME}</title>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <style>
            body { font-family: Arial, sans-serif; max-width: 600px; margin: 50px auto; padding: 20px; }
            .container { text-align: center; }
            .btn { background: #4285f4; color: white; padding: 12px 24px; text-decoration: none; border-radius: 4px; display: inline-block; margin: 10px; }
            .btn:hover { background: #3367d6; }
            .btn-secondary { background: #6c757d; }
            .btn-secondary:hover { background: #5a6268; }
            code { background: #f5f5f5; padding: 2px 6px; border-radius: 3px; }
            .domains { background: #e8f5e8; padding: 15px; border-radius: 8px; margin: 20px 0; }
            .warning { background: #fff3cd; padding: 15px; border-radius: 8px; margin: 20px 0; border-left: 4px solid #ffc107; }
        </style>
    </head>
    <body>
        <div class="container">
            <h1>🔐 ${CONFIG.SERVICE_NAME}</h1>
            <p>This service handles Google OAuth authentication for ${CONFIG.PRODUCTION_DOMAIN} applications.</p>

            <div class="domains">
                ${allowedDomains.length > 0 ? `
                <h3>✅ Allowed Email Domains</h3>
                <p>Users with email addresses from these domains can authenticate:</p>
                <ul style="list-style: none; padding: 0;">
                    ${allowedDomains.map((domain: string) => `<li>📧 <strong>@${domain}</strong></li>`).join('')}
                </ul>
                ` : ''}

                ${allowedEmails.includes('*') ? `
                <h3>⚠️ Open Access Mode</h3>
                <p><strong>Warning:</strong> Any email address is allowed to authenticate (wildcard mode active).</p>
                <p>For production, please set specific allowed domains or emails.</p>
                ` : allowedEmails.length > 0 ? `
                <h3>✅ Allowed Specific Emails</h3>
                <p>These specific email addresses are allowed to authenticate:</p>
                <ul style="list-style: none; padding: 0;">
                    ${allowedEmails.filter((email: string) => email !== '*').map((email: string) => `<li>📧 <strong>${email}</strong></li>`).join('')}
                </ul>
                ` : ''}
            </div>

            <div class="warning">
                <h4>⚠️ Access Control Status</h4>
                <p>${allowedEmails.includes('*') ?
            '<strong>OPEN ACCESS:</strong> Any authenticated Google user can access the system. This should only be used in development!' :
            'Restricted access: Only users from allowed domains or specific allowed emails can access the system.'}</p>
            </div>

            <h3>Available Endpoints:</h3>
            <ul style="text-align: left;">
                <li><code>/auth?redirect_uri=YOUR_CALLBACK_URL</code> - Start OAuth flow</li>
                <li><code>/</code> - OAuth callback handler (when code parameter is present)</li>
                <li><code>/logout?redirect_uri=YOUR_CALLBACK_URL</code> - Clear auth cookie and logout</li>
                <li><code>/verify</code> - Verify authentication status and get user info</li>
                <li><code>/session</code> - Verify authentication status and get user info</li>
                <li><code>/config</code> - Show current configuration</li>
                <li><code>/docs</code> - API documentation for developers and AI agents</li>
                <li><code>/health</code> - Health check</li>
            </ul>

            <h3>Usage Examples:</h3>
            <p><strong>Login:</strong> <code>/auth?redirect_uri=https://${CONFIG.PRODUCTION_DOMAIN}</code></p>
            <p><strong>Logout with redirect:</strong> <code>/logout?redirect_uri=https://${CONFIG.PRODUCTION_DOMAIN}</code></p>
            <p><strong>Logout (auto-redirect):</strong> <code>/logout</code> - Returns to referring page or default</p>

            <a href="/health" class="btn">Health Check</a>
            <a href="/config" class="btn btn-secondary">View Config</a>
            <a href="/docs" class="btn btn-secondary">📚 API Docs</a>
            <a href="/test" class="btn" style="background: #28a745;">🧪 Test Interface</a>
        </div>
    </body>
    </html>
  `;

    return c.html(html);
}

/**
 * Handle test interface - Interactive testing environment
 */
async function handleTestInterface(c: Context<{ Bindings: Environment }>): Promise<Response> {
    const assetResponse = await serveFrontendRoute(c, '/test');
    if (assetResponse) {
        return assetResponse;
    }
    const env = c.env;
    const url = new URL(c.req.url);
    const currentUrl = getCorrectBaseUrl(url);
    const allowedDomainsStr = env.ALLOWED_DOMAINS || CONFIG.DEFAULT_ALLOWED_DOMAINS;
    const allowedDomains = allowedDomainsStr.split(',').map((domain: string) => domain.trim());

    const html = `
    <!DOCTYPE html>
    <html>
    <head>
        <title>${CONFIG.SERVICE_NAME} - Test Interface</title>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <style>
            body {
                font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
                max-width: 800px;
                margin: 20px auto;
                padding: 20px;
                background: #f5f7fa;
                color: #2d3748;
            }
            .container { background: white; padding: 30px; border-radius: 12px; box-shadow: 0 4px 6px rgba(0, 0, 0, 0.05); }
            .header { text-align: center; margin-bottom: 40px; }
            .section { margin: 30px 0; padding: 20px; border: 1px solid #e2e8f0; border-radius: 8px; }
            .btn {
                background: linear-gradient(135deg, #4285f4 0%, #3367d6 100%);
                color: white;
                padding: 12px 24px;
                text-decoration: none;
                border-radius: 6px;
                display: inline-block;
                margin: 10px 5px;
                border: none;
                cursor: pointer;
                font-size: 14px;
                transition: all 0.2s;
            }
            .btn:hover {
                transform: translateY(-2px);
                box-shadow: 0 4px 12px rgba(66, 133, 244, 0.3);
            }
            .btn-secondary { background: linear-gradient(135deg, #6c757d 0%, #5a6268 100%); }
            .btn-success { background: linear-gradient(135deg, #28a745 0%, #218838 100%); }
            .btn-danger { background: linear-gradient(135deg, #dc3545 0%, #c82333 100%); }
            .btn-warning { background: linear-gradient(135deg, #ffc107 0%, #e0a800 100%); color: #212529; }

            input[type="url"] {
                width: 100%;
                padding: 12px;
                border: 2px solid #e2e8f0;
                border-radius: 6px;
                font-size: 14px;
                margin: 10px 0;
            }
            input[type="url"]:focus {
                outline: none;
                border-color: #4285f4;
                box-shadow: 0 0 0 3px rgba(66, 133, 244, 0.1);
            }

            .domains {
                background: linear-gradient(135deg, #d4edda 0%, #c3e6cb 100%);
                padding: 20px;
                border-radius: 8px;
                margin: 20px 0;
                border-left: 4px solid #28a745;
            }
            .info-box {
                background: linear-gradient(135deg, #d1ecf1 0%, #bee5eb 100%);
                padding: 20px;
                border-radius: 8px;
                margin: 20px 0;
                border-left: 4px solid #17a2b8;
            }
            .warning {
                background: linear-gradient(135deg, #fff3cd 0%, #ffeaa7 100%);
                padding: 20px;
                border-radius: 8px;
                margin: 20px 0;
                border-left: 4px solid #ffc107;
            }

            code {
                background: #f8f9fa;
                padding: 2px 8px;
                border-radius: 4px;
                font-family: 'SF Mono', Monaco, Consolas, monospace;
                font-size: 13px;
            }
            pre {
                background: #2d3748;
                color: #e2e8f0;
                padding: 20px;
                border-radius: 8px;
                overflow-x: auto;
                font-size: 13px;
            }

            .status-display {
                margin: 20px 0;
                padding: 15px;
                background: #f8f9fa;
                border-radius: 6px;
                font-family: monospace;
                font-size: 12px;
            }

            .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin: 20px 0; }
            .card { padding: 15px; border: 1px solid #e2e8f0; border-radius: 8px; background: white; }

            h1 { color: #2d3748; margin: 0; }
            h2 { color: #4285f4; border-bottom: 2px solid #e2e8f0; padding-bottom: 10px; }
            h3 { color: #2d3748; margin-top: 0; }

            .emoji { font-size: 1.2em; margin-right: 8px; }

            @media (max-width: 768px) {
                .container { margin: 10px; padding: 20px; }
                .grid { grid-template-columns: 1fr; }
            }
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h1><span class="emoji">🧪</span>${CONFIG.SERVICE_NAME} - Test Interface</h1>
                <p>Interactive testing environment for the OAuth authentication service</p>
            </div>

            <div class="section" id="session-status">
                <h2><span class="emoji">🔒</span>Current Session Status</h2>
                <div id="session-info" class="info-box">
                    <p>Loading session information...</p>
                </div>
                <div id="session-actions" style="display: none; margin-top: 15px;">
                    <button class="btn btn-danger" onclick="logoutCurrentSession()">🚪 Logout Current Session</button>
                    <button class="btn btn-secondary" onclick="refreshSessionStatus()">🔄 Refresh Status</button>
                </div>
            </div>

            <div class="domains">
                <h3><span class="emoji">✅</span>Allowed Email Domains</h3>
                <p>Authentication is restricted to users with email addresses from these domains:</p>
                <div class="grid">
                    ${allowedDomains.map((domain: string) => `<div class="card">📧 <strong>@${domain}</strong></div>`).join('')}
                </div>
            </div>

            <div class="section">
                <h2><span class="emoji">🔐</span>Authentication Flow</h2>
                <div class="info-box">
                    <h4>How it works:</h4>
                    <ol style="text-align: left; margin: 15px 0; padding-left: 20px;">
                        <li><strong>Step 1:</strong> Click "Test Login" → Redirects to Google OAuth</li>
                        <li><strong>Step 2:</strong> Google authenticates → Redirects to <code>/callback</code></li>
                        <li><strong>Step 3:</strong> Callback processes auth → Redirects to <code>/auth</code> with token</li>
                        <li><strong>Step 4:</strong> <code>/auth</code> sets cookie → Redirects to final destination</li>
                    </ol>
                    <p><strong>For localhost:</strong> Token is set in both cookie AND URL parameter for maximum compatibility.</p>
                </div>
                <div class="grid">
                    <div class="card">
                        <h3>Test Authentication</h3>
                        <a href="${currentUrl}/auth?redirect_uri=${encodeURIComponent(currentUrl + '/test')}" class="btn">Test Login</a>
                        <a href="${currentUrl}/logout?redirect_uri=${encodeURIComponent(currentUrl + '/test')}" class="btn btn-warning">Test Logout</a>
                    </div>
                </div>
            </div>

            <div class="section">
                <h2><span class="emoji">📊</span>Service Status</h2>
                <div class="grid">
                    <div class="card">
                        <h3>Health Checks</h3>
                        <a href="${currentUrl}/health" class="btn btn-success" target="_blank">Health Check</a>
                        <a href="${currentUrl}/config" class="btn btn-secondary" target="_blank">View Config</a>
                    </div>
                    <div class="card">
                        <h3>Token Verification</h3>
                        <a href="${currentUrl}/verify" class="btn btn-secondary" target="_blank">Verify Token</a>
                        <small>Test after logging in</small>
                    </div>
                </div>
            </div>

            <div class="section">
                <h2><span class="emoji">🔧</span>Custom Redirect Testing</h2>
                <p>Test the OAuth flow with a custom redirect URI:</p>
                <div style="display: flex; gap: 10px; align-items: center; flex-wrap: wrap;">
                    <input type="url" id="customRedirect" placeholder="https://your-app.${CONFIG.PRODUCTION_DOMAIN}/callback" value="${currentUrl}/test">
                    <button class="btn" onclick="testCustomRedirect()">Test Login</button>
                    <button class="btn btn-warning" onclick="testCustomLogout()">Test Logout</button>
                </div>
            </div>

            <div class="warning">
                <h4><span class="emoji">⚠️</span>Environment Information</h4>
                <p><strong>Current URL:</strong> <code>${currentUrl}</code></p>
                <p><strong>Google OAuth Status:</strong> ${env.GOOGLE_CLIENT_ID ? '✅ Configured' : '❌ Missing GOOGLE_CLIENT_ID'}</p>
                <p><strong>JWT Secret:</strong> ${env.JWT_SECRET ? '✅ Configured' : '❌ Missing JWT_SECRET'}</p>
            </div>
        </div>

        <script>
            function testCustomRedirect() {
                const redirectUri = document.getElementById('customRedirect').value;
                if (!redirectUri) {
                    alert('Please enter a redirect URI');
                    return;
                }
                window.open('${currentUrl}/auth?redirect_uri=' + encodeURIComponent(redirectUri), '_blank');
            }

            function testCustomLogout() {
                const redirectUri = document.getElementById('customRedirect').value;
                if (!redirectUri) {
                    alert('Please enter a redirect URI');
                    return;
                }
                window.location.href = '${currentUrl}/logout?redirect_uri=' + encodeURIComponent(redirectUri);
            }

            // Check current session status using /verify endpoint
            async function checkSessionStatus() {
                const sessionInfo = document.getElementById('session-info');
                const sessionActions = document.getElementById('session-actions');

                try {
                    const response = await fetch('${currentUrl}/verify', {
                        method: 'GET',
                        credentials: 'include',
                        headers: {
                            'Accept': 'application/json'
                        }
                    });

                    const data = await response.json();

                    if (data.authenticated) {
                        sessionInfo.innerHTML = \`
                            <h4>✅ Authenticated Session</h4>
                            <div class="grid">
                                <div class="card">
                                    <h3>👤 User Information</h3>
                                    <p><strong>Name:</strong> \${data.user.name}</p>
                                    <p><strong>Email:</strong> \${data.user.email}</p>
                                    <p><strong>Domain:</strong> \${data.user.domain}</p>
                                    <p><strong>User ID:</strong> \${data.user.id}</p>
                                </div>
                                <div class="card">
                                    <h3>🕐 Token Information</h3>
                                    <p><strong>Issued At:</strong> \${new Date(data.token_info.issued_at * 1000).toLocaleString()}</p>
                                    <p><strong>Expires At:</strong> \${new Date(data.token_info.expires_at * 1000).toLocaleString()}</p>
                                    <p><strong>Issuer:</strong> \${data.token_info.issuer}</p>
                                </div>
                            </div>
                            <p><small>✨ Session is valid and active</small></p>
                        \`;
                        sessionInfo.className = 'info-box';
                        sessionActions.style.display = 'block';
                    } else {
                        sessionInfo.innerHTML = \`
                            <h4>❌ No Active Session</h4>
                            <p><strong>Status:</strong> Not authenticated</p>
                            <p><strong>Reason:</strong> \${data.error || 'No authentication token found'}</p>
                            <p><small>💡 Use the "Test Login" button below to authenticate</small></p>
                        \`;
                        sessionInfo.className = 'warning';
                        sessionActions.style.display = 'none';
                    }
                } catch (error) {
                    sessionInfo.innerHTML = \`
                        <h4>⚠️ Session Check Error</h4>
                        <p><strong>Error:</strong> Unable to verify session</p>
                        <p><strong>Details:</strong> \${error.message}</p>
                        <p><small>This might be a network issue or the service is unavailable</small></p>
                    \`;
                    sessionInfo.className = 'warning';
                    sessionActions.style.display = 'none';
                }
            }

            function logoutCurrentSession() {
                window.location.href = '${currentUrl}/logout?redirect_uri=' + encodeURIComponent('${currentUrl}/test');
            }

            function refreshSessionStatus() {
                checkSessionStatus();
            }

            document.addEventListener('DOMContentLoaded', function() {
                checkSessionStatus();
                setInterval(checkSessionStatus, 30000);
            });

            const urlParams = new URLSearchParams(window.location.search);
            if (urlParams.has('code') || urlParams.has('error') || urlParams.has('auth_success') || urlParams.has('auth_token') || urlParams.has('logout_success')) {
                const statusDiv = document.createElement('div');
                statusDiv.className = 'status-display';
                let title = '🔄 OAuth Callback Detected';

                if (urlParams.has('auth_success')) {
                    title = '✅ Authentication Success';
                } else if (urlParams.has('error') || urlParams.has('auth_error')) {
                    title = '❌ Authentication Error';
                } else if (urlParams.has('logout_success')) {
                    title = '👋 Logout Successful';
                }

                statusDiv.innerHTML = '<h4>' + title + '</h4><pre>' +
                    'URL Parameters:\\n' +
                    Array.from(urlParams.entries()).map(([key, value]) => {
                        if (key === 'auth_token' && value.length > 50) {
                            return key + ': ' + value.substring(0, 50) + '...(truncated)';
                        }
                        return key + ': ' + value;
                    }).join('\\n') +
                    '</pre>';
                document.querySelector('.container').insertBefore(statusDiv, document.querySelector('.container').firstChild.nextSibling);

                setTimeout(() => {
                    window.history.replaceState({}, document.title, window.location.pathname);
                }, 5000);
            }
        </script>
    </body>
    </html>
  `;

    return c.html(html);
}

/**
 * Handle debug OAuth - Show OAuth configuration for debugging
 */
async function handleDebugOAuth(c: Context<{ Bindings: Environment }>): Promise<Response> {
    const assetResponse = await serveFrontendRoute(c, '/debug-oauth');
    if (assetResponse) {
        return assetResponse;
    }
    const env = c.env;
    const url = new URL(c.req.url);
    const redirectUri = url.searchParams.get('redirect_uri') || 'http://localhost:5001/test';

    const currentUrl = new URL(c.req.url);
    const isLocalhost = currentUrl.hostname === 'localhost' || currentUrl.hostname === '127.0.0.1';
    const oauthRedirectUri = isLocalhost
        ? `${currentUrl.protocol}//${currentUrl.host}${CONFIG.ENDPOINTS.CALLBACK}`
        : getPublicEndpointUrl(c, CONFIG.ENDPOINTS.CALLBACK);

    const html = `
    <!DOCTYPE html>
    <html>
    <head>
        <title>OAuth Debug - ${CONFIG.SERVICE_NAME}</title>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <style>
            body { font-family: monospace; max-width: 800px; margin: 20px auto; padding: 20px; background: #f5f5f5; }
            .debug-box { background: #2d3748; color: #e2e8f0; padding: 20px; border-radius: 8px; margin: 15px 0; }
            .success { background: #065f46; }
            .error { background: #7f1d1d; }
            .warning { background: #92400e; }
            h1, h2 { color: #2d3748; }
            code { background: #e2e8f0; color: #2d3748; padding: 2px 4px; border-radius: 3px; }
            .btn { background: #4285f4; color: white; padding: 10px 20px; text-decoration: none; border-radius: 4px; display: inline-block; margin: 10px 5px 0 0; }
        </style>
    </head>
    <body>
        <h1>🔍 OAuth Configuration Debug</h1>

        <h2>Current Request Details</h2>
        <div class="debug-box">
Current URL: ${currentUrl.toString()}
Hostname: ${currentUrl.hostname}
Protocol: ${currentUrl.protocol}
Port: ${currentUrl.port}
Is Localhost: ${isLocalhost}
        </div>

        <h2>OAuth Configuration</h2>
        <div class="debug-box ${env.GOOGLE_CLIENT_ID ? 'success' : 'error'}">
Google Client ID: ${env.GOOGLE_CLIENT_ID || '❌ NOT SET'}
Google Client Secret: ${env.GOOGLE_CLIENT_SECRET ? '✅ SET' : '❌ NOT SET'}
        </div>

        <h2>Redirect URIs</h2>
        <div class="debug-box">
OAuth Redirect URI (sent to Google): ${oauthRedirectUri}
Final Redirect URI (where user goes): ${redirectUri}
        </div>

        <h2>Google OAuth URLs</h2>
        <div class="debug-box warning">
⚠️  Make sure this EXACT URI is in your Google OAuth settings:
<strong>${oauthRedirectUri}</strong>

Add to Google Cloud Console > APIs & Services > Credentials > OAuth 2.0 Client IDs > Authorized redirect URIs
        </div>

        <h2>Expected Google OAuth Settings</h2>
        <div class="debug-box">
Authorized redirect URIs should include:
• ${oauthRedirectUri}
${isLocalhost ? `• https://${getAuthDomain(env)}${CONFIG.ENDPOINTS.CALLBACK} (for production)` : `• http://localhost:${CONFIG.DEFAULT_DEV_PORT}${CONFIG.ENDPOINTS.CALLBACK} (for local dev)`}

Authorized JavaScript origins should include:
• ${getCorrectBaseUrl(currentUrl)}
${isLocalhost ? `• https://${getAuthDomain(env)}\n• https://${CONFIG.PRODUCTION_DOMAIN}` : `• http://localhost:${CONFIG.DEFAULT_DEV_PORT}`}
        </div>

        <h2>Test OAuth Flow</h2>
        <a href="/auth?redirect_uri=${encodeURIComponent(redirectUri)}" class="btn">🚀 Test OAuth with Current Config</a>
        <a href="/test" class="btn">🧪 Back to Test Interface</a>

        <h2>Quick Fixes</h2>
        <div class="debug-box warning">
If you're getting redirect_uri_mismatch:

1. Copy this exact URI: <code>${oauthRedirectUri}</code>
2. Go to Google Cloud Console
3. Paste it into "Authorized redirect URIs"
4. Make sure there are no extra spaces or characters
5. Save and try again

Common issues:
• Missing trailing slash or having extra trailing slash
• HTTP vs HTTPS mismatch
• Port number differences
• Typos in the domain name
        </div>
    </body>
    </html>
    `;

    return c.html(html);
}

/**
 * Check if a hostname is allowed based on environment configuration
 */
function isHostnameAllowed(hostname: string, env: Environment): boolean {
    // Always allow localhost for development
    if (hostname === 'localhost' || hostname === '127.0.0.1' || hostname.endsWith('.localhost')) {
        return true;
    }

    // Get allowed domains from environment
    const allowedDomains = getAllowedRedirectDomains(env);

    // Check if hostname matches any allowed domain (including subdomains)
    for (const domain of allowedDomains) {
        if (hostname === domain || hostname.endsWith('.' + domain)) {
            return true;
        }
    }

    return false;
}

/**
 * Handle /playground - Interactive JWT token playground
 */
async function handlePlayground(c: Context<{ Bindings: Environment }>): Promise<Response> {
    const assetResponse = await serveFrontendRoute(c, '/playground');
    if (assetResponse) {
        return assetResponse;
    }
    const html = `
    <!DOCTYPE html>
    <html>
    <head>
        <title>JWT Playground - ${CONFIG.SERVICE_NAME}</title>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <style>
            * { margin: 0; padding: 0; box-sizing: border-box; }
            body {
                font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                min-height: 100vh;
                padding: 20px;
            }
            .container {
                max-width: 1200px;
                margin: 0 auto;
                background: white;
                border-radius: 16px;
                box-shadow: 0 20px 60px rgba(0,0,0,0.3);
                overflow: hidden;
            }
            .header {
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                color: white;
                padding: 30px;
                text-align: center;
            }
            .content { padding: 30px; }
            .section {
                margin-bottom: 30px;
                padding: 20px;
                border: 2px solid #e2e8f0;
                border-radius: 12px;
            }
            h1 { font-size: 32px; margin-bottom: 10px; }
            h2 { color: #667eea; margin-bottom: 15px; }
            h3 { color: #4a5568; margin-bottom: 10px; font-size: 16px; }
            textarea {
                width: 100%;
                min-height: 150px;
                padding: 15px;
                border: 2px solid #e2e8f0;
                border-radius: 8px;
                font-family: 'SF Mono', Monaco, Consolas, monospace;
                font-size: 13px;
                resize: vertical;
            }
            textarea:focus {
                outline: none;
                border-color: #667eea;
                box-shadow: 0 0 0 3px rgba(102, 126, 234, 0.1);
            }
            .btn {
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                color: white;
                padding: 12px 24px;
                border: none;
                border-radius: 8px;
                cursor: pointer;
                font-size: 14px;
                font-weight: 600;
                transition: transform 0.2s, box-shadow 0.2s;
                margin: 5px;
            }
            .btn:hover {
                transform: translateY(-2px);
                box-shadow: 0 4px 12px rgba(102, 126, 234, 0.4);
            }
            .btn-secondary {
                background: linear-gradient(135deg, #6c757d 0%, #5a6268 100%);
            }
            .result {
                background: #f8f9fa;
                padding: 20px;
                border-radius: 8px;
                margin-top: 15px;
                font-family: 'SF Mono', Monaco, Consolas, monospace;
                font-size: 13px;
                white-space: pre-wrap;
                word-break: break-all;
            }
            .success { background: #d4edda; border-left: 4px solid #28a745; }
            .error { background: #f8d7da; border-left: 4px solid #dc3545; }
            .info { background: #d1ecf1; border-left: 4px solid #17a2b8; }
            .key-value {
                display: grid;
                grid-template-columns: 150px 1fr;
                gap: 10px;
                margin: 5px 0;
                padding: 8px;
                background: white;
                border-radius: 4px;
            }
            .key { font-weight: 600; color: #4a5568; }
            .value { color: #2d3748; }
            .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
            @media (max-width: 768px) {
                .grid { grid-template-columns: 1fr; }
            }
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h1>🔐 JWT Playground</h1>
                <p>Decode, verify, and explore JWT tokens</p>
            </div>

            <div class="content">
                <div class="section">
                    <h2>Paste Your JWT Token</h2>
                    <textarea id="tokenInput" placeholder="Paste your JWT token here (e.g., eyJhbGciOiJSUzI1NiIs...)"></textarea>
                    <button class="btn" onclick="decodeToken()">🔍 Decode Token</button>
                    <button class="btn btn-secondary" onclick="loadFromCookie()">🍪 Load from Cookie</button>
                    <button class="btn btn-secondary" onclick="clearAll()">🗑️ Clear</button>
                </div>

                <div class="grid">
                    <div class="section">
                        <h2>📋 Header</h2>
                        <div id="headerOutput" class="result info">Paste a token to see the header</div>
                    </div>

                    <div class="section">
                        <h2>📦 Payload</h2>
                        <div id="payloadOutput" class="result info">Paste a token to see the payload</div>
                    </div>
                </div>

                <div class="section">
                    <h2>✅ Token Information</h2>
                    <div id="tokenInfo" class="result info">Token info will appear here</div>
                </div>

                <div class="section">
                    <h2>🔗 Useful Links</h2>
                    <a href="/.well-known/jwks.json" target="_blank" class="btn btn-secondary">View JWKS</a>
                    <a href="/.well-known/openid-configuration" target="_blank" class="btn btn-secondary">OpenID Config</a>
                    <a href="/docs" target="_blank" class="btn btn-secondary">Documentation</a>
                    <a href="https://jwt.io" target="_blank" class="btn btn-secondary">jwt.io</a>
                </div>
            </div>
        </div>

        <script>
            function base64UrlDecode(str) {
                str = str.replace(/-/g, '+').replace(/_/g, '/');
                const pad = str.length % 4;
                if (pad) {
                    str += '='.repeat(4 - pad);
                }
                try {
                    return atob(str);
                } catch (e) {
                    return null;
                }
            }

            function decodeToken() {
                const token = document.getElementById('tokenInput').value.trim();

                if (!token) {
                    alert('Please paste a JWT token');
                    return;
                }

                const parts = token.split('.');
                if (parts.length !== 3) {
                    document.getElementById('headerOutput').className = 'result error';
                    document.getElementById('headerOutput').textContent = 'Invalid token format. JWT should have 3 parts separated by dots.';
                    return;
                }

                try {
                    // Decode header
                    const headerJson = base64UrlDecode(parts[0]);
                    const header = JSON.parse(headerJson);
                    document.getElementById('headerOutput').className = 'result success';
                    document.getElementById('headerOutput').textContent = JSON.stringify(header, null, 2);

                    // Decode payload
                    const payloadJson = base64UrlDecode(parts[1]);
                    const payload = JSON.parse(payloadJson);
                    document.getElementById('payloadOutput').className = 'result success';
                    document.getElementById('payloadOutput').textContent = JSON.stringify(payload, null, 2);

                    // Token info
                    const now = Math.floor(Date.now() / 1000);
                    const issuedDate = payload.iat ? new Date(payload.iat * 1000).toLocaleString() : 'N/A';
                    const expiresDate = payload.exp ? new Date(payload.exp * 1000).toLocaleString() : 'N/A';
                    const isExpired = payload.exp && payload.exp < now;
                    const timeLeft = payload.exp ? Math.max(0, payload.exp - now) : 0;
                    const hoursLeft = Math.floor(timeLeft / 3600);
                    const minutesLeft = Math.floor((timeLeft % 3600) / 60);

                    let infoHtml = '<div class="key-value"><div class="key">Algorithm:</div><div class="value">' + (header.alg || 'N/A') + '</div></div>';
                    infoHtml += '<div class="key-value"><div class="key">Key ID (kid):</div><div class="value">' + (header.kid || 'N/A') + '</div></div>';
                    infoHtml += '<div class="key-value"><div class="key">Issuer:</div><div class="value">' + (payload.iss || 'N/A') + '</div></div>';
                    infoHtml += '<div class="key-value"><div class="key">Subject:</div><div class="value">' + (payload.sub || 'N/A') + '</div></div>';
                    infoHtml += '<div class="key-value"><div class="key">Email:</div><div class="value">' + (payload.email || 'N/A') + '</div></div>';
                    infoHtml += '<div class="key-value"><div class="key">Issued At:</div><div class="value">' + issuedDate + '</div></div>';
                    infoHtml += '<div class="key-value"><div class="key">Expires At:</div><div class="value">' + expiresDate + '</div></div>';
                    infoHtml += '<div class="key-value"><div class="key">Status:</div><div class="value">' + (isExpired ? '❌ Expired' : '✅ Valid') + '</div></div>';
                    if (!isExpired && timeLeft > 0) {
                        infoHtml += '<div class="key-value"><div class="key">Time Left:</div><div class="value">' + hoursLeft + 'h ' + minutesLeft + 'm</div></div>';
                    }

                    document.getElementById('tokenInfo').className = isExpired ? 'result error' : 'result success';
                    document.getElementById('tokenInfo').innerHTML = infoHtml;

                } catch (e) {
                    document.getElementById('headerOutput').className = 'result error';
                    document.getElementById('headerOutput').textContent = 'Error decoding token: ' + e.message;
                    document.getElementById('payloadOutput').className = 'result error';
                    document.getElementById('payloadOutput').textContent = 'Error decoding token';
                }
            }

            function loadFromCookie() {
                const cookies = document.cookie.split(';');
                for (let cookie of cookies) {
                    const [name, value] = cookie.trim().split('=');
                    if (name === 'session_token') {
                        document.getElementById('tokenInput').value = value;
                        decodeToken();
                        return;
                    }
                }
                alert('No session_token cookie found. Please login first at /test');
            }

            function clearAll() {
                document.getElementById('tokenInput').value = '';
                document.getElementById('headerOutput').className = 'result info';
                document.getElementById('headerOutput').textContent = 'Paste a token to see the header';
                document.getElementById('payloadOutput').className = 'result info';
                document.getElementById('payloadOutput').textContent = 'Paste a token to see the payload';
                document.getElementById('tokenInfo').className = 'result info';
                document.getElementById('tokenInfo').textContent = 'Token info will appear here';
            }

            // Auto-load from cookie if available
            window.addEventListener('DOMContentLoaded', function() {
                const cookies = document.cookie.split(';');
                for (let cookie of cookies) {
                    const [name, value] = cookie.trim().split('=');
                    if (name === 'session_token') {
                        document.getElementById('tokenInput').value = value;
                        decodeToken();
                        break;
                    }
                }
            });
        </script>
    </body>
    </html>
    `;

    return c.html(html);
}

/**
 * Handle /auth - Initiate OAuth flow
 */
async function handleAuth(c: Context<{ Bindings: Environment }>, defaultRedirectUri: string | null = null): Promise<Response> {
    const env = c.env;
    const url = new URL(c.req.url);
    const normalizedLoginUrl = normalizeAuthLoginUrl(url);
    if (normalizedLoginUrl) {
        return c.redirect(normalizedLoginUrl, HTTP_STATUS.FOUND);
    }
    const token = url.searchParams.get('token');
    const provider = url.searchParams.get('provider');
    const redirectUri = url.searchParams.get('redirect_uri') || defaultRedirectUri;

    // If we have a token, this is step 2: set cookie and redirect to final destination
    if (token && redirectUri) {
        // Create final redirect URL with user info
        const finalUrl = new URL(redirectUri);
        const responseMode = url.searchParams.get('response_mode') || finalUrl.searchParams.get('response_mode');
        const authSuccess = url.searchParams.get('auth_success');
        const userEmail = url.searchParams.get('user_email');
        const userName = url.searchParams.get('user_name');
        const userId = url.searchParams.get('user_id');

        if (authSuccess) {
            finalUrl.searchParams.set('auth_success', authSuccess);
        }
        if (userEmail) {
            finalUrl.searchParams.set('user_email', userEmail);
        }
        if (userName) {
            finalUrl.searchParams.set('user_name', userName);
        }
        if (userId) {
            finalUrl.searchParams.set('user_id', userId);
        }

        // Determine if this is localhost
        const isLocalhost = redirectUri.includes('localhost') || redirectUri.includes('127.0.0.1');
        const includeTokenInRedirect = isLocalhost || responseMode === 'token';

        // Include token in URL parameter for localhost and explicit token response mode
        if (includeTokenInRedirect) {
            finalUrl.searchParams.set('auth_token', token);
        }
        finalUrl.searchParams.delete('response_mode');

        // Set cookie and redirect
        const response = c.redirect(finalUrl.toString(), HTTP_STATUS.FOUND);
        const cookieHeader = createCookieHeader(
            CONFIG.COOKIE_NAME,
            token,
            url,
            CONFIG.TOKEN_EXPIRY_SECONDS,
            redirectUri
        );
        response.headers.set('Set-Cookie', cookieHeader);

        logger.info('Auth redirect with token', { redirectUri, isLocalhost, responseMode, includeTokenInRedirect });

        return response;
    }

    // Original auth logic: Step 1 - initiate OAuth flow
    const finalRedirectUri = await resolveRedirectUri(c, redirectUri, defaultRedirectUri);
    if (!finalRedirectUri) {
        logger.warn('Auth attempt with no valid redirect URI');
        return c.text(ERROR_MESSAGES.NO_REDIRECT_URI, HTTP_STATUS.BAD_REQUEST);
    }

    if (!provider && env.ASSETS) {
        const assetResponse = await serveFrontendRoute(c, '/auth');
        if (assetResponse) {
            return assetResponse;
        }
    }

    if (provider && provider !== 'google') {
        logger.warn('Unsupported auth provider', { provider });
        return c.text('Unsupported auth provider', HTTP_STATUS.BAD_REQUEST);
    }

    // Generate state parameter for security
    const state = generateRandomString(CONFIG.STATE_LENGTH);

    // Determine OAuth redirect URI based on current environment
    const currentUrl = new URL(c.req.url);
    const isLocalhost = currentUrl.hostname === 'localhost' || currentUrl.hostname === '127.0.0.1';
    const callbackPath = getOAuthCallbackPath(currentUrl);
    const oauthRedirectUri = isLocalhost
        ? `${currentUrl.protocol}//${currentUrl.host}${callbackPath}`
        : getPublicEndpointUrl(c, callbackPath);

    // Google OAuth parameters
    const authParams = new URLSearchParams({
        client_id: env.GOOGLE_CLIENT_ID,
        redirect_uri: oauthRedirectUri,
        scope: CONFIG.OAUTH_SCOPE,
        response_type: CONFIG.OAUTH_RESPONSE_TYPE,
        state: `${state}:${encodeURIComponent(finalRedirectUri)}`,
        access_type: CONFIG.OAUTH_ACCESS_TYPE,
        prompt: CONFIG.OAUTH_PROMPT
    });

    const authUrl = `${CONFIG.GOOGLE_OAUTH_URL}?${authParams.toString()}`;

    logger.info('Initiating OAuth flow', { redirectUri: finalRedirectUri, isLocalhost });

    return c.redirect(authUrl, HTTP_STATUS.FOUND);
}

async function handleMagicLinkRequest(c: Context<{ Bindings: Environment }>): Promise<Response> {
    const env = c.env;
    const body = await c.req.json().catch(() => null) as { email?: unknown; redirectUri?: unknown } | null;
    const rawEmail = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : '';
    const requestedRedirectUri = typeof body?.redirectUri === 'string' ? body.redirectUri.trim() : null;
    const redirectUri = await resolveRedirectUri(c, requestedRedirectUri);

    if (!rawEmail || !rawEmail.includes('@')) {
        return c.json({ ok: false, error: 'A valid email address is required.' }, HTTP_STATUS.BAD_REQUEST);
    }

    if (!redirectUri) {
        return c.json({ ok: false, error: ERROR_MESSAGES.INVALID_REDIRECT_URI }, HTTP_STATUS.BAD_REQUEST);
    }

    if (!env.TOKEN_STORAGE) {
        logger.error('Magic link storage is not configured');
        return c.json({ ok: false, error: 'Magic link storage is not configured.' }, HTTP_STATUS.INTERNAL_ERROR);
    }

    if ((!env.MAILER_SERVICE && !env.MAILER_SERVICE_ORIGIN) || !env.INTERNAL_API_TOKEN) {
        logger.error('Mailer service is not configured');
        return c.json({ ok: false, error: 'Mailer service is not configured.' }, HTTP_STATUS.INTERNAL_ERROR);
    }

    if (!isEmailAllowed(rawEmail, env, redirectUri)) {
        logger.accessDenied(rawEmail, 'Magic link email is not allowed by policy');
        return c.json({
            ok: true,
            delivered: false,
            message: 'If this email is allowed, a sign-in link will arrive shortly.'
        }, 202);
    }

    const token = generateRandomString(48);
    const tokenHash = await sha256Hex(token);
    const ttlMinutes = getMagicLinkTtlMinutes(env);
    const now = Date.now();
    const record: MagicLinkRecord = {
        email: rawEmail,
        redirectUri,
        createdAt: now,
        expiresAt: now + ttlMinutes * 60 * 1000,
        requestIp: c.req.header('CF-Connecting-IP') || undefined,
        userAgent: c.req.header('User-Agent') || undefined
    };

    await env.TOKEN_STORAGE.put(
        getMagicLinkStorageKey(tokenHash),
        JSON.stringify(record),
        {
            httpMetadata: {
                contentType: 'application/json'
            }
        }
    );

    const magicLinkUrl = buildMagicLinkUrl(c, token, redirectUri);

    try {
        await sendMagicLinkEmail(c, rawEmail, redirectUri, magicLinkUrl);
    } catch (error) {
        logger.error('Failed to send magic link email', error, { email: rawEmail });
        return c.json({ ok: false, error: 'Unable to send the magic sign-in link right now.' }, HTTP_STATUS.INTERNAL_ERROR);
    }

    logger.info('Magic link requested', {
        email: rawEmail,
        redirectUri,
        expiresAt: new Date(record.expiresAt).toISOString()
    });

    return c.json({
        ok: true,
        delivered: true,
        expiresAt: new Date(record.expiresAt).toISOString(),
        message: 'Check your inbox for a sign-in link.'
    }, 202);
}

async function handleMagicLinkExchange(c: Context<{ Bindings: Environment }>): Promise<Response> {
    const token = new URL(c.req.url).searchParams.get('token');

    if (!token) {
        return c.json({ ok: false, error: 'Missing magic link token.' }, HTTP_STATUS.BAD_REQUEST);
    }

    try {
        const exchange = await exchangeMagicLinkToken(c, token);
        return c.json({
            ok: true,
            ...exchange,
        });
    } catch (error) {
        const message = error instanceof Error ? error.message : 'Unable to verify the magic link.';
        const status = message === ERROR_MESSAGES.ACCESS_DENIED
            ? HTTP_STATUS.FORBIDDEN
            : message === ERROR_MESSAGES.INVALID_REDIRECT_URI
                ? HTTP_STATUS.BAD_REQUEST
                : HTTP_STATUS.BAD_REQUEST;
        return c.json({ ok: false, error: message }, status);
    }
}

async function handleMagicLinkVerify(c: Context<{ Bindings: Environment }>): Promise<Response> {
    const url = new URL(c.req.url);
    const token = url.searchParams.get('token');
    const fallbackRedirectUri = await resolveRedirectUri(c, null, `${getCorrectBaseUrl(new URL(c.req.url))}/`);

    if (!token) {
        if (fallbackRedirectUri) {
            const loginUrl = buildMountedAwareAuthUrl(c, `${CONFIG.ENDPOINTS.AUTH}/Link%20expired/Sign%20in%20again%20to%20continue/That%20sign-in%20link%20is%20no%20longer%20valid.%20Request%20a%20fresh%20link%20or%20continue%20with%20Google./For%20security%2C%20magic%20links%20can%20only%20be%20used%20once.`);
            loginUrl.searchParams.set('redirect_uri', fallbackRedirectUri);
            return c.redirect(loginUrl.toString(), HTTP_STATUS.FOUND);
        }
        return c.text('Missing magic link token.', HTTP_STATUS.BAD_REQUEST);
    }
    let exchange: MagicLinkExchange;
    try {
        exchange = await exchangeMagicLinkToken(c, token);
    } catch (error) {
        if (fallbackRedirectUri) {
            const loginUrl = buildMountedAwareAuthUrl(c, `${CONFIG.ENDPOINTS.AUTH}/Link%20expired/Sign%20in%20again%20to%20continue/That%20sign-in%20link%20is%20no%20longer%20valid.%20Request%20a%20fresh%20link%20or%20continue%20with%20Google./For%20security%2C%20magic%20links%20can%20only%20be%20used%20once.`);
            loginUrl.searchParams.set('redirect_uri', fallbackRedirectUri);
            return c.redirect(loginUrl.toString(), HTTP_STATUS.FOUND);
        }
        const message = error instanceof Error ? error.message : 'Unable to verify the magic link.';
        const status = message === ERROR_MESSAGES.ACCESS_DENIED
            ? HTTP_STATUS.FORBIDDEN
            : message === ERROR_MESSAGES.INVALID_REDIRECT_URI
                ? HTTP_STATUS.BAD_REQUEST
                : HTTP_STATUS.BAD_REQUEST;
        return c.text(message, status);
    }

    const authUrl = buildMountedAwareAuthUrl(c, CONFIG.ENDPOINTS.AUTH);
    authUrl.searchParams.set('token', exchange.token);
    authUrl.searchParams.set('redirect_uri', exchange.redirectUri);
    authUrl.searchParams.set('auth_success', 'true');
    authUrl.searchParams.set('user_email', exchange.user.email);
    authUrl.searchParams.set('user_name', exchange.user.name);
    authUrl.searchParams.set('user_id', exchange.user.id);

    return c.redirect(authUrl.toString(), HTTP_STATUS.FOUND);
}

async function handleDevQaSession(c: Context<{ Bindings: Environment }>): Promise<Response> {
    if (!isDevAuthEnvironment(c.env, c.req.url)) {
        return c.json({ error: 'Not found' }, 404);
    }

    const apiToken = getApiToken(c);
    if (apiToken !== DEV_QA_API_TOKEN) {
        return c.json({ error: 'Unauthorized' }, HTTP_STATUS.UNAUTHORIZED);
    }

    const body = await c.req.json().catch(() => null) as { email?: unknown; name?: unknown } | null;
    const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : '';
    if (!email || !email.includes('@')) {
        return c.json({ error: 'A valid email address is required.' }, HTTP_STATUS.BAD_REQUEST);
    }

    const name = typeof body?.name === 'string' && body.name.trim()
        ? body.name.trim()
        : deriveDisplayNameFromEmail(email);

    const keyPair = await getActiveKeyPair(c.env.AUTH_KEYS);
    const now = Math.floor(Date.now() / 1000);
    const domain = email.split('@')[1]?.toLowerCase() || '';
    const payload: JWTPayload = {
        sub: `email:${email}`,
        email,
        name,
        domain,
        iat: now,
        exp: now + CONFIG.TOKEN_EXPIRY_SECONDS,
        iss: getTokenIssuer(c.env),
    };
    const token = await createJWT(payload, keyPair.privateKey, keyPair.kid);

    logger.tokenCreated(payload.sub, payload.email);

    return c.json({
        ok: true,
        token,
        user: {
            id: payload.sub,
            email: payload.email,
            name: payload.name,
            domain: payload.domain,
        },
    }, HTTP_STATUS.OK);
}

/**
 * Handle /callback - OAuth callback from Google
 */
async function handleCallback(c: Context<{ Bindings: Environment }>): Promise<Response> {
    const env = c.env;
    const url = new URL(c.req.url);
    const code = url.searchParams.get('code');
    const state = url.searchParams.get('state');
    const error = url.searchParams.get('error');

    if (error) {
        logger.oauthError(`OAuth error from Google: ${error}`);
        return c.text(`OAuth Error: ${error}`, HTTP_STATUS.BAD_REQUEST);
    }

    if (!code || !state) {
        logger.warn('Callback missing code or state');
        return c.text(ERROR_MESSAGES.MISSING_CODE_STATE, HTTP_STATUS.BAD_REQUEST);
    }

    // Parse state to get original redirect URI
    const [stateToken, encodedRedirectUri] = state.split(':', 2);
    if (!encodedRedirectUri) {
        logger.warn('Invalid state parameter in callback');
        return c.text(ERROR_MESSAGES.INVALID_STATE, HTTP_STATUS.BAD_REQUEST);
    }

    const originalRedirectUri = decodeURIComponent(encodedRedirectUri);

    try {
        // Determine the OAuth redirect URI that was used
        const callbackUrl = new URL(c.req.url);
        const isLocalhost = callbackUrl.hostname === 'localhost' || callbackUrl.hostname === '127.0.0.1';
        const callbackPath = getOAuthCallbackPath(callbackUrl);
        const oauthRedirectUri = isLocalhost
            ? `${callbackUrl.protocol}//${callbackUrl.host}${callbackPath}`
            : getPublicEndpointUrl(c, callbackPath);

        const tokenResponse = await fetch(CONFIG.GOOGLE_TOKEN_URL, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded',
            },
            body: new URLSearchParams({
                client_id: env.GOOGLE_CLIENT_ID,
                client_secret: env.GOOGLE_CLIENT_SECRET,
                code: code,
                grant_type: 'authorization_code',
                redirect_uri: oauthRedirectUri,
            }),
        });

        if (!tokenResponse.ok) {
            const errorText = await tokenResponse.text();
            logger.error(ERROR_MESSAGES.TOKEN_EXCHANGE_FAILED, new Error(errorText));
            throw new Error(`${ERROR_MESSAGES.TOKEN_EXCHANGE_FAILED}: ${tokenResponse.statusText}`);
        }

        const tokens: GoogleTokenResponse = await tokenResponse.json();

        // Get user info
        const userInfoResponse = await fetch(CONFIG.GOOGLE_USERINFO_URL, {
            headers: {
                'Authorization': `Bearer ${tokens.access_token}`,
            },
        });

        if (!userInfoResponse.ok) {
            logger.error(ERROR_MESSAGES.USERINFO_FAILED, new Error(userInfoResponse.statusText));
            throw new Error(`${ERROR_MESSAGES.USERINFO_FAILED}: ${userInfoResponse.statusText}`);
        }

        const userInfo: UserInfo = await userInfoResponse.json();

        // Check if user's email domain is allowed or email is specifically allowed
        const userEmail = userInfo.email;
        const userDomain = userEmail.split('@')[1]?.toLowerCase();
        const allowedDomains = getAllowedDomains(env);

        if (!isEmailAllowed(userEmail, env, originalRedirectUri)) {
            logger.accessDenied(userEmail, `Domain ${userDomain} not in allowed list`);

            const redirectUrl = new URL(originalRedirectUri);
            redirectUrl.searchParams.set('auth_error', 'access_denied');
            redirectUrl.searchParams.set('error_message', `${ERROR_MESSAGES.ACCESS_DENIED}. Only users from ${allowedDomains.join(', ')} domains or specifically allowed emails are permitted.`);
            redirectUrl.searchParams.set('user_email', userEmail);

            return c.redirect(redirectUrl.toString(), HTTP_STATUS.FOUND);
        }

        // Get the active key pair for signing
        const keyPair = await getActiveKeyPair(env.AUTH_KEYS);

        // Create JWT token
        const now = Math.floor(Date.now() / 1000);
        const jwtPayload: JWTPayload = {
            sub: userInfo.id,
            email: userInfo.email,
            name: userInfo.name,
            domain: userDomain!,
            iat: now,
            exp: now + CONFIG.TOKEN_EXPIRY_SECONDS,
            iss: getTokenIssuer(env)
        };

        const jwtToken = await createJWT(jwtPayload, keyPair.privateKey, keyPair.kid);

        logger.authAttempt(userInfo.email, true, { userId: userInfo.id, kid: keyPair.kid });
        logger.tokenCreated(userInfo.id, userInfo.email);

        // Two-step redirect: First go to /auth to set cookie, then to final destination
        const authUrl = buildMountedAwareAuthUrl(c, CONFIG.ENDPOINTS.AUTH);
        authUrl.searchParams.set('token', jwtToken);
        authUrl.searchParams.set('redirect_uri', originalRedirectUri);
        authUrl.searchParams.set('auth_success', 'true');
        authUrl.searchParams.set('user_email', userInfo.email);
        authUrl.searchParams.set('user_name', userInfo.name);
        authUrl.searchParams.set('user_id', userInfo.id);

        return c.redirect(authUrl.toString(), HTTP_STATUS.FOUND);

    } catch (error) {
        logger.error('OAuth callback error', error);

        // Redirect back with error
        const redirectUrl = new URL(originalRedirectUri);
        redirectUrl.searchParams.set('auth_error', 'authentication_failed');
        redirectUrl.searchParams.set('error_message', error instanceof Error ? error.message : 'Unknown error');

        return c.redirect(redirectUrl.toString(), HTTP_STATUS.FOUND);
    }
}

/**
 * Handle Google OAuth callback for scope consent flow
 */
async function handleGoogleOAuthCallback(c: Context<{ Bindings: Environment }>): Promise<Response> {
    const env = c.env;
    const url = new URL(c.req.url);
    const code = url.searchParams.get('code');
    const stateParam = url.searchParams.get('state');
    const error = url.searchParams.get('error');

    if (error) {
        logger.error('Google OAuth error in consent flow', new Error(error));
        return c.text(`OAuth Error: ${error}`, HTTP_STATUS.BAD_REQUEST);
    }

    if (!code || !stateParam) {
        return c.text('Missing code or state', HTTP_STATUS.BAD_REQUEST);
    }

    try {
        // Decode state to get callback information
        const callbackState = JSON.parse(Buffer.from(stateParam, 'base64url').toString());
        const { serviceId, redirectUri, scopes, userId, state: originalState, timestamp } = callbackState;

        // Check if state is expired (10 minutes)
        if (Date.now() - timestamp > 600000) {
            return c.text('State expired', HTTP_STATUS.BAD_REQUEST);
        }

        // Exchange code for Google tokens
        const tokenResponse = await fetch('https://oauth2.googleapis.com/token', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded'
            },
            body: new URLSearchParams({
                code,
                client_id: env.GOOGLE_CLIENT_ID,
                client_secret: env.GOOGLE_CLIENT_SECRET,
                redirect_uri: `https://${c.req.header('host')}/oauth/google-callback`,
                grant_type: 'authorization_code'
            })
        });

        if (!tokenResponse.ok) {
            const errorText = await tokenResponse.text();
            logger.error('Failed to exchange Google OAuth code', new Error(errorText));
            throw new Error('Failed to get Google tokens');
        }

        const googleTokens: GoogleTokenResponse = await tokenResponse.json();

        if (!googleTokens.refresh_token) {
            logger.error('No refresh token received from Google');
            throw new Error('No refresh token received');
        }

        // Get user info to verify identity
        const userInfoResponse = await fetch('https://www.googleapis.com/oauth2/v2/userinfo', {
            headers: {
                'Authorization': `Bearer ${googleTokens.access_token}`
            }
        });

        if (!userInfoResponse.ok) {
            throw new Error('Failed to get user info');
        }

        const userInfo: UserInfo = await userInfoResponse.json();

        // Store encrypted tokens with the new scopes
        const { storeEncryptedUserTokens } = await import('./oauth');
        await storeEncryptedUserTokens(
            env.TOKEN_STORAGE!,
            env,
            userId,
            userInfo.email,
            googleTokens,
            scopes
        );

        // Store consent
        const { storeUserConsent } = await import('./tokenStorage');
        await storeUserConsent(env.TOKEN_STORAGE!, {
            userId,
            serviceId,
            grantedScopes: scopes,
            consentDate: Date.now()
        });

        // Generate authorization code and redirect back to service
        const { generateAuthorizationCode } = await import('./oauth');
        const authCode = await generateAuthorizationCode(
            env.TOKEN_STORAGE!,
            userId,
            serviceId,
            scopes,
            redirectUri
        );

        const redirectUrl = new URL(redirectUri);
        redirectUrl.searchParams.set('code', authCode);
        if (originalState) {
            redirectUrl.searchParams.set('state', originalState);
        }

        logger.info('OAuth consent flow completed', { userId, serviceId, scopes });

        return c.redirect(redirectUrl.toString());
    } catch (error) {
        logger.error('Google OAuth callback failed', error);
        return c.text('OAuth callback failed', HTTP_STATUS.INTERNAL_ERROR);
    }
}

/**
 * Handle /config - Show current configuration
 */
async function handleConfig(c: Context<{ Bindings: Environment }>): Promise<Response> {
    const env = c.env;
    const allowedDomainsStr = env.ALLOWED_DOMAINS || CONFIG.DEFAULT_ALLOWED_DOMAINS;
    const allowedDomains = allowedDomainsStr.split(',').map((domain: string) => domain.trim()).filter((domain: string) => domain.length > 0);
    const allowedEmailsStr = env.ALLOWED_EMAILS || '';
    const allowedEmails = allowedEmailsStr.split(',').map((email: string) => email.trim()).filter((email: string) => email.length > 0);

    const config: ServiceConfig = {
        service: CONFIG.SERVICE_NAME,
        version: CONFIG.VERSION,
        oauth_provider: CONFIG.OAUTH_PROVIDER,
        client_id: env.GOOGLE_CLIENT_ID,
        allowed_domains: allowedDomains,
        allowed_emails: allowedEmails,
        redirect_uri: getPublicBaseUrl(c),
        deployment: {
            commit: env.GIT_COMMIT ? env.GIT_COMMIT.substring(0, 8) : undefined,
            build_id: env.BUILD_ID,
            branch: env.BRANCH_NAME,
            deployed_at: SERVICE_START_TIME
        },
        endpoints: {
            auth: `${getPublicEndpointUrl(c, CONFIG.ENDPOINTS.AUTH)}?redirect_uri=YOUR_CALLBACK_URL`,
            callback: getPublicEndpointUrl(c, CONFIG.ENDPOINTS.CALLBACK),
            logout: `${getPublicEndpointUrl(c, CONFIG.ENDPOINTS.LOGOUT)}?redirect_uri=YOUR_CALLBACK_URL`,
            verify: getPublicEndpointUrl(c, CONFIG.ENDPOINTS.VERIFY),
            config: getPublicEndpointUrl(c, CONFIG.ENDPOINTS.CONFIG),
            health: getPublicEndpointUrl(c, CONFIG.ENDPOINTS.HEALTH)
        }
    };

    return c.json(config);
}

/**
 * Generate a random string for state parameter
 */
function generateRandomString(length: number): string {
    const characters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    let result = '';
    for (let i = 0; i < length; i++) {
        result += characters.charAt(Math.floor(Math.random() * characters.length));
    }
    return result;
}

/**
 * Handle /logout - Clear authentication cookie and redirect
 */
async function handleLogout(c: Context<{ Bindings: Environment }>): Promise<Response> {
    const url = new URL(c.req.url);
    let redirectUri = url.searchParams.get('redirect_uri');

    // If no redirect_uri is specified, try to use the Referer header
    if (!redirectUri) {
        const referer = c.req.header('Referer');
        if (referer) {
            try {
                const refererUrl = new URL(referer);
                if (refererUrl.hostname.endsWith(`.${CONFIG.PRODUCTION_DOMAIN}`) ||
                    refererUrl.hostname === CONFIG.PRODUCTION_DOMAIN ||
                    refererUrl.hostname === 'localhost' ||
                    refererUrl.hostname === '127.0.0.1') {
                    redirectUri = referer;
                }
            } catch (e) {
                // Invalid referer URL, ignore
            }
        }
    }

    // Fallback to default if still no redirect URI
    if (!redirectUri) {
        redirectUri = `https://${CONFIG.PRODUCTION_DOMAIN}`;
    }

    // Validate redirect URI
    try {
        new URL(redirectUri);
    } catch (e) {
        return c.text(ERROR_MESSAGES.INVALID_REDIRECT_URI, HTTP_STATUS.BAD_REQUEST);
    }

    const currentUrl = new URL(c.req.url);
    const clearCookieHeader = createCookieHeader(CONFIG.COOKIE_NAME, '', currentUrl, 0, redirectUri ?? undefined);

    const isRedirectingToLocalhost = redirectUri.includes('localhost') || redirectUri.includes('127.0.0.1');

    let finalRedirectUri = redirectUri;
    if (isRedirectingToLocalhost) {
        const logoutUrl = new URL(redirectUri);
        logoutUrl.searchParams.set('logout_success', 'true');
        finalRedirectUri = logoutUrl.toString();
    }

    logger.info('User logout', { redirectUri: finalRedirectUri });

    const response = c.redirect(finalRedirectUri, HTTP_STATUS.FOUND);
    response.headers.set('Set-Cookie', clearCookieHeader);
    return response;
}

/**
 * Handle /verify - Verify authentication status
 */
async function handleVerify(c: Context<{ Bindings: Environment }>): Promise<Response> {
    const env = c.env;

    try {
        // Check for JWT token in cookie, Authorization header, or URL parameter
        let token: string | null = null;

        // Try to get token from cookie
        const cookieHeader = c.req.header('Cookie');
        if (cookieHeader) {
            const cookies = cookieHeader.split(';').reduce((acc: Record<string, string>, cookie: string) => {
                const [name, value] = cookie.trim().split('=');
                if (name && value) {
                    acc[name] = value;
                }
                return acc;
            }, {});
            token = cookies[CONFIG.COOKIE_NAME];
        }

        // Try Authorization header
        if (!token) {
            const authHeader = c.req.header('Authorization');
            if (authHeader && authHeader.startsWith('Bearer ')) {
                token = authHeader.substring(7);
            }
        }

        // Try URL parameter (for localhost development)
        if (!token) {
            const url = new URL(c.req.url);
            token = url.searchParams.get('auth_token');
        }

        if (!token) {
            return c.json({
                authenticated: false,
                error: ERROR_MESSAGES.NO_TOKEN
            } as VerifyResponse, HTTP_STATUS.UNAUTHORIZED);
        }

        // Extract kid (Key ID) from token header
        const kid = extractKid(token);
        let payload: JWTPayload | null = null;

        if (kid) {
            // New RS256 token with kid - use public key verification
            const publicKey = await loadPublicKey(env.AUTH_KEYS, kid);
            if (!publicKey) {
                logger.tokenVerificationFailed('Public key not found', { kid });
                return c.json({
                    authenticated: false,
                    error: 'Token signed with unknown key'
                } as VerifyResponse, HTTP_STATUS.UNAUTHORIZED);
            }

            payload = await verifyJWT(token, publicKey);
            if (!payload) {
                logger.tokenVerificationFailed('Invalid RS256 token signature', { kid });
            }
        } else {
            // Old HS256 token without kid - use secret verification for backward compatibility
            if (!env.JWT_SECRET) {
                logger.tokenVerificationFailed('Old token format but JWT_SECRET not configured');
                return c.json({
                    authenticated: false,
                    error: 'Legacy token format not supported'
                } as VerifyResponse, HTTP_STATUS.UNAUTHORIZED);
            }

            payload = await verifyJWTHS256(token, env.JWT_SECRET);
            if (!payload) {
                logger.tokenVerificationFailed('Invalid HS256 token signature');
            }
        }

        // If payload is still null, verification failed
        if (!payload) {
            return c.json({
                authenticated: false,
                error: ERROR_MESSAGES.INVALID_TOKEN
            } as VerifyResponse, HTTP_STATUS.UNAUTHORIZED);
        }

        // Check if token is expired
        const now = Math.floor(Date.now() / 1000);
        if (payload.exp && payload.exp < now) {
            logger.tokenVerificationFailed('Token expired', { userId: payload.sub });
            return c.json({
                authenticated: false,
                error: ERROR_MESSAGES.TOKEN_EXPIRED
            } as VerifyResponse, HTTP_STATUS.UNAUTHORIZED);
        }

        // Check if token is revoked
        const tokenId = generateTokenId(payload.sub, payload.iat);
        if (revocationStore.isTokenRevoked(tokenId, payload.sub)) {
            logger.tokenVerificationFailed('Token revoked', { userId: payload.sub, tokenId });
            return c.json({
                authenticated: false,
                error: 'Token has been revoked'
            } as VerifyResponse, HTTP_STATUS.UNAUTHORIZED);
        }

        logger.tokenVerified(payload.sub, payload.email);

        // Token is valid
        return c.json({
            authenticated: true,
            user: {
                id: payload.sub,
                email: payload.email,
                name: payload.name,
                domain: payload.domain
            },
            token,
            token_info: {
                issued_at: payload.iat,
                expires_at: payload.exp,
                issuer: payload.iss
            }
        } as VerifyResponse, HTTP_STATUS.OK);

    } catch (error) {
        logger.error(ERROR_MESSAGES.VERIFICATION_FAILED, error);
        return c.json({
            authenticated: false,
            error: ERROR_MESSAGES.VERIFICATION_FAILED
        } as VerifyResponse, HTTP_STATUS.UNAUTHORIZED);
    }
}

/**
 * Handle /agents.md endpoint - Documentation for AI agents and developers
 */
async function handleAgentDocs(c: Context<{ Bindings: Environment }>): Promise<Response> {
    const env = c.env;
    const allowedDomainsStr = env.ALLOWED_DOMAINS || CONFIG.DEFAULT_ALLOWED_DOMAINS;
    const allowedDomains = allowedDomainsStr.split(',').map((domain: string) => domain.trim()).filter((domain: string) => domain.length > 0);
    const allowedEmailsStr = env.ALLOWED_EMAILS || '';
    const allowedEmails = allowedEmailsStr.split(',').map((email: string) => email.trim()).filter((email: string) => email.length > 0);

    const allowedIdentitiesBase = allowedDomains.length
        ? allowedDomains.join(', ')
        : 'no domains configured';
    const allowedIdentitiesEmails = allowedEmails.length
        ? ` (explicit emails: ${allowedEmails.join(', ')})`
        : '';
    const allowedIdentitiesWarning = allowedEmails.includes('*')
        ? ' WARNING: wildcard enabled'
        : '';
    const allowedIdentities = `${allowedIdentitiesBase}${allowedIdentitiesEmails}${allowedIdentitiesWarning}`;

    const docs = renderAgentDocs(agentsDocTemplate, {
        SERVICE_NAME: CONFIG.SERVICE_NAME,
        COOKIE_NAME: CONFIG.COOKIE_NAME,
        PRODUCTION_DOMAIN: CONFIG.PRODUCTION_DOMAIN,
        COOKIE_DOMAIN: CONFIG.COOKIE_DOMAIN,
        AUTH_DOMAIN: getAuthDomain(env),
        TOKEN_ISSUER: getTokenIssuer(env),
        ALLOWED_IDENTITIES: allowedIdentities
    });

    return c.text(docs, HTTP_STATUS.OK, {
        'Content-Type': 'text/markdown; charset=utf-8'
    });
}

function renderAgentDocs(template: string, replacements: Record<string, string>): string {
    let output = template;
    for (const [key, value] of Object.entries(replacements)) {
        output = output.replaceAll(`{{${key}}}`, value);
    }
    return output;
}

// Export the app for Cloudflare Workers, W7S dispatch, and local adapters.
export default {
    async fetch(request: Request, env?: Environment, ctx?: ExecutionContext): Promise<Response> {
        return app.fetch(request, await createRuntimeEnv(env, request), ctx);
    }
};
