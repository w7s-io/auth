/**
 * OAuth 2.0 Endpoint Handlers
 * Implements OAuth 2.0 compliant endpoints for token delegation
 */

import type { Context } from 'hono';
import { getCookie } from 'hono/cookie';
import type { Environment, OAuthErrorResponse, OAuthTokenResponse, ScopeCheckResponse } from './types';
import { logger } from './logger';
import { extractKid, verifyJWT } from './jwt';
import { loadPublicKey } from './keyManager';
import {
    checkUserScopes,
    generateAuthorizationCode,
    verifyServiceCredentials,
    exchangeAuthorizationCode,
    getValidAccessToken,
    parseScopes,
    formatScopes,
    validateRedirectUri
} from './oauth';
import { loadService, storeUserConsent } from './tokenStorage';
import { generateSecureRandomString } from './encryption';

const HTTP_STATUS = {
    OK: 200,
    BAD_REQUEST: 400,
    UNAUTHORIZED: 401,
    FORBIDDEN: 403,
    NOT_FOUND: 404,
    INTERNAL_ERROR: 500
} as const;

const TOKEN_EXCHANGE_CACHE_PREFIX = 'oauth_token_exchange:';
const TOKEN_EXCHANGE_CACHE_TTL_SECONDS = 5 * 60;

type TokenExchangeCacheEntry = {
    response: OAuthTokenResponse;
    redirectUri: string;
    clientId: string;
    expiresAt: number;
};

export type AuthorizationConsentContext = {
    serviceId: string;
    serviceName: string;
    redirectUri: string;
    requestedScopes: string[];
    grantedScopes: string[];
    state: string | null;
    userId: string;
};

const getTokenExchangeCacheKey = (clientId: string, code: string) =>
    `${TOKEN_EXCHANGE_CACHE_PREFIX}${clientId}:${code}`;

async function loadTokenExchangeCache(
    env: Environment,
    clientId: string,
    code: string,
    redirectUri: string
): Promise<OAuthTokenResponse | null> {
    if (!env.OAUTH_TOKEN_CACHE) return null;

    const key = getTokenExchangeCacheKey(clientId, code);
    try {
        const raw = await env.OAUTH_TOKEN_CACHE.get(key);
        if (!raw) return null;

        const entry = JSON.parse(raw) as TokenExchangeCacheEntry;
        if (entry.clientId !== clientId || entry.redirectUri !== redirectUri) {
            return null;
        }

        if (entry.expiresAt <= Date.now()) {
            await env.OAUTH_TOKEN_CACHE.delete(key);
            return null;
        }

        return entry.response;
    } catch (error) {
        logger.warn('Token exchange cache read failed', {
            clientId,
            error: error instanceof Error ? error.message : String(error)
        });
        return null;
    }
}

async function storeTokenExchangeCache(
    env: Environment,
    clientId: string,
    code: string,
    redirectUri: string,
    response: OAuthTokenResponse
): Promise<void> {
    if (!env.OAUTH_TOKEN_CACHE) return;

    const ttlSeconds = Math.max(
        30,
        Math.min(TOKEN_EXCHANGE_CACHE_TTL_SECONDS, Math.floor(response.expires_in))
    );

    if (!Number.isFinite(ttlSeconds) || ttlSeconds <= 0) return;

    const entry: TokenExchangeCacheEntry = {
        response,
        redirectUri,
        clientId,
        expiresAt: Date.now() + ttlSeconds * 1000
    };

    const key = getTokenExchangeCacheKey(clientId, code);

    try {
        await env.OAUTH_TOKEN_CACHE.put(key, JSON.stringify(entry), {
            expirationTtl: ttlSeconds
        });
    } catch (error) {
        logger.warn('Token exchange cache write failed', {
            clientId,
            error: error instanceof Error ? error.message : String(error)
        });
    }
}

/**
 * GET /oauth/check-scopes
 * Check if a user has granted specific scopes
 * Authenticates via JWT from Authorization header or session cookie
 */
export async function handleCheckScopes(c: Context<{ Bindings: Environment }>): Promise<Response> {
    try {
        const env = c.env;
        const scopesParam = c.req.query('scopes');

        if (!scopesParam) {
            return c.json<OAuthErrorResponse>({
                error: 'invalid_request',
                error_description: 'Missing required parameter: scopes'
            }, HTTP_STATUS.BAD_REQUEST);
        }

        // Get JWT from Authorization header or cookie
        let token: string | undefined;
        const authHeader = c.req.header('Authorization');
        if (authHeader && authHeader.startsWith('Bearer ')) {
            token = authHeader.substring(7);
        } else {
            token = getCookie(c, 'session_token');
        }

        if (!token) {
            return c.json<OAuthErrorResponse>({
                error: 'invalid_request',
                error_description: 'Missing authentication. Provide JWT via Authorization header or session cookie.'
            }, HTTP_STATUS.UNAUTHORIZED);
        }

        // Verify JWT and extract user ID
        const kid = extractKid(token);
        if (!kid) {
            return c.json<OAuthErrorResponse>({
                error: 'invalid_request',
                error_description: 'Invalid token format'
            }, HTTP_STATUS.UNAUTHORIZED);
        }

        const publicKey = await loadPublicKey(env.AUTH_KEYS, kid);
        if (!publicKey) {
            return c.json<OAuthErrorResponse>({
                error: 'invalid_request',
                error_description: 'Invalid token - unknown key'
            }, HTTP_STATUS.UNAUTHORIZED);
        }

        const payload = await verifyJWT(token, publicKey);
        if (!payload) {
            return c.json<OAuthErrorResponse>({
                error: 'invalid_request',
                error_description: 'Invalid or expired token'
            }, HTTP_STATUS.UNAUTHORIZED);
        }

        const userId = payload.sub;
        const requestedScopes = parseScopes(scopesParam);
        const result = await checkUserScopes(env.TOKEN_STORAGE!, userId, requestedScopes);

        return c.json<ScopeCheckResponse>(result, HTTP_STATUS.OK);
    } catch (error) {
        logger.error('Failed to check scopes', error);
        return c.json<OAuthErrorResponse>({
            error: 'invalid_request',
            error_description: 'Failed to check scopes'
        }, HTTP_STATUS.INTERNAL_ERROR);
    }
}

/**
 * GET /oauth/authorize
 * OAuth 2.0 authorization endpoint - shows consent screen or redirects with code
 */
export async function loadAuthorizationConsentContext(c: Context<{ Bindings: Environment }>): Promise<AuthorizationConsentContext> {
    const env = c.env;
    const serviceId = c.req.query('client_id');
    const redirectUri = c.req.query('redirect_uri');
    const scopesParam = c.req.query('scope');
    const state = c.req.query('state');
    const responseType = c.req.query('response_type');

    if (!serviceId || !redirectUri || !scopesParam || responseType !== 'code') {
        throw new Error('Missing or invalid parameters. Required: client_id, redirect_uri, scope, response_type=code');
    }

    const service = await loadService(env.TOKEN_STORAGE!, serviceId);
    if (!service || !service.active) {
        throw new Error('Unknown or inactive client');
    }

    if (!validateRedirectUri(service, redirectUri)) {
        throw new Error('Invalid redirect_uri');
    }

    const requestedScopes = parseScopes(scopesParam);
    const invalidScopes = requestedScopes.filter(scope => !service.allowedScopes.includes(scope));
    if (invalidScopes.length > 0) {
        throw new Error(`Service not authorized for scopes: ${invalidScopes.join(', ')}`);
    }

    const sessionToken = getCookie(c, 'session_token');
    if (!sessionToken) {
        throw new Error('Not authenticated');
    }

    const kid = extractKid(sessionToken);
    if (!kid) {
        throw new Error('Invalid session token');
    }

    const publicKey = await loadPublicKey(env.AUTH_KEYS, kid);
    if (!publicKey) {
        throw new Error('Invalid session token');
    }

    const payload = await verifyJWT(sessionToken, publicKey);
    if (!payload) {
        throw new Error('Invalid session token');
    }

    const userId = payload.sub;
    const scopeCheck = await checkUserScopes(env.TOKEN_STORAGE!, userId, requestedScopes);

    return {
        serviceId,
        serviceName: service.serviceName,
        redirectUri,
        requestedScopes,
        grantedScopes: scopeCheck.grantedScopes,
        state: state || null,
        userId
    };
}

export async function handleAuthorize(c: Context<{ Bindings: Environment }>): Promise<Response> {
    try {
        const env = c.env;
        const sessionToken = getCookie(c, 'session_token');
        if (!sessionToken) {
            // User not logged in - redirect to auth
            const authUrl = new URL('/auth', c.req.url);
            authUrl.searchParams.set('redirect_uri', c.req.url);
            return c.redirect(authUrl.toString());
        }
        const context = await loadAuthorizationConsentContext(c);
        const scopeCheck = await checkUserScopes(env.TOKEN_STORAGE!, context.userId, context.requestedScopes);

        if (scopeCheck.hasScopes) {
            // User has already granted scopes - generate code and redirect
            const code = await generateAuthorizationCode(
                env.TOKEN_STORAGE!,
                context.userId,
                context.serviceId,
                context.requestedScopes,
                context.redirectUri
            );

            const redirectUrl = new URL(context.redirectUri);
            redirectUrl.searchParams.set('code', code);
            if (context.state) {
                redirectUrl.searchParams.set('state', context.state);
            }

            return c.redirect(redirectUrl.toString());
        }

        // User needs to grant consent - show consent screen
        if (env.ASSETS) {
            const consentUrl = new URL('/consent', c.req.url);
            consentUrl.search = new URL(c.req.url).search;
            return c.redirect(consentUrl.toString());
        }
        return renderConsentScreen(c, context.serviceName, context.requestedScopes, scopeCheck.grantedScopes, context.serviceId, context.redirectUri, context.state);
    } catch (error) {
        logger.error('Authorization failed', error);
        return c.json<OAuthErrorResponse>({
            error: 'invalid_request',
            error_description: 'Authorization failed'
        }, HTTP_STATUS.INTERNAL_ERROR);
    }
}

/**
 * POST /oauth/authorize/consent
 * Handle user consent form submission
 */
export async function handleConsentSubmit(c: Context<{ Bindings: Environment }>): Promise<Response> {
    try {
        const env = c.env;
        const formData = await c.req.formData();
        const serviceId = formData.get('client_id') as string;
        const redirectUri = formData.get('redirect_uri') as string;
        const scopesParam = formData.get('scope') as string;
        const state = formData.get('state') as string | null;
        const action = formData.get('action') as string;

        if (!serviceId || !redirectUri || !scopesParam) {
            return c.json<OAuthErrorResponse>({
                error: 'invalid_request',
                error_description: 'Missing required parameters'
            }, HTTP_STATUS.BAD_REQUEST);
        }

        const requestedScopes = parseScopes(scopesParam);

        // Get user ID from session
        const sessionToken = getCookie(c, 'session_token');
        if (!sessionToken) {
            return c.json<OAuthErrorResponse>({
                error: 'invalid_request',
                error_description: 'Not authenticated'
            }, HTTP_STATUS.UNAUTHORIZED);
        }

        const kid = extractKid(sessionToken);
        const publicKey = kid ? await loadPublicKey(env.AUTH_KEYS, kid) : null;
        const payload = publicKey ? await verifyJWT(sessionToken, publicKey) : null;

        if (!payload) {
            return c.json<OAuthErrorResponse>({
                error: 'invalid_request',
                error_description: 'Invalid session'
            }, HTTP_STATUS.UNAUTHORIZED);
        }

        const userId = payload.sub;

        // Handle user denial
        if (action === 'deny') {
            const redirectUrl = new URL(redirectUri);
            redirectUrl.searchParams.set('error', 'access_denied');
            redirectUrl.searchParams.set('error_description', 'User denied the request');
            if (state) {
                redirectUrl.searchParams.set('state', state);
            }
            return c.redirect(redirectUrl.toString());
        }

        // User approved - trigger new OAuth flow to get Google tokens
        // We need to redirect to Google to get tokens with the new scopes
        const googleAuthUrl = new URL('https://accounts.google.com/o/oauth2/v2/auth');
        googleAuthUrl.searchParams.set('client_id', env.GOOGLE_CLIENT_ID);
        googleAuthUrl.searchParams.set('redirect_uri', `https://${c.req.header('host')}/oauth/google-callback`);
        googleAuthUrl.searchParams.set('response_type', 'code');
        googleAuthUrl.searchParams.set('scope', formatScopes(['openid', 'email', 'profile', ...requestedScopes]));
        googleAuthUrl.searchParams.set('access_type', 'offline');
        googleAuthUrl.searchParams.set('prompt', 'consent'); // Force consent to get refresh token

        // Store state information to resume after Google callback
        const callbackState = {
            serviceId,
            redirectUri,
            scopes: requestedScopes,
            userId,
            state,
            timestamp: Date.now()
        };
        const stateToken = Buffer.from(JSON.stringify(callbackState)).toString('base64url');
        googleAuthUrl.searchParams.set('state', stateToken);

        return c.redirect(googleAuthUrl.toString());
    } catch (error) {
        logger.error('Consent submission failed', error);
        return c.json<OAuthErrorResponse>({
            error: 'invalid_request',
            error_description: 'Consent processing failed'
        }, HTTP_STATUS.INTERNAL_ERROR);
    }
}

/**
 * POST /oauth/token/direct
 * Direct token endpoint - get access token without redirect flow
 * Only works if user has already granted the requested scopes
 */
export async function handleDirectToken(c: Context<{ Bindings: Environment }>): Promise<Response> {
    try {
        const env = c.env;
        const body = await c.req.json();

        const { client_id, client_secret, user_jwt, scopes } = body;

        // Validate required parameters
        if (!client_id || !client_secret || !user_jwt || !scopes) {
            return c.json<OAuthErrorResponse>({
                error: 'invalid_request',
                error_description: 'Missing required parameters: client_id, client_secret, user_jwt, scopes'
            }, HTTP_STATUS.BAD_REQUEST);
        }

        // Verify service credentials
        const service = await verifyServiceCredentials(env.TOKEN_STORAGE!, client_id, client_secret);
        if (!service) {
            return c.json<OAuthErrorResponse>({
                error: 'invalid_client',
                error_description: 'Invalid client credentials'
            }, HTTP_STATUS.UNAUTHORIZED);
        }

        // Parse and validate scopes
        const requestedScopes = Array.isArray(scopes) ? scopes : parseScopes(scopes);
        const invalidScopes = requestedScopes.filter(scope => !service.allowedScopes.includes(scope));
        if (invalidScopes.length > 0) {
            return c.json<OAuthErrorResponse>({
                error: 'invalid_scope',
                error_description: `Service not authorized for scopes: ${invalidScopes.join(', ')}`
            }, HTTP_STATUS.BAD_REQUEST);
        }

        // Verify user JWT
        const kid = extractKid(user_jwt);
        if (!kid) {
            return c.json<OAuthErrorResponse>({
                error: 'invalid_request',
                error_description: 'Invalid user JWT format'
            }, HTTP_STATUS.UNAUTHORIZED);
        }

        const publicKey = await loadPublicKey(env.AUTH_KEYS, kid);
        if (!publicKey) {
            return c.json<OAuthErrorResponse>({
                error: 'invalid_request',
                error_description: 'Invalid user JWT - unknown key'
            }, HTTP_STATUS.UNAUTHORIZED);
        }

        const payload = await verifyJWT(user_jwt, publicKey);
        if (!payload) {
            return c.json<OAuthErrorResponse>({
                error: 'invalid_request',
                error_description: 'Invalid or expired user JWT'
            }, HTTP_STATUS.UNAUTHORIZED);
        }

        const userId = payload.sub;

        // Check if user has granted all requested scopes
        const scopeCheck = await checkUserScopes(env.TOKEN_STORAGE!, userId, requestedScopes);
        if (!scopeCheck.hasScopes) {
            return c.json<OAuthErrorResponse>({
                error: 'consent_required',
                error_description: `User has not granted required scopes. Missing: ${scopeCheck.missingScopes.join(', ')}`,
            }, HTTP_STATUS.FORBIDDEN);
        }

        // Get valid access token
        const accessToken = await getValidAccessToken(env.TOKEN_STORAGE!, env, userId);
        if (!accessToken) {
            return c.json<OAuthErrorResponse>({
                error: 'invalid_grant',
                error_description: 'Unable to obtain access token'
            }, HTTP_STATUS.INTERNAL_ERROR);
        }

        // Return token response
        const response: OAuthTokenResponse = {
            access_token: accessToken,
            token_type: 'Bearer',
            expires_in: 3600,
            scope: formatScopes(requestedScopes)
        };

        logger.info('Direct token issued', {
            serviceId: client_id,
            userId,
            scopes: requestedScopes
        });

        return c.json(response, HTTP_STATUS.OK);

    } catch (error) {
        logger.error('Direct token request failed', error);
        return c.json<OAuthErrorResponse>({
            error: 'invalid_request',
            error_description: 'Direct token request failed'
        }, HTTP_STATUS.INTERNAL_ERROR);
    }
}

/**
 * POST /oauth/token
 * OAuth 2.0 token endpoint - exchange authorization code for access token
 */
export async function handleTokenExchange(c: Context<{ Bindings: Environment }>): Promise<Response> {
    try {
        const env = c.env;
        const formData = await c.req.formData();

        const grantType = formData.get('grant_type') as string;
        const code = formData.get('code') as string;
        const clientId = formData.get('client_id') as string;
        const clientSecret = formData.get('client_secret') as string;
        const redirectUri = formData.get('redirect_uri') as string;

        // Validate required parameters
        if (!grantType || !clientId || !clientSecret) {
            return c.json<OAuthErrorResponse>({
                error: 'invalid_request',
                error_description: 'Missing required parameters'
            }, HTTP_STATUS.BAD_REQUEST);
        }

        // Verify service credentials
        const service = await verifyServiceCredentials(env.TOKEN_STORAGE!, clientId, clientSecret);
        if (!service) {
            return c.json<OAuthErrorResponse>({
                error: 'invalid_client',
                error_description: 'Invalid client credentials'
            }, HTTP_STATUS.UNAUTHORIZED);
        }

        if (grantType === 'authorization_code') {
            if (!code || !redirectUri) {
                return c.json<OAuthErrorResponse>({
                    error: 'invalid_request',
                    error_description: 'Missing code or redirect_uri'
                }, HTTP_STATUS.BAD_REQUEST);
            }

            const cached = await loadTokenExchangeCache(env, clientId, code, redirectUri);
            if (cached) {
                logger.debug('Token exchange cache hit', { serviceId: clientId });
                return c.json(cached, HTTP_STATUS.OK);
            }

            // Exchange authorization code
            const authCode = await exchangeAuthorizationCode(env.TOKEN_STORAGE!, code, clientId, redirectUri);
            if (!authCode) {
                return c.json<OAuthErrorResponse>({
                    error: 'invalid_grant',
                    error_description: 'Invalid or expired authorization code'
                }, HTTP_STATUS.BAD_REQUEST);
            }

            // Get valid access token for the user
            const accessToken = await getValidAccessToken(env.TOKEN_STORAGE!, env, authCode.userId);
            if (!accessToken) {
                return c.json<OAuthErrorResponse>({
                    error: 'invalid_grant',
                    error_description: 'Unable to obtain access token'
                }, HTTP_STATUS.INTERNAL_ERROR);
            }

            // Return token response
            const response: OAuthTokenResponse = {
                access_token: accessToken,
                token_type: 'Bearer',
                expires_in: 3600, // Google tokens typically expire in 1 hour
                scope: formatScopes(authCode.scopes)
            };

            await storeTokenExchangeCache(env, clientId, code, redirectUri, response);

            logger.info('Token exchange successful', {
                serviceId: clientId,
                userId: authCode.userId,
                scopes: authCode.scopes
            });

            return c.json(response, HTTP_STATUS.OK);
        }

        return c.json<OAuthErrorResponse>({
            error: 'unsupported_grant_type',
            error_description: 'Only authorization_code grant type is supported'
        }, HTTP_STATUS.BAD_REQUEST);
    } catch (error) {
        logger.error('Token exchange failed', error);
        return c.json<OAuthErrorResponse>({
            error: 'invalid_request',
            error_description: 'Token exchange failed'
        }, HTTP_STATUS.INTERNAL_ERROR);
    }
}

/**
 * Render consent screen HTML
 */
function renderConsentScreen(
    c: Context,
    serviceName: string,
    requestedScopes: string[],
    grantedScopes: string[],
    serviceId: string,
    redirectUri: string,
    state: string | null
): Response {
    const newScopes = requestedScopes.filter(scope => !grantedScopes.includes(scope));

    const html = `
    <!DOCTYPE html>
    <html>
    <head>
        <title>Grant Access - W7S Auth</title>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <style>
            body {
                font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                min-height: 100vh;
                display: flex;
                align-items: center;
                justify-content: center;
                margin: 0;
                padding: 20px;
            }
            .consent-card {
                background: white;
                border-radius: 12px;
                padding: 40px;
                max-width: 500px;
                width: 100%;
                box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            }
            h1 {
                margin: 0 0 10px 0;
                font-size: 24px;
                color: #1a1a1a;
            }
            .service-name {
                color: #667eea;
                font-weight: bold;
            }
            .description {
                color: #666;
                margin: 0 0 30px 0;
                line-height: 1.5;
            }
            .scopes-section {
                margin: 30px 0;
            }
            .scopes-title {
                font-weight: 600;
                margin-bottom: 15px;
                color: #1a1a1a;
            }
            .scope-item {
                padding: 12px;
                background: #f5f5f5;
                border-radius: 6px;
                margin-bottom: 8px;
                display: flex;
                align-items: center;
            }
            .scope-item::before {
                content: "✓";
                display: inline-block;
                width: 24px;
                height: 24px;
                background: #667eea;
                color: white;
                border-radius: 50%;
                text-align: center;
                line-height: 24px;
                margin-right: 12px;
                flex-shrink: 0;
            }
            .buttons {
                display: flex;
                gap: 12px;
                margin-top: 30px;
            }
            button {
                flex: 1;
                padding: 14px 24px;
                border: none;
                border-radius: 6px;
                font-size: 16px;
                font-weight: 600;
                cursor: pointer;
                transition: all 0.2s;
            }
            .btn-approve {
                background: #667eea;
                color: white;
            }
            .btn-approve:hover {
                background: #5568d3;
                transform: translateY(-1px);
                box-shadow: 0 4px 12px rgba(102, 126, 234, 0.4);
            }
            .btn-deny {
                background: #f5f5f5;
                color: #666;
            }
            .btn-deny:hover {
                background: #e5e5e5;
            }
            .warning {
                background: #fff3cd;
                border: 1px solid #ffc107;
                border-radius: 6px;
                padding: 12px;
                margin: 20px 0;
                font-size: 14px;
                color: #856404;
            }
        </style>
    </head>
    <body>
        <div class="consent-card">
            <h1>Grant Access</h1>
            <p class="description">
                <span class="service-name">${serviceName}</span> is requesting access to your Google account
                to perform actions on your behalf.
            </p>

            ${newScopes.length > 0 ? `
                <div class="scopes-section">
                    <div class="scopes-title">This application will be able to:</div>
                    ${newScopes.map(scope => `
                        <div class="scope-item">${formatScopeDescription(scope)}</div>
                    `).join('')}
                </div>
            ` : ''}

            ${grantedScopes.length > 0 ? `
                <div class="warning">
                    ⚠️ You have already granted access to: ${grantedScopes.join(', ')}
                </div>
            ` : ''}

            <form method="POST" action="/oauth/authorize/consent">
                <input type="hidden" name="client_id" value="${serviceId}" />
                <input type="hidden" name="redirect_uri" value="${redirectUri}" />
                <input type="hidden" name="scope" value="${formatScopes(requestedScopes)}" />
                ${state ? `<input type="hidden" name="state" value="${state}" />` : ''}

                <div class="buttons">
                    <button type="submit" name="action" value="deny" class="btn-deny">
                        Deny
                    </button>
                    <button type="submit" name="action" value="approve" class="btn-approve">
                        Allow Access
                    </button>
                </div>
            </form>
        </div>
    </body>
    </html>
    `;

    return c.html(html);
}

/**
 * Format scope string into user-friendly description
 */
function formatScopeDescription(scope: string): string {
    const descriptions: Record<string, string> = {
        'https://www.googleapis.com/auth/drive.readonly': 'View your Google Drive files',
        'https://www.googleapis.com/auth/drive': 'View and manage your Google Drive files',
        'https://www.googleapis.com/auth/drive.file': 'View and manage Google Drive files created by this app',
        'https://www.googleapis.com/auth/spreadsheets.readonly': 'View your Google Sheets',
        'https://www.googleapis.com/auth/spreadsheets': 'View and manage your Google Sheets',
        'https://www.googleapis.com/auth/gmail.readonly': 'Read your Gmail messages',
        'https://www.googleapis.com/auth/gmail.send': 'Send email on your behalf',
        'https://www.googleapis.com/auth/calendar.readonly': 'View your Google Calendar events',
        'https://www.googleapis.com/auth/calendar': 'View and manage your Google Calendar',
    };

    return descriptions[scope] || scope;
}
