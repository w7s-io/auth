/**
 * GitHub OAuth Handlers
 * Provides GitHub account linking and token issuance for frontend usage.
 */

import type { Context } from 'hono';
import { getCookie } from 'hono/cookie';
import type { Environment, GitHubUserTokens } from './types';
import { CONFIG, HTTP_STATUS } from './constants';
import { logger } from './logger';
import { extractKid, verifyJWT } from './jwt';
import { loadPublicKey } from './keyManager';
import { generateSecureRandomString } from './encryption';
import { deriveEncryptionKey, encryptToken, decryptToken } from './encryption';
import { createSessionToken } from './authSession';

const STATE_PREFIX = 'github_state:';
const TOKEN_PREFIX = 'github_tokens:';
const STATE_TTL_SECONDS = 10 * 60;
const TOKEN_REFRESH_SKEW_MS = 60 * 1000;
const DEFAULT_GITHUB_LOGIN_SCOPE = 'repo read:org user:email';

interface GitHubTokenResponse {
    access_token: string;
    token_type: string;
    scope?: string;
    expires_in?: number;
    refresh_token?: string;
    refresh_token_expires_in?: number;
}

interface GitHubStatePayload {
    mode: 'connect' | 'login';
    userId?: string;
    redirectUri: string;
    scope: string;
    state?: string | null;
    createdAt: number;
}

interface GitHubUserInfo {
    id: number;
    login: string;
    name?: string | null;
    email?: string | null;
    avatar_url?: string;
}

interface GitHubEmail {
    email: string;
    primary: boolean;
    verified: boolean;
}

const buildGitHubFallbackEmail = (user: Pick<GitHubUserInfo, 'id' | 'login'>) =>
    `${user.id}+${user.login}@users.noreply.github.com`;

const normalizeRedirectUriForLog = (redirectUri: string) => {
    try {
        const url = new URL(redirectUri);
        return `${url.protocol}//${url.host}${url.pathname}`;
    } catch {
        return redirectUri;
    }
};

const getBaseUrl = (requestUrl: string) => {
    const url = new URL(requestUrl);
    const isLocal = url.hostname === 'localhost' || url.hostname === '127.0.0.1';
    return isLocal ? `${url.protocol}//${url.host}` : `https://${url.host}`;
};

const isAllowedRedirect = (redirectUri: string) => {
    try {
        const url = new URL(redirectUri);
        if (url.hostname === 'beelink' || url.hostname.endsWith('.beelink')) return true;
        if (url.hostname === 'localhost' || url.hostname === '127.0.0.1') return true;
        if (url.hostname === CONFIG.PRODUCTION_DOMAIN) return true;
        if (url.hostname.endsWith(`.${CONFIG.PRODUCTION_DOMAIN}`)) return true;
        return false;
    } catch {
        return false;
    }
};

const resolveGitHubRedirectUri = (c: Context<{ Bindings: Environment }>) => {
    const redirectUri = c.req.query('redirect_uri');
    if (redirectUri) return redirectUri;

    const referer = c.req.header('Referer');
    if (!referer) return '';

    return isAllowedRedirect(referer) ? referer : '';
};

const buildAuthRedirectUrl = (requestUrl: string, token: string, redirectUri: string, user: { email: string; name: string; id: string }) => {
    const authUrl = new URL(CONFIG.ENDPOINTS.AUTH, getBaseUrl(requestUrl));
    authUrl.searchParams.set('token', token);
    authUrl.searchParams.set('redirect_uri', redirectUri);
    authUrl.searchParams.set('auth_success', 'true');
    authUrl.searchParams.set('user_email', user.email);
    authUrl.searchParams.set('user_name', user.name);
    authUrl.searchParams.set('user_id', user.id);
    return authUrl;
};

const requireSession = async (c: Context<{ Bindings: Environment }>) => {
    const env = c.env;
    const sessionToken = getCookie(c, CONFIG.COOKIE_NAME);
    if (!sessionToken) return null;
    const kid = extractKid(sessionToken);
    if (!kid) return null;
    const publicKey = await loadPublicKey(env.AUTH_KEYS, kid);
    if (!publicKey) return null;
    const payload = await verifyJWT(sessionToken, publicKey);
    return payload ?? null;
};

const storeState = async (env: Environment, stateId: string, payload: GitHubStatePayload) => {
    if (!env.GITHUB_TOKENS) throw new Error('GitHub token storage not configured');
    await env.GITHUB_TOKENS.put(`${STATE_PREFIX}${stateId}`, JSON.stringify(payload), {
        expirationTtl: STATE_TTL_SECONDS
    });
};

const loadState = async (env: Environment, stateId: string): Promise<GitHubStatePayload | null> => {
    if (!env.GITHUB_TOKENS) throw new Error('GitHub token storage not configured');
    const raw = await env.GITHUB_TOKENS.get(`${STATE_PREFIX}${stateId}`);
    if (!raw) return null;
    try {
        return JSON.parse(raw) as GitHubStatePayload;
    } catch {
        return null;
    }
};

const deleteState = async (env: Environment, stateId: string) => {
    if (!env.GITHUB_TOKENS) return;
    await env.GITHUB_TOKENS.delete(`${STATE_PREFIX}${stateId}`);
};

const storeTokens = async (env: Environment, tokens: GitHubUserTokens) => {
    if (!env.GITHUB_TOKENS) throw new Error('GitHub token storage not configured');
    await env.GITHUB_TOKENS.put(`${TOKEN_PREFIX}${tokens.userId}`, JSON.stringify(tokens));
};

const loadTokens = async (env: Environment, userId: string): Promise<GitHubUserTokens | null> => {
    if (!env.GITHUB_TOKENS) throw new Error('GitHub token storage not configured');
    const raw = await env.GITHUB_TOKENS.get(`${TOKEN_PREFIX}${userId}`);
    if (!raw) return null;
    try {
        return JSON.parse(raw) as GitHubUserTokens;
    } catch {
        return null;
    }
};

const encryptValue = async (env: Environment, value: string) => {
    if (!env.TOKEN_ENCRYPTION_SECRET) return value;
    const key = await deriveEncryptionKey(env.TOKEN_ENCRYPTION_SECRET);
    return encryptToken(value, key);
};

const looksLikeGitHubToken = (value: string) => {
    if (/^github_pat_/i.test(value)) return true;
    if (/^gh[a-z]_/i.test(value)) return true;
    if (/^[a-f0-9]{40}$/i.test(value)) return true;
    return false;
};

const decryptValue = async (env: Environment, value: string) => {
    if (!env.TOKEN_ENCRYPTION_SECRET) return value;
    const key = await deriveEncryptionKey(env.TOKEN_ENCRYPTION_SECRET);
    try {
        return await decryptToken(value, key);
    } catch {
        if (looksLikeGitHubToken(value)) {
            logger.warn('GitHub token decrypt failed, using stored plaintext token');
            return value;
        }

        throw new Error('Stored GitHub token could not be decrypted');
    }
};

const fetchGitHubToken = async (
    env: Environment,
    params: Record<string, string>
): Promise<GitHubTokenResponse> => {
    if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET) {
        throw new Error('GitHub OAuth credentials missing');
    }
    const response = await fetch(CONFIG.GITHUB_TOKEN_URL, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Accept: 'application/json'
        },
        body: new URLSearchParams({
            client_id: env.GITHUB_CLIENT_ID,
            client_secret: env.GITHUB_CLIENT_SECRET,
            ...params
        })
    });

    if (!response.ok) {
        const text = await response.text();
        logger.error('GitHub token exchange failed', new Error(text), {
            status: response.status
        });
        throw new Error(`GitHub token exchange failed: ${text}`);
    }

    return response.json() as Promise<GitHubTokenResponse>;
};

const fetchGitHubUser = async (accessToken: string): Promise<GitHubUserInfo> => {
    const response = await fetch(`${CONFIG.GITHUB_API_URL}/user`, {
        headers: {
            Authorization: `Bearer ${accessToken}`,
            Accept: 'application/vnd.github+json',
            'User-Agent': 'w7s-auth'
        }
    });

    if (!response.ok) {
        const text = await response.text();
        logger.error('GitHub user fetch failed', new Error(text), {
            status: response.status
        });
        throw new Error(`GitHub user fetch failed: ${text}`);
    }

    return response.json() as Promise<GitHubUserInfo>;
};

const fetchGitHubPrimaryEmail = async (accessToken: string): Promise<string | null> => {
    const response = await fetch(`${CONFIG.GITHUB_API_URL}/user/emails`, {
        headers: {
            Authorization: `Bearer ${accessToken}`,
            Accept: 'application/vnd.github+json',
            'User-Agent': 'w7s-auth'
        }
    });

    if (!response.ok) {
        return null;
    }

    const emails = await response.json() as GitHubEmail[];
    const primaryVerified = emails.find((email) => email.primary && email.verified);
    if (primaryVerified) {
        return primaryVerified.email;
    }

    const verified = emails.find((email) => email.verified);
    return verified?.email ?? null;
};

export async function handleGitHubAuthorize(c: Context<{ Bindings: Environment }>): Promise<Response> {
    try {
        const env = c.env;
        const session = await requireSession(c);
        if (!session) {
            return c.json({ error: 'Not authenticated' }, HTTP_STATUS.UNAUTHORIZED);
        }

        const redirectUri = resolveGitHubRedirectUri(c);
        if (!redirectUri || !isAllowedRedirect(redirectUri)) {
            logger.warn('GitHub authorize blocked invalid redirect_uri', {
                userId: session.sub,
                redirectUri: normalizeRedirectUriForLog(redirectUri)
            });
            return c.json({ error: 'Invalid redirect_uri' }, HTTP_STATUS.BAD_REQUEST);
        }

        const scope = c.req.query('scope') ?? 'repo';
        const state = c.req.query('state');
        const stateId = generateSecureRandomString(32);

        logger.info('GitHub authorize start', {
            userId: session.sub,
            redirectUri: normalizeRedirectUriForLog(redirectUri),
            scope,
            hasStateParam: Boolean(state)
        });

        await storeState(env, stateId, {
            mode: 'connect',
            userId: session.sub,
            redirectUri,
            scope,
            state: state ?? null,
            createdAt: Date.now()
        });
        logger.debug('GitHub authorize state stored', {
            userId: session.sub,
            stateId
        });

        const callbackUrl = `${getBaseUrl(c.req.url)}/github/callback`;
        const githubUrl = new URL(CONFIG.GITHUB_OAUTH_URL);
        githubUrl.searchParams.set('client_id', env.GITHUB_CLIENT_ID ?? '');
        githubUrl.searchParams.set('redirect_uri', callbackUrl);
        githubUrl.searchParams.set('scope', scope);
        githubUrl.searchParams.set('state', stateId);
        githubUrl.searchParams.set('allow_signup', 'true');

        logger.info('GitHub authorize redirecting', {
            userId: session.sub,
            stateId,
            callbackUrl,
            githubAuthorizeUrl: CONFIG.GITHUB_OAUTH_URL
        });

        return c.redirect(githubUrl.toString());
    } catch (error) {
        logger.error('GitHub authorize failed', error);
        return c.json({ error: 'GitHub authorize failed' }, HTTP_STATUS.INTERNAL_ERROR);
    }
}

export async function handleGitHubLogin(c: Context<{ Bindings: Environment }>): Promise<Response> {
    try {
        const env = c.env;
        const redirectUri = resolveGitHubRedirectUri(c);
        if (!redirectUri || !isAllowedRedirect(redirectUri)) {
            logger.warn('GitHub login blocked invalid redirect_uri', {
                redirectUri: normalizeRedirectUriForLog(redirectUri)
            });
            return c.json({ error: 'Invalid redirect_uri' }, HTTP_STATUS.BAD_REQUEST);
        }

        const scope = c.req.query('scope') ?? DEFAULT_GITHUB_LOGIN_SCOPE;
        const state = c.req.query('state');
        const stateId = generateSecureRandomString(32);

        await storeState(env, stateId, {
            mode: 'login',
            redirectUri,
            scope,
            state: state ?? null,
            createdAt: Date.now()
        });

        const callbackUrl = `${getBaseUrl(c.req.url)}/github/callback`;
        const githubUrl = new URL(CONFIG.GITHUB_OAUTH_URL);
        githubUrl.searchParams.set('client_id', env.GITHUB_CLIENT_ID ?? '');
        githubUrl.searchParams.set('redirect_uri', callbackUrl);
        githubUrl.searchParams.set('scope', scope);
        githubUrl.searchParams.set('state', stateId);
        githubUrl.searchParams.set('allow_signup', 'true');

        logger.info('GitHub login redirecting', {
            stateId,
            redirectUri: normalizeRedirectUriForLog(redirectUri),
            scope
        });

        return c.redirect(githubUrl.toString());
    } catch (error) {
        logger.error('GitHub login failed', error);
        return c.json({ error: 'GitHub login failed' }, HTTP_STATUS.INTERNAL_ERROR);
    }
}

export async function handleGitHubCallback(c: Context<{ Bindings: Environment }>): Promise<Response> {
    let code: string | undefined;
    let stateId: string | undefined;
    let state: GitHubStatePayload | null = null;
    try {
        const env = c.env;
        code = c.req.query('code');
        stateId = c.req.query('state');

        if (!code || !stateId) {
            logger.warn('GitHub callback missing parameters', {
                hasCode: Boolean(code),
                hasState: Boolean(stateId)
            });
            return c.json({ error: 'Missing code or state' }, HTTP_STATUS.BAD_REQUEST);
        }

        logger.info('GitHub callback start', {
            hasCode: true,
            hasState: true,
            stateId
        });

        state = await loadState(env, stateId);
        await deleteState(env, stateId);
        if (!state) {
            logger.warn('GitHub callback invalid state', { stateId });
            return c.json({ error: 'Invalid state' }, HTTP_STATUS.BAD_REQUEST);
        }

        const tokenResponse = await fetchGitHubToken(env, {
            code,
            redirect_uri: `${getBaseUrl(c.req.url)}/github/callback`
        });

        const scopes = tokenResponse.scope
            ? tokenResponse.scope.split(',').map((entry) => entry.trim()).filter(Boolean)
            : [];
        const expiry = tokenResponse.expires_in
            ? Date.now() + tokenResponse.expires_in * 1000
            : undefined;

        logger.info('GitHub token exchange success', {
            userId: state.userId ?? `github-pending:${stateId}`,
            stateId,
            scopes,
            hasRefreshToken: Boolean(tokenResponse.refresh_token),
            expiresIn: tokenResponse.expires_in ?? null
        });

        const accessTokenEncrypted = await encryptValue(env, tokenResponse.access_token);
        const refreshTokenEncrypted = tokenResponse.refresh_token
            ? await encryptValue(env, tokenResponse.refresh_token)
            : undefined;

        const userInfo = await fetchGitHubUser(tokenResponse.access_token);
        const githubEmail = userInfo.email ?? await fetchGitHubPrimaryEmail(tokenResponse.access_token);
        const email = githubEmail ?? buildGitHubFallbackEmail(userInfo);
        if (!githubEmail) {
            logger.warn('GitHub account email unavailable, using noreply fallback', {
                stateId,
                githubUserId: String(userInfo.id),
                login: userInfo.login
            });
        }

        const userId = state.mode === 'connect'
            ? state.userId!
            : `github:${userInfo.id}`;
        const displayName = userInfo.name?.trim() || userInfo.login;
        logger.info('GitHub user fetched', {
            userId,
            stateId,
            githubUserId: String(userInfo.id),
            login: userInfo.login
        });

        const tokenRecord: GitHubUserTokens = {
            userId,
            githubUserId: String(userInfo.id),
            login: userInfo.login,
            name: displayName,
            email,
            avatarUrl: userInfo.avatar_url,
            accessToken: accessTokenEncrypted,
            refreshToken: refreshTokenEncrypted,
            tokenExpiry: expiry,
            scopes,
            createdAt: Date.now(),
            updatedAt: Date.now()
        };

        await storeTokens(env, tokenRecord);
        logger.info('GitHub tokens stored', {
            userId,
            stateId,
            githubUserId: tokenRecord.githubUserId
        });

        if (state.mode === 'login') {
            const { token } = await createSessionToken(env, {
                sub: userId,
                email,
                name: displayName
            });
            const authUrl = buildAuthRedirectUrl(c.req.url, token, state.redirectUri, {
                email,
                name: displayName,
                id: userId
            });
            if (state.state) {
                authUrl.searchParams.set('state', state.state);
            }

            logger.info('GitHub callback redirecting via auth login', {
                userId,
                stateId,
                redirectUri: normalizeRedirectUriForLog(state.redirectUri)
            });
            return c.redirect(authUrl.toString());
        }

        const redirectUrl = new URL(state.redirectUri);
        redirectUrl.searchParams.set('github_connected', '1');
        if (state.state) {
            redirectUrl.searchParams.set('state', state.state);
        }

        logger.info('GitHub callback redirecting', {
            userId,
            stateId,
            redirectUri: normalizeRedirectUriForLog(state.redirectUri)
        });
        return c.redirect(redirectUrl.toString());
    } catch (error) {
        logger.error('GitHub callback failed', error, {
            hasCode: Boolean(code),
            hasState: Boolean(stateId),
            stateId,
            redirectUri: state ? normalizeRedirectUriForLog(state.redirectUri) : undefined
        });
        return c.json({ error: 'GitHub callback failed' }, HTTP_STATUS.INTERNAL_ERROR);
    }
}

export async function handleGitHubToken(c: Context<{ Bindings: Environment }>): Promise<Response> {
    try {
        const env = c.env;
        const session = await requireSession(c);
        if (!session) {
            return c.json({ error: 'Not authenticated' }, HTTP_STATUS.UNAUTHORIZED);
        }

        logger.debug('GitHub token request', { userId: session.sub });

        const tokens = await loadTokens(env, session.sub);
        if (!tokens) {
            return c.json({ error: 'GitHub not connected' }, HTTP_STATUS.UNAUTHORIZED);
        }

        let updatedTokens = tokens;
        const now = Date.now();
        if (tokens.tokenExpiry && tokens.tokenExpiry - now < TOKEN_REFRESH_SKEW_MS) {
            if (!tokens.refreshToken) {
                return c.json({ error: 'Re-authentication required' }, HTTP_STATUS.UNAUTHORIZED);
            }
            logger.info('GitHub token refresh starting', { userId: session.sub });
            const refreshToken = await decryptValue(env, tokens.refreshToken);
            const refreshed = await fetchGitHubToken(env, {
                grant_type: 'refresh_token',
                refresh_token: refreshToken
            });

            const newExpiry = refreshed.expires_in
                ? Date.now() + refreshed.expires_in * 1000
                : tokens.tokenExpiry;
            const newAccessTokenEncrypted = await encryptValue(env, refreshed.access_token);
            const newRefreshTokenEncrypted = refreshed.refresh_token
                ? await encryptValue(env, refreshed.refresh_token)
                : tokens.refreshToken;
            const newScopes = refreshed.scope
                ? refreshed.scope.split(',').map((entry) => entry.trim()).filter(Boolean)
                : tokens.scopes;

            updatedTokens = {
                ...tokens,
                accessToken: newAccessTokenEncrypted,
                refreshToken: newRefreshTokenEncrypted,
                tokenExpiry: newExpiry,
                scopes: newScopes,
                updatedAt: Date.now()
            };

            await storeTokens(env, updatedTokens);
            logger.info('GitHub token refresh stored', {
                userId: session.sub,
                hasNewRefreshToken: Boolean(refreshed.refresh_token)
            });
        }

        const accessToken = await decryptValue(env, updatedTokens.accessToken);
        const expiresIn = updatedTokens.tokenExpiry
            ? Math.max(0, Math.floor((updatedTokens.tokenExpiry - now) / 1000))
            : null;

        return c.json({
            access_token: accessToken,
            token_type: 'Bearer',
            expires_in: expiresIn,
            scope: updatedTokens.scopes.join(' '),
            github_user: {
                id: updatedTokens.githubUserId,
                login: updatedTokens.login
            }
        }, HTTP_STATUS.OK);
    } catch (error) {
        if (error instanceof Error && error.message.includes('could not be decrypted')) {
            logger.warn('GitHub token issue requires re-authentication');
            return c.json({ error: 'Re-authentication required' }, HTTP_STATUS.UNAUTHORIZED);
        }
        logger.error('GitHub token issue failed', error);
        return c.json({ error: 'GitHub token issue failed' }, HTTP_STATUS.INTERNAL_ERROR);
    }
}

export async function handleGitHubStatus(c: Context<{ Bindings: Environment }>): Promise<Response> {
    try {
        const env = c.env;
        const session = await requireSession(c);
        if (!session) {
            return c.json({ connected: false }, HTTP_STATUS.UNAUTHORIZED);
        }
        const tokens = await loadTokens(env, session.sub);
        if (!tokens) {
            return c.json({ connected: false }, HTTP_STATUS.OK);
        }
        return c.json({
            connected: true,
            github_user: {
                id: tokens.githubUserId,
                login: tokens.login,
                name: tokens.name ?? session.name,
                avatar_url: tokens.avatarUrl
            },
            scopes: tokens.scopes,
            expires_at: tokens.tokenExpiry ?? null
        }, HTTP_STATUS.OK);
    } catch (error) {
        logger.error('GitHub status failed', error);
        return c.json({ connected: false, error: 'GitHub status failed' }, HTTP_STATUS.INTERNAL_ERROR);
    }
}
