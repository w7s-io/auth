/**
 * OAuth 2.0 Helper Functions
 * Handles OAuth flows, token management, and Google API integration
 */

import type { Environment, GoogleTokenResponse, UserTokens, RegisteredService, AuthorizationCode, ScopeCheckResponse } from './types';
import type { R2Bucket } from './types';
import { logger } from './logger';
import { generateSecureRandomString, constantTimeCompare } from './encryption';
import { encryptToken, decryptToken, deriveEncryptionKey } from './encryption';
import {
    loadUserTokens,
    storeUserTokens,
    loadService,
    storeAuthorizationCode,
    loadAuthorizationCode,
    deleteAuthorizationCode
} from './tokenStorage';

/**
 * Check if user has granted the requested scopes
 */
export async function checkUserScopes(
    bucket: R2Bucket,
    userId: string,
    requestedScopes: string[]
): Promise<ScopeCheckResponse> {
    const tokens = await loadUserTokens(bucket, userId);

    if (!tokens) {
        return {
            hasScopes: false,
            grantedScopes: [],
            missingScopes: requestedScopes
        };
    }

    const grantedScopes = tokens.grantedScopes;
    const missingScopes = requestedScopes.filter(scope => !grantedScopes.includes(scope));

    return {
        hasScopes: missingScopes.length === 0,
        grantedScopes,
        missingScopes
    };
}

/**
 * Generate an authorization code for the OAuth flow
 */
export async function generateAuthorizationCode(
    bucket: R2Bucket,
    userId: string,
    serviceId: string,
    scopes: string[],
    redirectUri: string
): Promise<string> {
    const code = generateSecureRandomString(32);
    const authCode: AuthorizationCode = {
        code,
        userId,
        serviceId,
        scopes,
        redirectUri,
        expiresAt: Date.now() + 600000, // 10 minutes
        createdAt: Date.now()
    };

    await storeAuthorizationCode(bucket, authCode);
    return code;
}

/**
 * Verify service authentication credentials
 */
export async function verifyServiceCredentials(
    bucket: R2Bucket,
    clientId: string,
    clientSecret: string
): Promise<RegisteredService | null> {
    const service = await loadService(bucket, clientId);

    if (!service) {
        logger.warn('Service not found', { clientId });
        return null;
    }

    if (!service.active) {
        logger.warn('Service is inactive', { clientId });
        return null;
    }

    // Constant-time comparison to prevent timing attacks
    const isValid = await constantTimeCompare(service.secretKey, clientSecret);

    if (!isValid) {
        logger.warn('Invalid service credentials', { clientId });
        return null;
    }

    return service;
}

/**
 * Exchange authorization code for Google access token
 */
export async function exchangeAuthorizationCode(
    bucket: R2Bucket,
    code: string,
    clientId: string,
    redirectUri: string
): Promise<AuthorizationCode | null> {
    const authCode = await loadAuthorizationCode(bucket, code);

    if (!authCode) {
        logger.warn('Authorization code not found or expired', { code });
        return null;
    }

    // Verify service ID matches
    if (authCode.serviceId !== clientId) {
        logger.warn('Service ID mismatch', { expected: authCode.serviceId, got: clientId });
        return null;
    }

    // Verify redirect URI matches
    if (authCode.redirectUri !== redirectUri) {
        logger.warn('Redirect URI mismatch', { expected: authCode.redirectUri, got: redirectUri });
        return null;
    }

    // Delete the authorization code (one-time use)
    await deleteAuthorizationCode(bucket, code);

    return authCode;
}

/**
 * Request access token from Google using authorization code
 */
export async function getGoogleAccessTokenFromCode(
    clientId: string,
    clientSecret: string,
    code: string,
    redirectUri: string
): Promise<GoogleTokenResponse | null> {
    try {
        const response = await fetch('https://oauth2.googleapis.com/token', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded'
            },
            body: new URLSearchParams({
                code,
                client_id: clientId,
                client_secret: clientSecret,
                redirect_uri: redirectUri,
                grant_type: 'authorization_code'
            })
        });

        if (!response.ok) {
            const error = await response.text();
            logger.error('Failed to get Google access token', new Error(error));
            return null;
        }

        const data: GoogleTokenResponse = await response.json();
        logger.info('Successfully obtained Google access token');
        return data;
    } catch (error) {
        logger.error('Failed to get Google access token', error);
        return null;
    }
}

/**
 * Refresh Google access token using refresh token
 */
export async function refreshGoogleAccessToken(
    bucket: R2Bucket,
    env: Environment,
    userId: string
): Promise<string | null> {
    try {
        const tokens = await loadUserTokens(bucket, userId);

        if (!tokens || !tokens.googleRefreshToken) {
            logger.warn('No refresh token found for user', { userId });
            return null;
        }

        // Decrypt the refresh token
        const encryptionKey = await deriveEncryptionKey(env.TOKEN_ENCRYPTION_SECRET!);
        const refreshToken = await decryptToken(tokens.googleRefreshToken, encryptionKey);

        // Request new access token from Google
        const response = await fetch('https://oauth2.googleapis.com/token', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded'
            },
            body: new URLSearchParams({
                client_id: env.GOOGLE_CLIENT_ID,
                client_secret: env.GOOGLE_CLIENT_SECRET,
                refresh_token: refreshToken,
                grant_type: 'refresh_token'
            })
        });

        if (!response.ok) {
            const error = await response.text();
            logger.error('Failed to refresh Google access token', new Error(error), { userId });
            return null;
        }

        const data: GoogleTokenResponse = await response.json();

        // Update cached access token
        tokens.googleAccessToken = data.access_token;
        tokens.tokenExpiry = Date.now() + (data.expires_in * 1000);
        tokens.lastRefreshed = Date.now();

        await storeUserTokens(bucket, userId, tokens);

        logger.info('Successfully refreshed Google access token', { userId });
        return data.access_token;
    } catch (error) {
        logger.error('Failed to refresh access token', error, { userId });
        return null;
    }
}

/**
 * Get valid access token for user (refresh if needed)
 */
export async function getValidAccessToken(
    bucket: R2Bucket,
    env: Environment,
    userId: string
): Promise<string | null> {
    const tokens = await loadUserTokens(bucket, userId);

    if (!tokens) {
        return null;
    }

    // Check if cached token is still valid (with 5 minute buffer)
    if (tokens.googleAccessToken && tokens.tokenExpiry) {
        const bufferTime = 5 * 60 * 1000; // 5 minutes
        if (tokens.tokenExpiry > Date.now() + bufferTime) {
            return tokens.googleAccessToken;
        }
    }

    // Token expired or missing, refresh it
    return await refreshGoogleAccessToken(bucket, env, userId);
}

/**
 * Store encrypted user tokens after OAuth flow
 */
export async function storeEncryptedUserTokens(
    bucket: R2Bucket,
    env: Environment,
    userId: string,
    email: string,
    googleTokens: GoogleTokenResponse,
    scopes: string[]
): Promise<void> {
    // Derive encryption key
    const encryptionKey = await deriveEncryptionKey(env.TOKEN_ENCRYPTION_SECRET!);

    // Encrypt the refresh token
    const encryptedRefreshToken = await encryptToken(
        googleTokens.refresh_token!,
        encryptionKey
    );

    const userTokens: UserTokens = {
        userId,
        email,
        googleRefreshToken: encryptedRefreshToken,
        googleAccessToken: googleTokens.access_token,
        tokenExpiry: Date.now() + (googleTokens.expires_in * 1000),
        grantedScopes: scopes,
        consentDate: Date.now(),
        lastRefreshed: Date.now()
    };

    await storeUserTokens(bucket, userId, userTokens);
    logger.info('Stored encrypted user tokens', { userId, scopes });
}

/**
 * Parse space-separated scope string into array
 */
export function parseScopes(scopeString: string): string[] {
    return scopeString
        .split(' ')
        .map(s => s.trim())
        .filter(s => s.length > 0);
}

/**
 * Format scope array as space-separated string
 */
export function formatScopes(scopes: string[]): string {
    return scopes.join(' ');
}

/**
 * Validate redirect URI against service's allowed URLs
 */
export function validateRedirectUri(service: RegisteredService, redirectUri: string): boolean {
    if (!service.callbackUrls || service.callbackUrls.length === 0) {
        return true; // No restrictions
    }

    return service.callbackUrls.some(allowed => {
        // Exact match
        if (allowed === redirectUri) {
            return true;
        }

        // Wildcard matching
        if (allowed.endsWith('/*')) {
            const prefix = allowed.slice(0, -2);
            return redirectUri.startsWith(prefix);
        }

        return false;
    });
}
