/**
 * OAuth Token Storage
 * Handles storing and retrieving encrypted OAuth tokens from R2
 */

import type { R2Bucket } from './types';
import type { UserTokens, RegisteredService, UserConsent, AuthorizationCode } from './types';
import { logger } from './logger';

// Storage key prefixes
const TOKEN_PREFIX = 'tokens/';
const SERVICE_PREFIX = 'services/';
const CONSENT_PREFIX = 'consents/';
const AUTH_CODE_PREFIX = 'authcodes/';

/**
 * Store user OAuth tokens in R2
 */
export async function storeUserTokens(
    bucket: R2Bucket,
    userId: string,
    tokens: UserTokens
): Promise<void> {
    try {
        const key = `${TOKEN_PREFIX}${userId}`;
        const data = JSON.stringify(tokens);

        await bucket.put(key, data, {
            httpMetadata: {
                contentType: 'application/json'
            }
        });

        logger.info('Stored user tokens', { userId, scopes: tokens.grantedScopes });
    } catch (error) {
        logger.error('Failed to store user tokens', error, { userId });
        throw new Error('Failed to store tokens');
    }
}

/**
 * Load user OAuth tokens from R2
 */
export async function loadUserTokens(
    bucket: R2Bucket,
    userId: string
): Promise<UserTokens | null> {
    try {
        const key = `${TOKEN_PREFIX}${userId}`;
        const object = await bucket.get(key);

        if (!object) {
            logger.info('No tokens found for user', { userId });
            return null;
        }

        const data = await object.text();
        const tokens: UserTokens = JSON.parse(data);

        logger.info('Loaded user tokens', { userId, scopes: tokens.grantedScopes });
        return tokens;
    } catch (error) {
        logger.error('Failed to load user tokens', error, { userId });
        return null;
    }
}

/**
 * Delete user OAuth tokens from R2
 */
export async function deleteUserTokens(
    bucket: R2Bucket,
    userId: string
): Promise<void> {
    try {
        const key = `${TOKEN_PREFIX}${userId}`;
        await bucket.delete(key);

        logger.info('Deleted user tokens', { userId });
    } catch (error) {
        logger.error('Failed to delete user tokens', error, { userId });
        throw new Error('Failed to delete tokens');
    }
}

/**
 * Update specific fields in user tokens
 */
export async function updateUserTokens(
    bucket: R2Bucket,
    userId: string,
    updates: Partial<UserTokens>
): Promise<void> {
    const existing = await loadUserTokens(bucket, userId);

    if (!existing) {
        throw new Error('User tokens not found');
    }

    const updated: UserTokens = {
        ...existing,
        ...updates
    };

    await storeUserTokens(bucket, userId, updated);
}

/**
 * Store a registered service
 */
export async function storeService(
    bucket: R2Bucket,
    service: RegisteredService
): Promise<void> {
    try {
        const key = `${SERVICE_PREFIX}${service.serviceId}`;
        const data = JSON.stringify(service);

        await bucket.put(key, data, {
            httpMetadata: {
                contentType: 'application/json'
            }
        });

        logger.info('Stored service', { serviceId: service.serviceId });
    } catch (error) {
        logger.error('Failed to store service', error, { serviceId: service.serviceId });
        throw new Error('Failed to store service');
    }
}

/**
 * Load a registered service
 */
export async function loadService(
    bucket: R2Bucket,
    serviceId: string
): Promise<RegisteredService | null> {
    try {
        const key = `${SERVICE_PREFIX}${serviceId}`;
        const object = await bucket.get(key);

        if (!object) {
            logger.info('Service not found', { serviceId });
            return null;
        }

        const data = await object.text();
        const service: RegisteredService = JSON.parse(data);

        return service;
    } catch (error) {
        logger.error('Failed to load service', error, { serviceId });
        return null;
    }
}

/**
 * List all registered services
 */
export async function listServices(bucket: R2Bucket): Promise<RegisteredService[]> {
    try {
        const listing = await bucket.list({ prefix: SERVICE_PREFIX });
        const services: RegisteredService[] = [];

        for (const item of listing.objects) {
            const object = await bucket.get(item.key);
            if (object) {
                const data = await object.text();
                services.push(JSON.parse(data));
            }
        }

        return services;
    } catch (error) {
        logger.error('Failed to list services', error);
        return [];
    }
}

/**
 * Delete a registered service
 */
export async function deleteService(
    bucket: R2Bucket,
    serviceId: string
): Promise<void> {
    try {
        const key = `${SERVICE_PREFIX}${serviceId}`;
        await bucket.delete(key);

        logger.info('Deleted service', { serviceId });
    } catch (error) {
        logger.error('Failed to delete service', error, { serviceId });
        throw new Error('Failed to delete service');
    }
}

/**
 * Store user consent for a service
 */
export async function storeUserConsent(
    bucket: R2Bucket,
    consent: UserConsent
): Promise<void> {
    try {
        const key = `${CONSENT_PREFIX}${consent.userId}/${consent.serviceId}`;
        const data = JSON.stringify(consent);

        await bucket.put(key, data, {
            httpMetadata: {
                contentType: 'application/json'
            }
        });

        logger.info('Stored user consent', {
            userId: consent.userId,
            serviceId: consent.serviceId,
            scopes: consent.grantedScopes
        });
    } catch (error) {
        logger.error('Failed to store consent', error);
        throw new Error('Failed to store consent');
    }
}

/**
 * Load user consent for a service
 */
export async function loadUserConsent(
    bucket: R2Bucket,
    userId: string,
    serviceId: string
): Promise<UserConsent | null> {
    try {
        const key = `${CONSENT_PREFIX}${userId}/${serviceId}`;
        const object = await bucket.get(key);

        if (!object) {
            return null;
        }

        const data = await object.text();
        return JSON.parse(data);
    } catch (error) {
        logger.error('Failed to load consent', error);
        return null;
    }
}

/**
 * List all consents for a user
 */
export async function listUserConsents(
    bucket: R2Bucket,
    userId: string
): Promise<UserConsent[]> {
    try {
        const prefix = `${CONSENT_PREFIX}${userId}/`;
        const listing = await bucket.list({ prefix });
        const consents: UserConsent[] = [];

        for (const item of listing.objects) {
            const object = await bucket.get(item.key);
            if (object) {
                const data = await object.text();
                consents.push(JSON.parse(data));
            }
        }

        return consents;
    } catch (error) {
        logger.error('Failed to list user consents', error);
        return [];
    }
}

/**
 * Delete user consent for a service (revoke)
 */
export async function deleteUserConsent(
    bucket: R2Bucket,
    userId: string,
    serviceId: string
): Promise<void> {
    try {
        const key = `${CONSENT_PREFIX}${userId}/${serviceId}`;
        await bucket.delete(key);

        logger.info('Deleted user consent', { userId, serviceId });
    } catch (error) {
        logger.error('Failed to delete consent', error);
        throw new Error('Failed to delete consent');
    }
}

/**
 * Check if user has granted specific scopes
 */
export async function hasUserGrantedScopes(
    bucket: R2Bucket,
    userId: string,
    requestedScopes: string[]
): Promise<boolean> {
    const tokens = await loadUserTokens(bucket, userId);

    if (!tokens) {
        return false;
    }

    // Check if all requested scopes are in granted scopes
    return requestedScopes.every(scope =>
        tokens.grantedScopes.includes(scope)
    );
}

/**
 * Store an authorization code
 */
export async function storeAuthorizationCode(
    bucket: R2Bucket,
    authCode: AuthorizationCode
): Promise<void> {
    try {
        const key = `${AUTH_CODE_PREFIX}${authCode.code}`;
        const data = JSON.stringify(authCode);

        await bucket.put(key, data, {
            httpMetadata: {
                contentType: 'application/json'
            }
        });

        logger.info('Stored authorization code', {
            code: authCode.code,
            userId: authCode.userId,
            serviceId: authCode.serviceId,
            expiresAt: authCode.expiresAt
        });
    } catch (error) {
        logger.error('Failed to store authorization code', error);
        throw new Error('Failed to store authorization code');
    }
}

/**
 * Load an authorization code
 */
export async function loadAuthorizationCode(
    bucket: R2Bucket,
    code: string
): Promise<AuthorizationCode | null> {
    try {
        const key = `${AUTH_CODE_PREFIX}${code}`;
        const object = await bucket.get(key);

        if (!object) {
            logger.info('Authorization code not found', { code });
            return null;
        }

        const data = await object.text();
        const authCode: AuthorizationCode = JSON.parse(data);

        // Check if code has expired
        if (authCode.expiresAt < Date.now()) {
            logger.info('Authorization code expired', { code, expiresAt: authCode.expiresAt });
            await deleteAuthorizationCode(bucket, code);
            return null;
        }

        return authCode;
    } catch (error) {
        logger.error('Failed to load authorization code', error, { code });
        return null;
    }
}

/**
 * Delete an authorization code (after use or expiration)
 */
export async function deleteAuthorizationCode(
    bucket: R2Bucket,
    code: string
): Promise<void> {
    try {
        const key = `${AUTH_CODE_PREFIX}${code}`;
        await bucket.delete(key);

        logger.info('Deleted authorization code', { code });
    } catch (error) {
        logger.error('Failed to delete authorization code', error, { code });
        throw new Error('Failed to delete authorization code');
    }
}
