/**
 * Key Management utilities for asymmetric JWT signing
 * Uses CloudFlare R2 for persistent key storage
 */

import type { R2Bucket, KeyPair, StoredKeyPair, JWK, JWKS } from './types';
import { logger } from './logger';

const KEY_ALGORITHM = 'RS256'; // RSA with SHA-256
const KEY_SIZE = 2048; // RSA key size in bits
const PRIVATE_KEY_PREFIX = 'private/';
const PUBLIC_KEY_PREFIX = 'public/';
const ACTIVE_KEY_ID = 'active-key-id';
const PUBLIC_KEY_CACHE_TTL = 7 * 24 * 60 * 60 * 1000; // 7 days
const PUBLIC_KEY_NEGATIVE_CACHE_TTL = 60 * 1000; // 1 minute

type CachedPublicKey = {
    key: CryptoKey;
    expiresAt: number;
};

const publicKeyCache = new Map<string, CachedPublicKey>();
const publicKeyInFlight = new Map<string, Promise<CryptoKey | null>>();
const publicKeyNegativeCache = new Map<string, number>();

function clearPublicKeyCaches(kid: string): void {
    publicKeyCache.delete(kid);
    publicKeyInFlight.delete(kid);
    publicKeyNegativeCache.delete(kid);
}

/**
 * Generate a new RSA key pair
 */
export async function generateKeyPair(kid?: string): Promise<KeyPair> {
    const keyId = kid || generateKeyId();

    logger.info('Generating new RSA key pair', { kid: keyId });

    // Generate RSA key pair
    const keyPair = await crypto.subtle.generateKey(
        {
            name: 'RSASSA-PKCS1-v1_5',
            modulusLength: KEY_SIZE,
            publicExponent: new Uint8Array([1, 0, 1]), // 65537
            hash: 'SHA-256'
        },
        true, // extractable
        ['sign', 'verify']
    );

    return {
        kid: keyId,
        publicKey: keyPair.publicKey,
        privateKey: keyPair.privateKey,
        algorithm: KEY_ALGORITHM,
        createdAt: Date.now()
    };
}

/**
 * Generate a unique key ID
 */
function generateKeyId(): string {
    const timestamp = Date.now();
    const random = crypto.getRandomValues(new Uint8Array(8));
    const randomHex = Array.from(random).map(b => b.toString(16).padStart(2, '0')).join('');
    return `key_${timestamp}_${randomHex}`;
}

/**
 * Store a key pair in R2
 */
export async function storeKeyPair(bucket: R2Bucket, keyPair: KeyPair): Promise<void> {
    logger.info('Storing key pair in R2', { kid: keyPair.kid });
    clearPublicKeyCaches(keyPair.kid);

    // Export keys to JWK format
    const publicKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
    const privateKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.privateKey);

    const storedKeyPair: StoredKeyPair = {
        kid: keyPair.kid,
        publicKeyJwk,
        privateKeyJwk,
        algorithm: keyPair.algorithm,
        createdAt: keyPair.createdAt,
        expiresAt: keyPair.expiresAt
    };

    // Store private key
    await bucket.put(
        `${PRIVATE_KEY_PREFIX}${keyPair.kid}.json`,
        JSON.stringify(storedKeyPair)
    );

    // Store public key separately for easy access
    await bucket.put(
        `${PUBLIC_KEY_PREFIX}${keyPair.kid}.json`,
        JSON.stringify({
            kid: keyPair.kid,
            publicKeyJwk,
            algorithm: keyPair.algorithm,
            createdAt: keyPair.createdAt,
            expiresAt: keyPair.expiresAt
        })
    );

    clearPublicKeyCaches(keyPair.kid);
    logger.info('Key pair stored successfully', { kid: keyPair.kid });
}

/**
 * Load a key pair from R2
 */
export async function loadKeyPair(bucket: R2Bucket, kid: string): Promise<KeyPair | null> {
    try {
        const object = await bucket.get(`${PRIVATE_KEY_PREFIX}${kid}.json`);
        if (!object) {
            logger.warn('Key pair not found in R2', { kid });
            return null;
        }

        const storedKeyPair: StoredKeyPair = await object.json();

        // Import keys from JWK format
        const publicKey = await crypto.subtle.importKey(
            'jwk',
            storedKeyPair.publicKeyJwk,
            {
                name: 'RSASSA-PKCS1-v1_5',
                hash: 'SHA-256'
            },
            true,
            ['verify']
        );

        const privateKey = await crypto.subtle.importKey(
            'jwk',
            storedKeyPair.privateKeyJwk,
            {
                name: 'RSASSA-PKCS1-v1_5',
                hash: 'SHA-256'
            },
            true,
            ['sign']
        );

        return {
            kid: storedKeyPair.kid,
            publicKey,
            privateKey,
            algorithm: storedKeyPair.algorithm,
            createdAt: storedKeyPair.createdAt,
            expiresAt: storedKeyPair.expiresAt
        };
    } catch (error) {
        logger.error('Failed to load key pair from R2', error, { kid });
        return null;
    }
}

/**
 * Load a public key from R2
 */
export async function loadPublicKey(bucket: R2Bucket, kid: string): Promise<CryptoKey | null> {
    const now = Date.now();
    const cached = publicKeyCache.get(kid);
    if (cached && cached.expiresAt > now) {
        return cached.key;
    }
    if (cached) {
        publicKeyCache.delete(kid);
    }

    const negativeExpiry = publicKeyNegativeCache.get(kid);
    if (negativeExpiry && negativeExpiry > now) {
        return null;
    }
    if (negativeExpiry) {
        publicKeyNegativeCache.delete(kid);
    }

    const inFlight = publicKeyInFlight.get(kid);
    if (inFlight) {
        return inFlight;
    }

    const loadPromise = (async () => {
        try {
            const object = await bucket.get(`${PUBLIC_KEY_PREFIX}${kid}.json`);
            if (!object) {
                logger.warn('Public key not found in R2', { kid });
                return null;
            }

            const data = await object.json<{ publicKeyJwk: JsonWebKey }>();

            const publicKey = await crypto.subtle.importKey(
                'jwk',
                data.publicKeyJwk,
                {
                    name: 'RSASSA-PKCS1-v1_5',
                    hash: 'SHA-256'
                },
                true,
                ['verify']
            );

            publicKeyCache.set(kid, {
                key: publicKey,
                expiresAt: Date.now() + PUBLIC_KEY_CACHE_TTL
            });

            return publicKey;
        } catch (error) {
            logger.error('Failed to load public key from R2', error, { kid });
            return null;
        } finally {
            publicKeyInFlight.delete(kid);
        }
    })();

    publicKeyInFlight.set(kid, loadPromise);

    try {
        const publicKey = await loadPromise;
        if (!publicKey) {
            publicKeyNegativeCache.set(kid, Date.now() + PUBLIC_KEY_NEGATIVE_CACHE_TTL);
        }
        return publicKey;
    } catch (error) {
        logger.error('Failed to load public key from R2', error, { kid });
        return null;
    }
}

/**
 * Get all public keys as JWKS (JSON Web Key Set)
 */
export async function getJWKS(bucket: R2Bucket): Promise<JWKS> {
    try {
        const listing = await bucket.list({ prefix: PUBLIC_KEY_PREFIX });
        const keys: JWK[] = [];

        for (const object of listing.objects) {
            try {
                const data = await bucket.get(object.key);
                if (!data) continue;

                const keyData = await data.json<{
                    kid: string;
                    publicKeyJwk: JsonWebKey;
                    algorithm: string;
                }>();

                // Convert to JWK format for JWKS endpoint
                const jwk: JWK = {
                    kty: 'RSA',
                    kid: keyData.kid,
                    use: 'sig',
                    alg: keyData.algorithm,
                    n: keyData.publicKeyJwk.n || '',
                    e: keyData.publicKeyJwk.e || ''
                };

                keys.push(jwk);
            } catch (error) {
                logger.error('Failed to process public key', error, { key: object.key });
            }
        }

        return { keys };
    } catch (error) {
        logger.error('Failed to get JWKS', error);
        return { keys: [] };
    }
}

/**
 * Set the active key ID (the key used for signing new JWTs)
 */
export async function setActiveKeyId(bucket: R2Bucket, kid: string): Promise<void> {
    await bucket.put(ACTIVE_KEY_ID, kid);
    logger.info('Active key ID updated', { kid });
}

/**
 * Get the active key ID
 */
export async function getActiveKeyId(bucket: R2Bucket): Promise<string | null> {
    try {
        const object = await bucket.get(ACTIVE_KEY_ID);
        if (!object) return null;
        return await object.text();
    } catch (error) {
        logger.error('Failed to get active key ID', error);
        return null;
    }
}

/**
 * Initialize key system - generate initial key pair if none exists
 */
export async function initializeKeys(bucket: R2Bucket): Promise<KeyPair> {
    logger.info('Initializing key system');

    // Check if we have an active key
    let activeKeyId = await getActiveKeyId(bucket);

    if (activeKeyId) {
        // Try to load the active key
        const keyPair = await loadKeyPair(bucket, activeKeyId);
        if (keyPair) {
            logger.info('Using existing active key', { kid: activeKeyId });
            return keyPair;
        }
        logger.warn('Active key not found, generating new one', { kid: activeKeyId });
    }

    // Generate new key pair
    logger.info('No active key found, generating initial key pair');
    const keyPair = await generateKeyPair();
    await storeKeyPair(bucket, keyPair);
    await setActiveKeyId(bucket, keyPair.kid);

    logger.info('Initial key pair generated and set as active', { kid: keyPair.kid });

    return keyPair;
}

/**
 * Rotate keys - generate a new key pair and set it as active
 */
export async function rotateKeys(bucket: R2Bucket): Promise<KeyPair> {
    logger.info('Rotating keys');

    // Generate new key pair
    const newKeyPair = await generateKeyPair();
    await storeKeyPair(bucket, newKeyPair);
    await setActiveKeyId(bucket, newKeyPair.kid);

    logger.info('Keys rotated successfully', { kid: newKeyPair.kid });

    return newKeyPair;
}

/**
 * List all key IDs
 */
export async function listKeyIds(bucket: R2Bucket): Promise<string[]> {
    try {
        const listing = await bucket.list({ prefix: PRIVATE_KEY_PREFIX });
        return listing.objects.map(obj => {
            const filename = obj.key.replace(PRIVATE_KEY_PREFIX, '');
            return filename.replace('.json', '');
        });
    } catch (error) {
        logger.error('Failed to list key IDs', error);
        return [];
    }
}

/**
 * Delete a key pair (use with caution!)
 */
export async function deleteKeyPair(bucket: R2Bucket, kid: string): Promise<void> {
    logger.warn('Deleting key pair', { kid });

    await bucket.delete(`${PRIVATE_KEY_PREFIX}${kid}.json`);
    await bucket.delete(`${PUBLIC_KEY_PREFIX}${kid}.json`);
    clearPublicKeyCaches(kid);

    logger.info('Key pair deleted', { kid });
}
