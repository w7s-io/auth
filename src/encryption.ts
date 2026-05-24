/**
 * Encryption utilities for OAuth token storage
 * Uses AES-GCM for authenticated encryption
 */

import { logger } from './logger';

const ENCRYPTION_ALGORITHM = 'AES-GCM';
const KEY_LENGTH = 256; // bits
const IV_LENGTH = 12; // bytes (96 bits for GCM)

/**
 * Derive an encryption key from a secret string
 */
export async function deriveEncryptionKey(secret: string): Promise<CryptoKey> {
    const encoder = new TextEncoder();
    const secretData = encoder.encode(secret);

    // Import the secret as key material
    const keyMaterial = await crypto.subtle.importKey(
        'raw',
        secretData,
        { name: 'PBKDF2' },
        false,
        ['deriveKey']
    );

    // Derive a key using PBKDF2
    return await crypto.subtle.deriveKey(
        {
            name: 'PBKDF2',
            salt: encoder.encode('w7s-auth-token-storage'), // Static salt for deterministic key
            iterations: 100000,
            hash: 'SHA-256'
        },
        keyMaterial,
        { name: ENCRYPTION_ALGORITHM, length: KEY_LENGTH },
        false,
        ['encrypt', 'decrypt']
    );
}

/**
 * Encrypt a token using AES-GCM
 * Returns base64-encoded string containing IV + ciphertext + auth tag
 */
export async function encryptToken(
    token: string,
    key: CryptoKey
): Promise<string> {
    try {
        const encoder = new TextEncoder();
        const data = encoder.encode(token);

        // Generate random IV
        const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));

        // Encrypt the data
        const encrypted = await crypto.subtle.encrypt(
            { name: ENCRYPTION_ALGORITHM, iv },
            key,
            data
        );

        // Combine IV and encrypted data
        const combined = new Uint8Array(iv.length + encrypted.byteLength);
        combined.set(iv, 0);
        combined.set(new Uint8Array(encrypted), iv.length);

        // Convert to base64
        return btoa(String.fromCharCode(...combined));
    } catch (error) {
        logger.error('Token encryption failed', error);
        throw new Error('Failed to encrypt token');
    }
}

/**
 * Decrypt a token using AES-GCM
 * Expects base64-encoded string containing IV + ciphertext + auth tag
 */
export async function decryptToken(
    encryptedToken: string,
    key: CryptoKey
): Promise<string> {
    try {
        // Decode from base64
        const combined = Uint8Array.from(atob(encryptedToken), c => c.charCodeAt(0));

        // Extract IV and encrypted data
        const iv = combined.slice(0, IV_LENGTH);
        const data = combined.slice(IV_LENGTH);

        // Decrypt the data
        const decrypted = await crypto.subtle.decrypt(
            { name: ENCRYPTION_ALGORITHM, iv },
            key,
            data
        );

        // Convert back to string
        return new TextDecoder().decode(decrypted);
    } catch (error) {
        logger.error('Token decryption failed', error);
        throw new Error('Failed to decrypt token');
    }
}

/**
 * Constant-time string comparison to prevent timing attacks
 * Used for comparing secrets
 */
export async function constantTimeCompare(a: string, b: string): Promise<boolean> {
    if (a.length !== b.length) {
        return false;
    }

    const encoder = new TextEncoder();
    const aBytes = encoder.encode(a);
    const bBytes = encoder.encode(b);

    let result = 0;
    for (let i = 0; i < aBytes.length; i++) {
        result |= aBytes[i] ^ bBytes[i];
    }

    return result === 0;
}

/**
 * Generate a secure random string for secrets
 */
export function generateSecureRandomString(length: number = 32): string {
    const array = new Uint8Array(length);
    crypto.getRandomValues(array);
    return Array.from(array, byte => byte.toString(16).padStart(2, '0')).join('');
}

/**
 * Hash a string using SHA-256
 * Useful for creating deterministic IDs from sensitive data
 */
export async function hashString(input: string): Promise<string> {
    const encoder = new TextEncoder();
    const data = encoder.encode(input);
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);
    const hashArray = new Uint8Array(hashBuffer);
    return Array.from(hashArray, byte => byte.toString(16).padStart(2, '0')).join('');
}
