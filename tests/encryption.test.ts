/**
 * Tests for encryption utilities
 */

import { describe, it, expect, beforeAll } from 'vitest';
import {
    deriveEncryptionKey,
    encryptToken,
    decryptToken,
    constantTimeCompare,
    generateSecureRandomString,
    hashString
} from '../src/encryption';

describe('Encryption Utilities', () => {
    let encryptionKey: CryptoKey;
    const testSecret = 'test-encryption-secret-12345';

    beforeAll(async () => {
        encryptionKey = await deriveEncryptionKey(testSecret);
    });

    describe('deriveEncryptionKey', () => {
        it('should derive a valid encryption key from a secret', async () => {
            const key = await deriveEncryptionKey(testSecret);

            expect(key).toBeDefined();
            expect(key.type).toBe('secret');
            expect(key.algorithm).toMatchObject({
                name: 'AES-GCM',
                length: 256
            });
        });

        it('should derive the same key for the same secret (deterministic)', async () => {
            const key1 = await deriveEncryptionKey(testSecret);
            const key2 = await deriveEncryptionKey(testSecret);

            // Test that data encrypted with key1 can be decrypted with key2
            const testData = 'test token data';
            const encrypted = await encryptToken(testData, key1);
            const decrypted = await decryptToken(encrypted, key2);

            expect(decrypted).toBe(testData);
        });

        it('should derive different keys for different secrets', async () => {
            const key1 = await deriveEncryptionKey('secret1');
            const key2 = await deriveEncryptionKey('secret2');

            // Test that data encrypted with key1 cannot be decrypted with key2
            const testData = 'test token data';
            const encrypted = await encryptToken(testData, key1);

            // Attempting to decrypt with wrong key should throw
            await expect(decryptToken(encrypted, key2)).rejects.toThrow();
        });
    });

    describe('encryptToken and decryptToken', () => {
        it('should encrypt and decrypt a token successfully', async () => {
            const originalToken = 'ya29.test_access_token_12345';

            const encrypted = await encryptToken(originalToken, encryptionKey);
            const decrypted = await decryptToken(encrypted, encryptionKey);

            expect(decrypted).toBe(originalToken);
        });

        it('should produce different ciphertext for the same plaintext (random IV)', async () => {
            const token = 'test_token';

            const encrypted1 = await encryptToken(token, encryptionKey);
            const encrypted2 = await encryptToken(token, encryptionKey);

            // Different IVs mean different ciphertext
            expect(encrypted1).not.toBe(encrypted2);

            // But both should decrypt to the same value
            const decrypted1 = await decryptToken(encrypted1, encryptionKey);
            const decrypted2 = await decryptToken(encrypted2, encryptionKey);

            expect(decrypted1).toBe(token);
            expect(decrypted2).toBe(token);
        });

        it('should fail to decrypt with wrong key', async () => {
            const token = 'test_token';
            const encrypted = await encryptToken(token, encryptionKey);

            // Derive a different key
            const wrongKey = await deriveEncryptionKey('different-secret');

            await expect(decryptToken(encrypted, wrongKey)).rejects.toThrow();
        });

        it('should handle long tokens', async () => {
            const longToken = 'a'.repeat(1000);

            const encrypted = await encryptToken(longToken, encryptionKey);
            const decrypted = await decryptToken(encrypted, encryptionKey);

            expect(decrypted).toBe(longToken);
        });

        it('should handle special characters', async () => {
            const specialToken = 'token-with-special-chars!@#$%^&*()[]{}';

            const encrypted = await encryptToken(specialToken, encryptionKey);
            const decrypted = await decryptToken(encrypted, encryptionKey);

            expect(decrypted).toBe(specialToken);
        });
    });

    describe('constantTimeCompare', () => {
        it('should return true for identical strings', async () => {
            const result = await constantTimeCompare('secret123', 'secret123');
            expect(result).toBe(true);
        });

        it('should return false for different strings', async () => {
            const result = await constantTimeCompare('secret123', 'secret456');
            expect(result).toBe(false);
        });

        it('should return false for strings of different lengths', async () => {
            const result = await constantTimeCompare('short', 'much longer string');
            expect(result).toBe(false);
        });

        it('should be case-sensitive', async () => {
            const result = await constantTimeCompare('Secret', 'secret');
            expect(result).toBe(false);
        });
    });

    describe('generateSecureRandomString', () => {
        it('should generate a string of the specified length', () => {
            const str = generateSecureRandomString(16);

            // 16 bytes = 32 hex characters
            expect(str).toHaveLength(32);
        });

        it('should generate different strings on each call', () => {
            const str1 = generateSecureRandomString();
            const str2 = generateSecureRandomString();

            expect(str1).not.toBe(str2);
        });

        it('should only contain hexadecimal characters', () => {
            const str = generateSecureRandomString();

            expect(str).toMatch(/^[0-9a-f]+$/);
        });

        it('should default to 32 bytes (64 hex chars)', () => {
            const str = generateSecureRandomString();

            expect(str).toHaveLength(64);
        });
    });

    describe('hashString', () => {
        it('should hash a string to SHA-256', async () => {
            const hash = await hashString('test string');

            // SHA-256 produces 32 bytes = 64 hex characters
            expect(hash).toHaveLength(64);
            expect(hash).toMatch(/^[0-9a-f]+$/);
        });

        it('should produce the same hash for the same input', async () => {
            const hash1 = await hashString('test');
            const hash2 = await hashString('test');

            expect(hash1).toBe(hash2);
        });

        it('should produce different hashes for different inputs', async () => {
            const hash1 = await hashString('input1');
            const hash2 = await hashString('input2');

            expect(hash1).not.toBe(hash2);
        });

        it('should be case-sensitive', async () => {
            const hash1 = await hashString('Test');
            const hash2 = await hashString('test');

            expect(hash1).not.toBe(hash2);
        });
    });
});
