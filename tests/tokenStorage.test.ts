/**
 * Tests for OAuth token storage
 */

import { describe, it, expect, beforeEach } from 'vitest';
import type { R2Bucket } from '../src/types';
import type { UserTokens, RegisteredService, UserConsent } from '../src/types';
import {
    storeUserTokens,
    loadUserTokens,
    deleteUserTokens,
    updateUserTokens,
    storeService,
    loadService,
    listServices,
    deleteService,
    storeUserConsent,
    loadUserConsent,
    listUserConsents,
    deleteUserConsent,
    hasUserGrantedScopes
} from '../src/tokenStorage';

/**
 * Mock R2 Bucket implementation for testing
 */
class MockR2Bucket implements R2Bucket {
    private storage = new Map<string, string>();

    async get(key: string) {
        const value = this.storage.get(key);
        if (!value) {
            return null;
        }

        return {
            key,
            version: '1',
            size: value.length,
            etag: 'mock-etag',
            httpEtag: 'mock-http-etag',
            checksums: {},
            uploaded: new Date(),
            writeHttpMetadata: () => {},
            arrayBuffer: async () => new TextEncoder().encode(value).buffer,
            text: async () => value,
            json: async () => JSON.parse(value)
        };
    }

    async put(key: string, value: ArrayBuffer | string | ReadableStream) {
        if (typeof value === 'string') {
            this.storage.set(key, value);
        } else if (value instanceof ArrayBuffer) {
            this.storage.set(key, new TextDecoder().decode(value));
        } else {
            throw new Error('ReadableStream not supported in mock');
        }
    }

    async delete(key: string) {
        this.storage.delete(key);
    }

    async list(options?: { prefix?: string; limit?: number }) {
        const keys = Array.from(this.storage.keys());
        const filtered = options?.prefix
            ? keys.filter(k => k.startsWith(options.prefix!))
            : keys;

        const objects = await Promise.all(
            filtered.map(async key => {
                const obj = await this.get(key);
                return obj!;
            })
        );

        return {
            objects,
            truncated: false,
            delimitedPrefixes: []
        };
    }

    clear() {
        this.storage.clear();
    }
}

describe('Token Storage', () => {
    let mockBucket: MockR2Bucket;

    beforeEach(() => {
        mockBucket = new MockR2Bucket();
    });

    describe('User Tokens', () => {
        const testTokens: UserTokens = {
            userId: 'user_123',
            email: 'test@example.com',
            googleRefreshToken: 'encrypted_refresh_token',
            googleAccessToken: 'access_token_123',
            tokenExpiry: Date.now() + 3600000,
            grantedScopes: ['drive.readonly', 'spreadsheets'],
            consentDate: Date.now(),
            lastRefreshed: Date.now(),
            metadata: {
                ipAddress: '192.168.1.1',
                userAgent: 'Mozilla/5.0'
            }
        };

        it('should store user tokens', async () => {
            await storeUserTokens(mockBucket, testTokens.userId, testTokens);

            const stored = await loadUserTokens(mockBucket, testTokens.userId);
            expect(stored).toEqual(testTokens);
        });

        it('should return null for non-existent user', async () => {
            const tokens = await loadUserTokens(mockBucket, 'non_existent_user');
            expect(tokens).toBeNull();
        });

        it('should delete user tokens', async () => {
            await storeUserTokens(mockBucket, testTokens.userId, testTokens);
            await deleteUserTokens(mockBucket, testTokens.userId);

            const tokens = await loadUserTokens(mockBucket, testTokens.userId);
            expect(tokens).toBeNull();
        });

        it('should update user tokens', async () => {
            await storeUserTokens(mockBucket, testTokens.userId, testTokens);

            const updates = {
                googleAccessToken: 'new_access_token',
                tokenExpiry: Date.now() + 7200000
            };

            await updateUserTokens(mockBucket, testTokens.userId, updates);

            const updated = await loadUserTokens(mockBucket, testTokens.userId);
            expect(updated?.googleAccessToken).toBe('new_access_token');
            expect(updated?.tokenExpiry).toBe(updates.tokenExpiry);
            expect(updated?.email).toBe(testTokens.email); // Unchanged fields preserved
        });

        it('should throw error when updating non-existent user', async () => {
            await expect(
                updateUserTokens(mockBucket, 'non_existent', { googleAccessToken: 'token' })
            ).rejects.toThrow('User tokens not found');
        });
    });

    describe('Services', () => {
        const testService: RegisteredService = {
            serviceId: 'analytics-service',
            serviceName: 'Analytics Dashboard',
            allowedScopes: ['drive.readonly', 'spreadsheets.readonly'],
            secretKey: 'service_secret_key_123',
            callbackUrls: ['https://analytics.example.com/callback'],
            active: true,
            createdAt: Date.now()
        };

        it('should store and load a service', async () => {
            await storeService(mockBucket, testService);

            const loaded = await loadService(mockBucket, testService.serviceId);
            expect(loaded).toEqual(testService);
        });

        it('should return null for non-existent service', async () => {
            const service = await loadService(mockBucket, 'non_existent_service');
            expect(service).toBeNull();
        });

        it('should list all services', async () => {
            const service1: RegisteredService = {
                ...testService,
                serviceId: 'service1'
            };
            const service2: RegisteredService = {
                ...testService,
                serviceId: 'service2'
            };

            await storeService(mockBucket, service1);
            await storeService(mockBucket, service2);

            const services = await listServices(mockBucket);
            expect(services).toHaveLength(2);
            expect(services.map(s => s.serviceId)).toContain('service1');
            expect(services.map(s => s.serviceId)).toContain('service2');
        });

        it('should delete a service', async () => {
            await storeService(mockBucket, testService);
            await deleteService(mockBucket, testService.serviceId);

            const service = await loadService(mockBucket, testService.serviceId);
            expect(service).toBeNull();
        });
    });

    describe('User Consent', () => {
        const testConsent: UserConsent = {
            userId: 'user_123',
            serviceId: 'analytics-service',
            grantedScopes: ['drive.readonly', 'spreadsheets'],
            consentDate: Date.now(),
            expiresAt: Date.now() + 86400000 // 24 hours
        };

        it('should store and load user consent', async () => {
            await storeUserConsent(mockBucket, testConsent);

            const loaded = await loadUserConsent(
                mockBucket,
                testConsent.userId,
                testConsent.serviceId
            );
            expect(loaded).toEqual(testConsent);
        });

        it('should return null for non-existent consent', async () => {
            const consent = await loadUserConsent(mockBucket, 'user_999', 'service_999');
            expect(consent).toBeNull();
        });

        it('should list all consents for a user', async () => {
            const consent1: UserConsent = {
                ...testConsent,
                serviceId: 'service1'
            };
            const consent2: UserConsent = {
                ...testConsent,
                serviceId: 'service2'
            };

            await storeUserConsent(mockBucket, consent1);
            await storeUserConsent(mockBucket, consent2);

            const consents = await listUserConsents(mockBucket, testConsent.userId);
            expect(consents).toHaveLength(2);
            expect(consents.map(c => c.serviceId)).toContain('service1');
            expect(consents.map(c => c.serviceId)).toContain('service2');
        });

        it('should delete user consent', async () => {
            await storeUserConsent(mockBucket, testConsent);
            await deleteUserConsent(mockBucket, testConsent.userId, testConsent.serviceId);

            const consent = await loadUserConsent(
                mockBucket,
                testConsent.userId,
                testConsent.serviceId
            );
            expect(consent).toBeNull();
        });

        it('should not list consents from different users', async () => {
            const consent1: UserConsent = {
                ...testConsent,
                userId: 'user_1'
            };
            const consent2: UserConsent = {
                ...testConsent,
                userId: 'user_2'
            };

            await storeUserConsent(mockBucket, consent1);
            await storeUserConsent(mockBucket, consent2);

            const consents = await listUserConsents(mockBucket, 'user_1');
            expect(consents).toHaveLength(1);
            expect(consents[0].userId).toBe('user_1');
        });
    });

    describe('Scope Validation', () => {
        const testTokens: UserTokens = {
            userId: 'user_123',
            email: 'test@example.com',
            googleRefreshToken: 'refresh_token',
            grantedScopes: ['drive.readonly', 'spreadsheets', 'gmail.send'],
            consentDate: Date.now(),
            lastRefreshed: Date.now()
        };

        beforeEach(async () => {
            await storeUserTokens(mockBucket, testTokens.userId, testTokens);
        });

        it('should return true when user has all requested scopes', async () => {
            const hasScopes = await hasUserGrantedScopes(
                mockBucket,
                testTokens.userId,
                ['drive.readonly', 'spreadsheets']
            );
            expect(hasScopes).toBe(true);
        });

        it('should return true when requesting single scope', async () => {
            const hasScopes = await hasUserGrantedScopes(
                mockBucket,
                testTokens.userId,
                ['drive.readonly']
            );
            expect(hasScopes).toBe(true);
        });

        it('should return false when user lacks some scopes', async () => {
            const hasScopes = await hasUserGrantedScopes(
                mockBucket,
                testTokens.userId,
                ['drive.readonly', 'calendar'] // calendar not granted
            );
            expect(hasScopes).toBe(false);
        });

        it('should return false for non-existent user', async () => {
            const hasScopes = await hasUserGrantedScopes(
                mockBucket,
                'non_existent_user',
                ['drive.readonly']
            );
            expect(hasScopes).toBe(false);
        });

        it('should return true when requesting no scopes', async () => {
            const hasScopes = await hasUserGrantedScopes(
                mockBucket,
                testTokens.userId,
                []
            );
            expect(hasScopes).toBe(true);
        });
    });
});
