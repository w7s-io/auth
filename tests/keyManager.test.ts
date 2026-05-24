import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import type { R2Bucket, KeyPair } from '../src/types';
import {
  generateKeyPair,
  storeKeyPair,
  loadKeyPair,
  loadPublicKey,
  getJWKS,
  setActiveKeyId,
  getActiveKeyId,
  initializeKeys,
  rotateKeys,
  listKeyIds,
  deleteKeyPair
} from '../src/keyManager';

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
      return;
    }

    if (value instanceof ArrayBuffer) {
      this.storage.set(key, new TextDecoder().decode(value));
      return;
    }

    throw new Error('ReadableStream not supported in mock');
  }

  async delete(key: string) {
    this.storage.delete(key);
  }

  async list(options?: { prefix?: string; limit?: number }) {
    const keys = Array.from(this.storage.keys());
    const filtered = options?.prefix
      ? keys.filter(k => k.startsWith(options.prefix!))
      : keys;

    const limited = options?.limit ? filtered.slice(0, options.limit) : filtered;
    const objects = await Promise.all(
      limited.map(async key => {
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
}

describe('Key Manager', () => {
  let mockBucket: MockR2Bucket;
  let testKeyPair: KeyPair;
  let testKeyPair2: KeyPair;

  beforeAll(async () => {
    testKeyPair = await generateKeyPair('test_key_1');
    testKeyPair2 = await generateKeyPair('test_key_2');
  });

  beforeEach(() => {
    mockBucket = new MockR2Bucket();
  });

  describe('generateKeyPair', () => {
    it('should generate a valid RSA key pair', async () => {
      const keyPair = await generateKeyPair();

      expect(keyPair).toBeDefined();
      expect(keyPair.kid).toBeDefined();
      expect(keyPair.kid).toMatch(/^key_\d+_[a-f0-9]{16}$/);
      expect(keyPair.publicKey).toBeDefined();
      expect(keyPair.privateKey).toBeDefined();
      expect(keyPair.algorithm).toBe('RS256');
      expect(keyPair.createdAt).toBeGreaterThan(0);
    });

    it('should use provided kid if specified', async () => {
      const customKid = 'my_custom_key_id';
      const keyPair = await generateKeyPair(customKid);

      expect(keyPair.kid).toBe(customKid);
    });

    it('should generate keys that can sign and verify', async () => {
      const keyPair = await generateKeyPair();

      // Test signing
      const encoder = new TextEncoder();
      const data = encoder.encode('test data');

      const signature = await crypto.subtle.sign(
        { name: 'RSASSA-PKCS1-v1_5' },
        keyPair.privateKey,
        data
      );

      expect(signature).toBeDefined();
      expect(signature.byteLength).toBeGreaterThan(0);

      // Test verification
      const isValid = await crypto.subtle.verify(
        { name: 'RSASSA-PKCS1-v1_5' },
        keyPair.publicKey,
        signature,
        data
      );

      expect(isValid).toBe(true);
    });

    it('should generate unique key IDs', async () => {
      const keyPair1 = await generateKeyPair();
      const keyPair2 = await generateKeyPair();

      expect(keyPair1.kid).not.toBe(keyPair2.kid);
    });
  });

  describe('key storage', () => {
    it('should store and load a key pair', async () => {
      await storeKeyPair(mockBucket, testKeyPair);

      const loaded = await loadKeyPair(mockBucket, testKeyPair.kid);

      expect(loaded).not.toBeNull();
      expect(loaded?.kid).toBe(testKeyPair.kid);
      expect(loaded?.algorithm).toBe('RS256');

      const encoder = new TextEncoder();
      const data = encoder.encode('key storage test');
      const signature = await crypto.subtle.sign(
        { name: 'RSASSA-PKCS1-v1_5' },
        loaded!.privateKey,
        data
      );
      const isValid = await crypto.subtle.verify(
        { name: 'RSASSA-PKCS1-v1_5' },
        loaded!.publicKey,
        signature,
        data
      );

      expect(isValid).toBe(true);
    });

    it('should load a public key for verification', async () => {
      await storeKeyPair(mockBucket, testKeyPair);

      const publicKey = await loadPublicKey(mockBucket, testKeyPair.kid);

      expect(publicKey).not.toBeNull();

      const encoder = new TextEncoder();
      const data = encoder.encode('public key test');
      const signature = await crypto.subtle.sign(
        { name: 'RSASSA-PKCS1-v1_5' },
        testKeyPair.privateKey,
        data
      );
      const isValid = await crypto.subtle.verify(
        { name: 'RSASSA-PKCS1-v1_5' },
        publicKey!,
        signature,
        data
      );

      expect(isValid).toBe(true);
    });

    it('should return JWKS with stored public keys', async () => {
      await storeKeyPair(mockBucket, testKeyPair);
      await storeKeyPair(mockBucket, testKeyPair2);

      const jwks = await getJWKS(mockBucket);
      const kids = jwks.keys.map(key => key.kid);

      expect(jwks.keys).toHaveLength(2);
      expect(kids).toEqual(expect.arrayContaining([testKeyPair.kid, testKeyPair2.kid]));
      for (const key of jwks.keys) {
        expect(key.kty).toBe('RSA');
        expect(key.use).toBe('sig');
        expect(key.alg).toBe('RS256');
        expect(key.n).toBeTruthy();
        expect(key.e).toBeTruthy();
      }
    });

    it('should list key IDs and delete key pairs', async () => {
      await storeKeyPair(mockBucket, testKeyPair);
      await storeKeyPair(mockBucket, testKeyPair2);

      const keyIds = await listKeyIds(mockBucket);
      expect(keyIds).toEqual(expect.arrayContaining([testKeyPair.kid, testKeyPair2.kid]));

      await deleteKeyPair(mockBucket, testKeyPair.kid);

      const remaining = await listKeyIds(mockBucket);
      expect(remaining).toEqual(expect.arrayContaining([testKeyPair2.kid]));
      expect(remaining).not.toEqual(expect.arrayContaining([testKeyPair.kid]));
      expect(await loadKeyPair(mockBucket, testKeyPair.kid)).toBeNull();
      expect(await loadPublicKey(mockBucket, testKeyPair.kid)).toBeNull();
    });
  });

  describe('active key management', () => {
    it('should set and get the active key ID', async () => {
      await setActiveKeyId(mockBucket, testKeyPair.kid);

      const activeKeyId = await getActiveKeyId(mockBucket);
      expect(activeKeyId).toBe(testKeyPair.kid);
    });

    it('should initialize keys when no active key exists', async () => {
      const keyPair = await initializeKeys(mockBucket);

      const activeKeyId = await getActiveKeyId(mockBucket);
      const storedKeyIds = await listKeyIds(mockBucket);

      expect(keyPair.kid).toBeDefined();
      expect(activeKeyId).toBe(keyPair.kid);
      expect(storedKeyIds).toEqual([keyPair.kid]);
    });

    it('should reuse an existing active key if present', async () => {
      await storeKeyPair(mockBucket, testKeyPair);
      await setActiveKeyId(mockBucket, testKeyPair.kid);

      const keyPair = await initializeKeys(mockBucket);

      expect(keyPair.kid).toBe(testKeyPair.kid);
    });
  });

  describe('key rotation', () => {
    it('should rotate keys and update active key ID', async () => {
      await storeKeyPair(mockBucket, testKeyPair);
      await setActiveKeyId(mockBucket, testKeyPair.kid);

      const rotated = await rotateKeys(mockBucket);

      const activeKeyId = await getActiveKeyId(mockBucket);
      const keyIds = await listKeyIds(mockBucket);

      expect(rotated.kid).not.toBe(testKeyPair.kid);
      expect(activeKeyId).toBe(rotated.kid);
      expect(keyIds.length).toBe(2);
      expect(await loadKeyPair(mockBucket, rotated.kid)).not.toBeNull();
    });
  });
});
