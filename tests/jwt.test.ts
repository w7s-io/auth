import { describe, it, expect, beforeAll } from 'vitest';
import { createJWT, verifyJWT, verifyJWTHS256, extractKid } from '../src/jwt';

describe('JWT Functions', () => {
  let testKeyPair: CryptoKeyPair;
  let testKid: string;

  beforeAll(async () => {
    // Generate a test RSA key pair
    testKeyPair = await crypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256'
      },
      true,
      ['sign', 'verify']
    );
    testKid = 'test_key_123';
  });

  describe('createJWT', () => {
    it('should create a valid JWT token with RS256', async () => {
      const payload = {
        sub: '123',
        email: 'test@example.com',
        name: 'Test User',
        domain: 'example.com',
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
        iss: 'https://auth.example.com'
      };

      const token = await createJWT(payload, testKeyPair.privateKey, testKid);

      expect(token).toBeDefined();
      expect(typeof token).toBe('string');
      expect(token.split('.')).toHaveLength(3);
    });

    it('should include kid in JWT header', async () => {
      const payload = {
        sub: '123',
        email: 'test@example.com',
        name: 'Test User',
        domain: 'example.com',
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
        iss: 'https://auth.example.com'
      };

      const token = await createJWT(payload, testKeyPair.privateKey, testKid);
      const kid = extractKid(token);

      expect(kid).toBe(testKid);
    });
  });

  describe('verifyJWT', () => {
    it('should verify a valid JWT token', async () => {
      const payload = {
        sub: '123',
        email: 'test@example.com',
        name: 'Test User',
        domain: 'example.com',
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
        iss: 'https://auth.example.com'
      };

      const token = await createJWT(payload, testKeyPair.privateKey, testKid);
      const verified = await verifyJWT(token, testKeyPair.publicKey);

      expect(verified).toBeDefined();
      expect(verified?.sub).toBe('123');
      expect(verified?.email).toBe('test@example.com');
    });

    it('should reject token with invalid signature', async () => {
      const payload = {
        sub: '123',
        email: 'test@example.com',
        name: 'Test User',
        domain: 'example.com',
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
        iss: 'https://auth.example.com'
      };

      const token = await createJWT(payload, testKeyPair.privateKey, testKid);

      // Create a different key pair
      const differentKeyPair = await crypto.subtle.generateKey(
        {
          name: 'RSASSA-PKCS1-v1_5',
          modulusLength: 2048,
          publicExponent: new Uint8Array([1, 0, 1]),
          hash: 'SHA-256'
        },
        true,
        ['sign', 'verify']
      );

      const verified = await verifyJWT(token, differentKeyPair.publicKey);
      expect(verified).toBeNull();
    });

    it('should reject malformed token', async () => {
      const malformedToken = 'not.a.valid.token';
      const verified = await verifyJWT(malformedToken, testKeyPair.publicKey);
      expect(verified).toBeNull();
    });
  });

  describe('extractKid', () => {
    it('should extract kid from JWT header', async () => {
      const payload = {
        sub: '123',
        email: 'test@example.com',
        name: 'Test User',
        domain: 'example.com',
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
        iss: 'https://auth.example.com'
      };

      const token = await createJWT(payload, testKeyPair.privateKey, 'my_kid_value');
      const kid = extractKid(token);

      expect(kid).toBe('my_kid_value');
    });

    it('should return null for token without kid', () => {
      // Old HS256 token without kid
      const oldToken = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
      const kid = extractKid(oldToken);

      expect(kid).toBeNull();
    });

    it('should return null for malformed token', () => {
      const kid = extractKid('not.a.valid.token');
      expect(kid).toBeNull();
    });
  });

  describe('verifyJWTHS256 (backward compatibility)', () => {
    it('should verify HS256 token with secret', async () => {
      const secret = 'test-secret-key-for-hmac';

      // Create a simple HS256 token manually for testing
      const header = { alg: 'HS256', typ: 'JWT' };
      const payload = {
        sub: '123',
        email: 'test@example.com',
        name: 'Test User',
        domain: 'example.com',
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
        iss: 'https://auth.example.com'
      };

      const encoder = new TextEncoder();
      const headerB64 = btoa(JSON.stringify(header)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
      const payloadB64 = btoa(JSON.stringify(payload)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');

      const data = `${headerB64}.${payloadB64}`;

      // Sign with HMAC
      const key = await crypto.subtle.importKey(
        'raw',
        encoder.encode(secret),
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign']
      );

      const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(data));
      const signatureB64 = btoa(String.fromCharCode(...new Uint8Array(signature)))
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');

      const token = `${data}.${signatureB64}`;

      const verified = await verifyJWTHS256(token, secret);

      expect(verified).toBeDefined();
      expect(verified?.sub).toBe('123');
      expect(verified?.email).toBe('test@example.com');
    });

    it('should reject HS256 token with wrong secret', async () => {
      const secret = 'test-secret-key';
      const wrongSecret = 'wrong-secret-key';

      const header = { alg: 'HS256', typ: 'JWT' };
      const payload = {
        sub: '123',
        email: 'test@example.com',
        name: 'Test User',
        domain: 'example.com',
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
        iss: 'https://auth.example.com'
      };

      const encoder = new TextEncoder();
      const headerB64 = btoa(JSON.stringify(header)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
      const payloadB64 = btoa(JSON.stringify(payload)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');

      const data = `${headerB64}.${payloadB64}`;

      const key = await crypto.subtle.importKey(
        'raw',
        encoder.encode(secret),
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign']
      );

      const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(data));
      const signatureB64 = btoa(String.fromCharCode(...new Uint8Array(signature)))
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');

      const token = `${data}.${signatureB64}`;

      const verified = await verifyJWTHS256(token, wrongSecret);
      expect(verified).toBeNull();
    });
  });
});
