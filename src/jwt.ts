/**
 * JWT utilities for token creation and verification using RS256
 * Uses asymmetric cryptography with RSA key pairs
 */

import type { JWTPayload, JWTHeader } from './types';

/**
 * Create a JWT token using RS256 (RSA with SHA-256)
 */
export async function createJWT(payload: JWTPayload, privateKey: CryptoKey, kid: string): Promise<string> {
    const header: JWTHeader = {
        alg: 'RS256',
        typ: 'JWT',
        kid: kid // Key ID for identifying which public key to use for verification
    };

    const encodedHeader = base64UrlEncode(JSON.stringify(header));
    const encodedPayload = base64UrlEncode(JSON.stringify(payload));

    const signatureInput = `${encodedHeader}.${encodedPayload}`;
    const signature = await signRS256(signatureInput, privateKey);

    return `${signatureInput}.${signature}`;
}

/**
 * Verify a JWT token using RS256
 */
export async function verifyJWT(token: string, publicKey: CryptoKey): Promise<JWTPayload | null> {
    try {
        const parts = token.split('.');
        if (parts.length !== 3) {
            return null;
        }

        const [encodedHeader, encodedPayload, encodedSignature] = parts;

        // Verify signature
        const signatureInput = `${encodedHeader}.${encodedPayload}`;
        const isValid = await verifyRS256(signatureInput, encodedSignature, publicKey);

        if (!isValid) {
            return null;
        }

        // Decode payload
        const payload: JWTPayload = JSON.parse(base64UrlDecode(encodedPayload));

        return payload;
    } catch (error) {
        console.error('JWT verification error:', error);
        return null;
    }
}

/**
 * Extract kid (Key ID) from JWT header without verification
 */
export function extractKid(token: string): string | null {
    try {
        const parts = token.split('.');
        if (parts.length !== 3) {
            return null;
        }

        const header: JWTHeader = JSON.parse(base64UrlDecode(parts[0]));
        return header.kid || null;
    } catch (error) {
        console.error('Failed to extract kid from token:', error);
        return null;
    }
}

/**
 * Sign data with RS256 (RSA with SHA-256)
 */
async function signRS256(data: string, privateKey: CryptoKey): Promise<string> {
    const encoder = new TextEncoder();
    const dataBuffer = encoder.encode(data);

    const signature = await crypto.subtle.sign(
        {
            name: 'RSASSA-PKCS1-v1_5'
        },
        privateKey,
        dataBuffer
    );

    return base64UrlEncode(new Uint8Array(signature));
}

/**
 * Verify RS256 signature
 */
async function verifyRS256(data: string, signature: string, publicKey: CryptoKey): Promise<boolean> {
    try {
        const encoder = new TextEncoder();
        const dataBuffer = encoder.encode(data);
        const signatureBuffer = base64UrlDecodeToBuffer(signature);

        const isValid = await crypto.subtle.verify(
            {
                name: 'RSASSA-PKCS1-v1_5'
            },
            publicKey,
            signatureBuffer,
            dataBuffer
        );

        return isValid;
    } catch (error) {
        console.error('Signature verification error:', error);
        return false;
    }
}

/**
 * Base64 URL encode
 */
function base64UrlEncode(data: string | Uint8Array): string {
    let uint8Array: Uint8Array;

    if (typeof data === 'string') {
        uint8Array = new TextEncoder().encode(data);
    } else {
        uint8Array = data;
    }

    // Convert Uint8Array to string for btoa
    let binaryString = '';
    for (let i = 0; i < uint8Array.length; i++) {
        binaryString += String.fromCharCode(uint8Array[i]);
    }

    let base64 = btoa(binaryString);
    return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

/**
 * Base64 URL decode
 */
function base64UrlDecode(data: string): string {
    // Add padding if necessary
    data += '='.repeat((4 - data.length % 4) % 4);

    // Replace URL-safe characters
    data = data.replace(/-/g, '+').replace(/_/g, '/');

    try {
        return atob(data);
    } catch (error) {
        throw new Error('Invalid base64 string');
    }
}

/**
 * Base64 URL decode to ArrayBuffer
 */
function base64UrlDecodeToBuffer(data: string): ArrayBuffer {
    // Add padding if necessary
    data += '='.repeat((4 - data.length % 4) % 4);

    // Replace URL-safe characters
    data = data.replace(/-/g, '+').replace(/_/g, '/');

    const binaryString = atob(data);
    const bytes = new Uint8Array(binaryString.length);

    for (let i = 0; i < binaryString.length; i++) {
        bytes[i] = binaryString.charCodeAt(i);
    }

    return bytes.buffer;
}

/**
 * Verify a JWT token using HS256 (HMAC with SHA-256)
 * This is for backward compatibility with old tokens
 */
export async function verifyJWTHS256(token: string, secret: string): Promise<JWTPayload | null> {
    try {
        const parts = token.split('.');
        if (parts.length !== 3) {
            return null;
        }

        const [encodedHeader, encodedPayload, encodedSignature] = parts;

        // Verify signature using HMAC-SHA256
        const signatureInput = `${encodedHeader}.${encodedPayload}`;
        const isValid = await verifyHMAC(signatureInput, encodedSignature, secret);

        if (!isValid) {
            return null;
        }

        // Decode payload
        const payload: JWTPayload = JSON.parse(base64UrlDecode(encodedPayload));

        return payload;
    } catch (error) {
        console.error('JWT HS256 verification error:', error);
        return null;
    }
}

/**
 * Verify HMAC-SHA256 signature
 */
async function verifyHMAC(data: string, signature: string, secret: string): Promise<boolean> {
    try {
        const encoder = new TextEncoder();

        // Import the secret key
        const key = await crypto.subtle.importKey(
            'raw',
            encoder.encode(secret),
            { name: 'HMAC', hash: 'SHA-256' },
            false,
            ['sign', 'verify']
        );

        // Create signature from data
        const dataBuffer = encoder.encode(data);
        const signatureBuffer = await crypto.subtle.sign('HMAC', key, dataBuffer);
        const expectedSignature = base64UrlEncode(new Uint8Array(signatureBuffer));

        // Compare signatures
        return expectedSignature === signature;
    } catch (error) {
        console.error('HMAC verification error:', error);
        return false;
    }
}
