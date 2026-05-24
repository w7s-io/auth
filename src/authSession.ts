/// <reference types="@cloudflare/workers-types" />

import { CONFIG } from './constants';
import { createJWT } from './jwt';
import { getActiveKeyId, initializeKeys, loadKeyPair } from './keyManager';
import type { Environment, JWTPayload, KeyPair } from './types';

export interface SessionUser {
    sub: string;
    email: string;
    name: string;
}

async function getActiveKeyPair(env: Environment): Promise<KeyPair> {
    const activeKeyId = await getActiveKeyId(env.AUTH_KEYS);
    if (!activeKeyId) {
        return initializeKeys(env.AUTH_KEYS);
    }

    const keyPair = await loadKeyPair(env.AUTH_KEYS, activeKeyId);
    if (keyPair) {
        return keyPair;
    }

    return initializeKeys(env.AUTH_KEYS);
}

export async function createSessionToken(env: Environment, user: SessionUser): Promise<{ token: string; payload: JWTPayload }> {
    const keyPair = await getActiveKeyPair(env);
    const now = Math.floor(Date.now() / 1000);
    const domain = user.email.split('@')[1]?.toLowerCase() || '';
    const payload: JWTPayload = {
        sub: user.sub,
        email: user.email,
        name: user.name,
        domain,
        iat: now,
        exp: now + CONFIG.TOKEN_EXPIRY_SECONDS,
        iss: env.TOKEN_ISSUER || CONFIG.TOKEN_ISSUER
    };

    const token = await createJWT(payload, keyPair.privateKey, keyPair.kid);
    return { token, payload };
}
