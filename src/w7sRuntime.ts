import { GENERATED_CONFIG } from './generated-config';
import type { Environment, R2Bucket, R2Object, R2Objects, KVNamespace } from './types';

type RuntimeEnv = Partial<Environment> | undefined;

const textEncoder = new TextEncoder();

class MemoryR2Object implements R2Object {
    key: string;
    version: string;
    size: number;
    etag: string;
    httpEtag: string;
    checksums = {};
    uploaded: Date;
    private bytes: Uint8Array;
    private metadata?: { contentType?: string };

    constructor(key: string, bytes: Uint8Array, metadata?: { contentType?: string }) {
        this.key = key;
        this.bytes = bytes;
        this.metadata = metadata;
        this.version = `${Date.now()}`;
        this.size = bytes.byteLength;
        this.etag = this.version;
        this.httpEtag = `"${this.version}"`;
        this.uploaded = new Date();
    }

    writeHttpMetadata(headers: Headers): void {
        if (this.metadata?.contentType) headers.set('content-type', this.metadata.contentType);
    }

    async arrayBuffer(): Promise<ArrayBuffer> {
        return this.bytes.buffer.slice(this.bytes.byteOffset, this.bytes.byteOffset + this.bytes.byteLength) as ArrayBuffer;
    }

    async text(): Promise<string> {
        return new TextDecoder().decode(this.bytes);
    }

    async json<T>(): Promise<T> {
        return JSON.parse(await this.text()) as T;
    }
}

class MemoryR2Bucket implements R2Bucket {
    private objects = new Map<string, MemoryR2Object>();

    async get(key: string): Promise<R2Object | null> {
        return this.objects.get(key) ?? null;
    }

    async put(key: string, value: ArrayBuffer | string | ReadableStream, options?: { httpMetadata?: { contentType?: string } }): Promise<void> {
        let bytes: Uint8Array;
        if (typeof value === 'string') {
            bytes = textEncoder.encode(value);
        } else if (value instanceof ArrayBuffer) {
            bytes = new Uint8Array(value);
        } else {
            bytes = new Uint8Array(await new Response(value).arrayBuffer());
        }
        this.objects.set(key, new MemoryR2Object(key, bytes, options?.httpMetadata));
    }

    async delete(key: string): Promise<void> {
        this.objects.delete(key);
    }

    async list(options?: { prefix?: string; limit?: number }): Promise<R2Objects> {
        const prefix = options?.prefix ?? '';
        const limit = options?.limit ?? Number.POSITIVE_INFINITY;
        const objects = [...this.objects.values()]
            .filter((object) => object.key.startsWith(prefix))
            .slice(0, limit);
        return { objects, truncated: false, delimitedPrefixes: [] };
    }
}

class MemoryKVNamespace implements KVNamespace {
    private values = new Map<string, { value: string; expiresAt?: number }>();

    async get(key: string): Promise<string | null> {
        const entry = this.values.get(key);
        if (!entry) return null;
        if (entry.expiresAt && entry.expiresAt <= Date.now()) {
            this.values.delete(key);
            return null;
        }
        return entry.value;
    }

    async put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void> {
        this.values.set(key, {
            value,
            expiresAt: options?.expirationTtl ? Date.now() + options.expirationTtl * 1000 : undefined,
        });
    }

    async delete(key: string): Promise<void> {
        this.values.delete(key);
    }
}

const memoryAuthKeys = new MemoryR2Bucket();
const memoryTokenStorage = new MemoryR2Bucket();
const memoryGithubTokens = new MemoryKVNamespace();
const memoryOauthTokenCache = new MemoryKVNamespace();
let generatedKeysSeeded = false;

const seedGeneratedKeys = async () => {
    if (generatedKeysSeeded || !GENERATED_CONFIG.AUTH_KEY_ID || !GENERATED_CONFIG.AUTH_PRIVATE_JWK || !GENERATED_CONFIG.AUTH_PUBLIC_JWK) {
        return;
    }

    const keyRecord = {
        kid: GENERATED_CONFIG.AUTH_KEY_ID,
        publicKeyJwk: GENERATED_CONFIG.AUTH_PUBLIC_JWK,
        privateKeyJwk: GENERATED_CONFIG.AUTH_PRIVATE_JWK,
        algorithm: 'RS256',
        createdAt: Date.now(),
    };
    await memoryAuthKeys.put('active-key-id', GENERATED_CONFIG.AUTH_KEY_ID);
    await memoryAuthKeys.put(`private/${GENERATED_CONFIG.AUTH_KEY_ID}.json`, JSON.stringify(keyRecord));
    await memoryAuthKeys.put(`public/${GENERATED_CONFIG.AUTH_KEY_ID}.json`, JSON.stringify({
        kid: keyRecord.kid,
        publicKeyJwk: keyRecord.publicKeyJwk,
        algorithm: keyRecord.algorithm,
        createdAt: keyRecord.createdAt,
    }));
    generatedKeysSeeded = true;
};

const mergeDefined = <T extends Record<string, unknown>>(...sources: Array<T | undefined>) => {
    const result: Record<string, unknown> = {};
    for (const source of sources) {
        if (!source) continue;
        for (const [key, value] of Object.entries(source)) {
            if (value !== undefined && value !== '') result[key] = value;
        }
    }
    return result as T;
};

const inferPublicBaseUrl = (request: Request) => {
    const url = new URL(request.url);
    const host = request.headers.get('host') || url.host;
    const repoSlug = request.headers.get('x-w7s-repo-slug') || '';
    const originalPath = request.headers.get('x-w7s-original-path') || url.pathname;
    const basePath = repoSlug && (originalPath === `/${repoSlug}` || originalPath.startsWith(`/${repoSlug}/`))
        ? `/${repoSlug}`
        : '';
    return `https://${host}${basePath}`;
};

export const createRuntimeEnv = async (env: RuntimeEnv, request: Request): Promise<Environment> => {
    await seedGeneratedKeys();

    const publicBaseUrl = GENERATED_CONFIG.AUTH_PUBLIC_BASE_URL || inferPublicBaseUrl(request);
    const publicUrl = new URL(publicBaseUrl);
    const merged = mergeDefined<Partial<Environment>>(
        {
            ...GENERATED_CONFIG,
            AUTH_PUBLIC_BASE_URL: publicBaseUrl,
            AUTH_DOMAIN: GENERATED_CONFIG.AUTH_DOMAIN || publicUrl.hostname,
            TOKEN_ISSUER: GENERATED_CONFIG.TOKEN_ISSUER || publicBaseUrl,
        } as Partial<Environment>,
        env,
    );

    return {
        ...merged,
        AUTH_KEYS: merged.AUTH_KEYS ?? memoryAuthKeys,
        TOKEN_STORAGE: merged.TOKEN_STORAGE ?? memoryTokenStorage,
        GITHUB_TOKENS: merged.GITHUB_TOKENS ?? memoryGithubTokens,
        OAUTH_TOKEN_CACHE: merged.OAUTH_TOKEN_CACHE ?? memoryOauthTokenCache,
        GOOGLE_CLIENT_ID: merged.GOOGLE_CLIENT_ID ?? '',
        GOOGLE_CLIENT_SECRET: merged.GOOGLE_CLIENT_SECRET ?? '',
        ALLOWED_DOMAINS: merged.ALLOWED_DOMAINS ?? '',
        ALLOWED_EMAILS: merged.ALLOWED_EMAILS ?? '',
    } as Environment;
};
