import { webcrypto } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";

const nonEmpty = (value) => {
  const trimmed = String(value || "").trim();
  return trimmed || undefined;
};

const deriveDefaultBaseUrl = () => {
  const repository = nonEmpty(process.env.GITHUB_REPOSITORY);
  if (!repository) return undefined;
  const [owner, repo] = repository.split("/");
  if (!owner || !repo) return undefined;

  const branch = nonEmpty(process.env.GIT_BRANCH) || nonEmpty(process.env.GITHUB_REF_NAME);
  const branchPrefix = branch && branch !== "main" ? `${branch.replace(/[^a-zA-Z0-9-]/g, "-").toLowerCase()}--` : "";
  return `https://${branchPrefix}${owner}.w7s.cloud/${repo}`;
};

const generateKeyPair = async () => {
  const keyPair = await webcrypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );

  return {
    kid: `generated_${Date.now()}`,
    publicJwk: await webcrypto.subtle.exportKey("jwk", keyPair.publicKey),
    privateJwk: await webcrypto.subtle.exportKey("jwk", keyPair.privateKey),
  };
};

const publicBaseUrl = nonEmpty(process.env.AUTH_PUBLIC_BASE_URL) || deriveDefaultBaseUrl();
const keyPair = await generateKeyPair();
const config = {
  AUTH_PUBLIC_BASE_URL: publicBaseUrl,
  AUTH_DOMAIN: publicBaseUrl ? new URL(publicBaseUrl).hostname : undefined,
  TOKEN_ISSUER: publicBaseUrl,
  GOOGLE_CLIENT_ID: nonEmpty(process.env.GOOGLE_CLIENT_ID),
  GOOGLE_CLIENT_SECRET: nonEmpty(process.env.GOOGLE_CLIENT_SECRET),
  TOKEN_ENCRYPTION_SECRET: nonEmpty(process.env.TOKEN_ENCRYPTION_SECRET),
  ALLOWED_DOMAINS: nonEmpty(process.env.ALLOWED_DOMAINS),
  ALLOWED_EMAILS: nonEmpty(process.env.ALLOWED_EMAILS),
  ALLOWED_REDIRECT_DOMAINS: nonEmpty(process.env.ALLOWED_REDIRECT_DOMAINS),
  ALLOW_ANY_EMAIL_FOR_REDIRECT: nonEmpty(process.env.ALLOW_ANY_EMAIL_FOR_REDIRECT),
  GIT_BRANCH: nonEmpty(process.env.GIT_BRANCH) || nonEmpty(process.env.GITHUB_REF_NAME),
  GIT_COMMIT_HASH: nonEmpty(process.env.GIT_COMMIT_HASH) || nonEmpty(process.env.GITHUB_SHA),
  DEPLOYED_AT: new Date().toISOString(),
  AUTH_KEY_ID: keyPair.kid,
  AUTH_PRIVATE_JWK: keyPair.privateJwk,
  AUTH_PUBLIC_JWK: keyPair.publicJwk,
};

const compactConfig = Object.fromEntries(
  Object.entries(config).filter(([, value]) => value !== undefined && value !== ""),
);

await mkdir("src", { recursive: true });
await writeFile(
  "src/generated-config.ts",
  `export type GeneratedAuthConfig = {
    AUTH_PUBLIC_BASE_URL?: string;
    AUTH_DOMAIN?: string;
    TOKEN_ISSUER?: string;
    GOOGLE_CLIENT_ID?: string;
    GOOGLE_CLIENT_SECRET?: string;
    TOKEN_ENCRYPTION_SECRET?: string;
    ALLOWED_DOMAINS?: string;
    ALLOWED_EMAILS?: string;
    ALLOWED_REDIRECT_DOMAINS?: string;
    ALLOW_ANY_EMAIL_FOR_REDIRECT?: string;
    GIT_BRANCH?: string;
    GIT_COMMIT_HASH?: string;
    DEPLOYED_AT?: string;
    AUTH_KEY_ID?: string;
    AUTH_PRIVATE_JWK?: JsonWebKey;
    AUTH_PUBLIC_JWK?: JsonWebKey;
};

export const GENERATED_CONFIG: GeneratedAuthConfig = ${JSON.stringify(compactConfig, null, 2)};
`,
);
