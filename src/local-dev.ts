/**
 * Node.js Adapter for Local Development and Kubernetes Deployment
 * This file adapts the Hono app to work in Node.js environment
 */

import { serve } from '@hono/node-server';
import { readFileSync, existsSync } from 'fs';
import { join } from 'path';
import type { Environment } from './types';
import { CONFIG } from './constants';

// Load environment variables from .env file if it exists
function loadEnvFile(): void {
    const envPath = join(process.cwd(), '.env');
    if (existsSync(envPath)) {
        console.log('📄 Loading environment variables from .env file');
        const envFile = readFileSync(envPath, 'utf8');
        const envVars = envFile.split('\n')
            .filter(line => line.trim() && !line.startsWith('#'))
            .reduce((acc, line) => {
                const [key, ...valueParts] = line.split('=');
                if (key && valueParts.length > 0) {
                    const value = valueParts.join('=').trim();
                    acc[key.trim()] = value;
                }
                return acc;
            }, {} as Record<string, string>);

        // Set environment variables if they don't already exist
        Object.entries(envVars).forEach(([key, value]) => {
            if (!process.env[key]) {
                process.env[key] = value;
            }
        });
    } else {
        console.log('💡 No .env file found. Copy .env.example to .env and configure your settings.');
    }
}

async function startServer() {
    // Load .env file first
    loadEnvFile();

    // Set up environment variables for Node.js
    // Note: AUTH_KEYS R2 bucket cannot be easily mocked for Node.js
    const env: Environment = {
        GOOGLE_CLIENT_ID: process.env.GOOGLE_CLIENT_ID || '',
        GOOGLE_CLIENT_SECRET: process.env.GOOGLE_CLIENT_SECRET || '',
        AUTH_DOMAIN: process.env.AUTH_DOMAIN || CONFIG.AUTH_DOMAIN,
        TOKEN_ISSUER: process.env.TOKEN_ISSUER || `https://${process.env.AUTH_DOMAIN || CONFIG.AUTH_DOMAIN}`,
        ALLOWED_DOMAINS: process.env.ALLOWED_DOMAINS || CONFIG.DEFAULT_ALLOWED_DOMAINS,
        ALLOWED_EMAILS: process.env.ALLOWED_EMAILS || '',
        GIT_COMMIT: process.env.GIT_COMMIT,
        BUILD_ID: process.env.BUILD_ID,
        BRANCH_NAME: process.env.BRANCH_NAME,
        AUTH_KEYS: null as any // Filled by the W7S runtime compatibility layer.
    };

    // Import the Hono app
    const { default: app } = await import('./index');

    const port = parseInt(process.env.PORT || CONFIG.DEFAULT_DEV_PORT.toString());

    console.log(`\n🚀 Starting ${CONFIG.SERVICE_NAME}`);
    console.log(`📍 Framework: Hono (Node.js Runtime)`);
    console.log(`🚪 Port: ${port}`);
    console.log(`🔐 Google Client ID: ${env.GOOGLE_CLIENT_ID ? '✅ configured' : '❌ missing'}`);
    console.log(`🔑 Cryptographic Keys: in-memory local compatibility storage`);
    console.log(`🌐 Allowed Domains: ${env.ALLOWED_DOMAINS}`);
    console.log(`📧 Allowed Emails: ${env.ALLOWED_EMAILS || 'none (using domains only)'}`);
    if (env.GIT_COMMIT || env.BUILD_ID || env.BRANCH_NAME) {
        console.log(`📦 Deployment: ${env.BRANCH_NAME || 'unknown'}@${env.GIT_COMMIT?.substring(0, 8) || 'unknown'} (build ${env.BUILD_ID || 'unknown'})`);
    }
    console.log(`🧪 Test Interface: http://localhost:${port}/test`);
    console.log(`📋 Service Info: http://localhost:${port}/info`);
    console.log('');

    serve({
        fetch: (request: Request) => app.fetch(request, env),
        port,
    });

    console.log(`✅ Server is running on http://localhost:${port}`);
    console.log(`🎯 Ready for testing! Visit: http://localhost:${port}/test`);
}

startServer().catch(console.error);
