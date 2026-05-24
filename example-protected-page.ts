/**
 * Example CloudFlare Pages Function for a specific route
 * Place this at: functions/api/protected.ts in your CloudFlare Pages project
 */

import { verifyAuth } from './cloudflare-pages-auth';

interface CloudflarePagesContext {
    request: Request;
    env: {
        JWT_SECRET?: string;
        [key: string]: any;
    };
}

export async function onRequest(context: CloudflarePagesContext): Promise<Response> {
    const { request, env } = context;

    // Verify authentication
    const authResult = await verifyAuth(request, env);

    if (!authResult.isValid) {
        return new Response(JSON.stringify({
            error: 'Unauthorized',
            message: authResult.error,
            redirectTo: `https://auth.rpotential.dev/auth?redirect_uri=${encodeURIComponent(request.url)}`
        }), {
            status: 401,
            headers: { 'Content-Type': 'application/json' }
        });
    }

    // User is authenticated, return protected content
    return new Response(JSON.stringify({
        message: 'Welcome to the protected area!',
        user: authResult.user,
        timestamp: new Date().toISOString()
    }), {
        headers: { 'Content-Type': 'application/json' }
    });
}
