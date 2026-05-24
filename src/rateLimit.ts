/**
 * Rate limiting utility
 * Note: This is a simple in-memory implementation suitable for single-instance deployments
 * For distributed systems, consider using CloudFlare KV, Durable Objects, or Redis
 */

import { CONFIG } from './constants';
import { logger } from './logger';

interface RateLimitEntry {
    count: number;
    resetAt: number;
}

class RateLimiter {
    private store: Map<string, RateLimitEntry>;
    private lastCleanup: number;
    private cleanupInterval: number;

    constructor() {
        this.store = new Map();
        this.lastCleanup = Date.now();
        this.cleanupInterval = 5 * 60 * 1000; // 5 minutes
        // Note: setInterval not supported in CloudFlare Workers global scope
        // Cleanup will be performed on-demand during check() calls
    }

    /**
     * Check if a request should be rate limited
     * @param identifier Unique identifier (e.g., IP address)
     * @param maxRequests Maximum requests allowed in the window
     * @param windowMs Time window in milliseconds
     * @returns true if request should be allowed, false if rate limited
     */
    check(identifier: string, maxRequests: number = CONFIG.RATE_LIMIT_MAX_REQUESTS, windowMs: number = CONFIG.RATE_LIMIT_WINDOW_MS): boolean {
        const now = Date.now();

        // Perform cleanup if needed (since we can't use setInterval in Workers)
        if (now - this.lastCleanup > this.cleanupInterval) {
            this.cleanup();
            this.lastCleanup = now;
        }

        const entry = this.store.get(identifier);

        if (!entry || entry.resetAt <= now) {
            // No entry or window has expired - create new entry
            this.store.set(identifier, {
                count: 1,
                resetAt: now + windowMs
            });
            return true;
        }

        if (entry.count >= maxRequests) {
            // Rate limit exceeded
            return false;
        }

        // Increment count
        entry.count++;
        this.store.set(identifier, entry);
        return true;
    }

    /**
     * Get remaining requests for an identifier
     */
    getRemaining(identifier: string, maxRequests: number = CONFIG.RATE_LIMIT_MAX_REQUESTS): number {
        const entry = this.store.get(identifier);
        if (!entry || entry.resetAt <= Date.now()) {
            return maxRequests;
        }
        return Math.max(0, maxRequests - entry.count);
    }

    /**
     * Get reset time for an identifier
     */
    getResetTime(identifier: string): number | null {
        const entry = this.store.get(identifier);
        if (!entry || entry.resetAt <= Date.now()) {
            return null;
        }
        return entry.resetAt;
    }

    /**
     * Reset rate limit for an identifier
     */
    reset(identifier: string): void {
        this.store.delete(identifier);
    }

    /**
     * Cleanup expired entries
     */
    private cleanup(): void {
        const now = Date.now();
        for (const [key, entry] of this.store.entries()) {
            if (entry.resetAt <= now) {
                this.store.delete(key);
            }
        }
    }
}

// Global rate limiter instance
export const rateLimiter = new RateLimiter();

/**
 * Rate limit middleware factory
 */
export function createRateLimitMiddleware(maxRequests?: number, windowMs?: number) {
    return async (c: any, next: () => Promise<void>) => {
        // Get client identifier (IP address)
        const clientIp = c.req.header('CF-Connecting-IP') ||
                        c.req.header('X-Forwarded-For')?.split(',')[0]?.trim() ||
                        c.req.header('X-Real-IP') ||
                        'unknown';

        const endpoint = new URL(c.req.url).pathname;
        const identifier = `${clientIp}:${endpoint}`;

        // Determine rate limit based on endpoint
        let max = maxRequests || CONFIG.RATE_LIMIT_MAX_REQUESTS;
        const window = windowMs || CONFIG.RATE_LIMIT_WINDOW_MS;

        // Stricter limits for auth endpoints
        if (endpoint.startsWith('/auth') || endpoint.startsWith('/callback')) {
            max = CONFIG.RATE_LIMIT_AUTH_MAX;
        }

        const allowed = rateLimiter.check(identifier, max, window);

        if (!allowed) {
            logger.rateLimitExceeded(clientIp, endpoint);
            const resetTime = rateLimiter.getResetTime(identifier);
            const resetAfter = resetTime ? Math.ceil((resetTime - Date.now()) / 1000) : window / 1000;

            return c.json({
                error: 'Rate limit exceeded',
                message: `Too many requests. Please try again in ${resetAfter} seconds.`,
                retry_after: resetAfter
            }, 429, {
                'Retry-After': resetAfter.toString(),
                'X-RateLimit-Limit': max.toString(),
                'X-RateLimit-Remaining': '0',
                'X-RateLimit-Reset': resetTime?.toString() || ''
            });
        }

        // Add rate limit headers
        const remaining = rateLimiter.getRemaining(identifier, max);
        const resetTime = rateLimiter.getResetTime(identifier);

        c.header('X-RateLimit-Limit', max.toString());
        c.header('X-RateLimit-Remaining', remaining.toString());
        if (resetTime) {
            c.header('X-RateLimit-Reset', resetTime.toString());
        }

        await next();
    };
}
