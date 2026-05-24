/**
 * Session revocation store
 * Tracks revoked JWT tokens to prevent their use even before expiration
 * Note: This is a simple in-memory implementation. For production, use KV store or database
 */

import { logger } from './logger';

interface RevocationEntry {
    userId: string;
    revokedAt: number;
    expiresAt: number;
    reason: string;
}

class RevocationStore {
    private revokedTokens: Map<string, RevocationEntry>;
    private revokedUsers: Map<string, RevocationEntry>;
    private lastCleanup: number;
    private cleanupInterval: number;

    constructor() {
        this.revokedTokens = new Map();
        this.revokedUsers = new Map();
        this.lastCleanup = Date.now();
        this.cleanupInterval = 60 * 60 * 1000; // 1 hour
        // Note: setInterval not supported in CloudFlare Workers global scope
        // Cleanup will be performed on-demand
    }

    /**
     * Revoke a specific token
     * @param tokenId Token identifier (typically the 'jti' claim or token hash)
     * @param userId User ID
     * @param expiresAt Token expiration timestamp
     * @param reason Reason for revocation
     */
    revokeToken(tokenId: string, userId: string, expiresAt: number, reason: string = 'manual_revocation'): void {
        this.revokedTokens.set(tokenId, {
            userId,
            revokedAt: Date.now(),
            expiresAt: expiresAt * 1000, // Convert to milliseconds
            reason
        });

        logger.sessionRevoked(userId, reason);
    }

    /**
     * Revoke all tokens for a user
     * @param userId User ID
     * @param reason Reason for revocation
     */
    revokeAllUserTokens(userId: string, reason: string = 'manual_revocation'): void {
        this.revokedUsers.set(userId, {
            userId,
            revokedAt: Date.now(),
            expiresAt: Date.now() + (30 * 24 * 60 * 60 * 1000), // 30 days
            reason
        });

        logger.sessionRevoked(userId, `all_tokens:${reason}`);
    }

    /**
     * Check if a token is revoked
     * @param tokenId Token identifier
     * @param userId User ID
     * @returns true if token is revoked
     */
    isTokenRevoked(tokenId: string, userId: string): boolean {
        const now = Date.now();

        // Perform cleanup if needed (since we can't use setInterval in Workers)
        if (now - this.lastCleanup > this.cleanupInterval) {
            this.cleanup();
            this.lastCleanup = now;
        }

        // Check if specific token is revoked
        const tokenEntry = this.revokedTokens.get(tokenId);
        if (tokenEntry && tokenEntry.expiresAt > now) {
            return true;
        }

        // Check if all user tokens are revoked
        const userEntry = this.revokedUsers.get(userId);
        if (userEntry && userEntry.expiresAt > now) {
            return true;
        }

        return false;
    }

    /**
     * Check if a user's tokens are revoked
     */
    isUserRevoked(userId: string): boolean {
        const userEntry = this.revokedUsers.get(userId);
        return userEntry !== undefined && userEntry.expiresAt > Date.now();
    }

    /**
     * Restore access for a user (remove from revocation list)
     */
    restoreUser(userId: string): void {
        this.revokedUsers.delete(userId);
        logger.info('User access restored', { userId });
    }

    /**
     * Get revocation info for a token
     */
    getRevocationInfo(tokenId: string, userId: string): RevocationEntry | null {
        const tokenEntry = this.revokedTokens.get(tokenId);
        if (tokenEntry) {
            return tokenEntry;
        }

        const userEntry = this.revokedUsers.get(userId);
        if (userEntry) {
            return userEntry;
        }

        return null;
    }

    /**
     * Cleanup expired entries
     */
    private cleanup(): void {
        const now = Date.now();

        // Cleanup revoked tokens
        for (const [tokenId, entry] of this.revokedTokens.entries()) {
            if (entry.expiresAt <= now) {
                this.revokedTokens.delete(tokenId);
            }
        }

        // Cleanup revoked users
        for (const [userId, entry] of this.revokedUsers.entries()) {
            if (entry.expiresAt <= now) {
                this.revokedUsers.delete(userId);
            }
        }
    }

    /**
     * Get all revoked users
     */
    getRevokedUsers(): string[] {
        const now = Date.now();
        const users: string[] = [];

        for (const [userId, entry] of this.revokedUsers.entries()) {
            if (entry.expiresAt > now) {
                users.push(userId);
            }
        }

        return users;
    }

    /**
     * Get stats
     */
    getStats(): { revokedTokens: number; revokedUsers: number } {
        return {
            revokedTokens: this.revokedTokens.size,
            revokedUsers: this.revokedUsers.size
        };
    }
}

// Global revocation store instance
export const revocationStore = new RevocationStore();

/**
 * Generate a token ID from JWT payload
 * Uses a hash of user ID + issued at time as unique identifier
 */
export function generateTokenId(userId: string, issuedAt: number): string {
    return `${userId}:${issuedAt}`;
}
