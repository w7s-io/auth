import { describe, it, expect } from 'vitest';
import { revocationStore, generateTokenId } from '../src/revocation';

describe('Revocation Store', () => {
  it('should generate a deterministic token ID', () => {
    const tokenId = generateTokenId('user_123', 1700000000);
    expect(tokenId).toBe('user_123:1700000000');
  });

  it('should revoke a specific token', () => {
    const userId = 'user_token_revocation';
    const tokenId = generateTokenId(userId, 1700000001);
    const expiresAt = Math.floor(Date.now() / 1000) + 300;

    revocationStore.revokeToken(tokenId, userId, expiresAt, 'test_revocation');

    expect(revocationStore.isTokenRevoked(tokenId, userId)).toBe(true);
    expect(revocationStore.isTokenRevoked('other_token', userId)).toBe(false);
    expect(revocationStore.isUserRevoked(userId)).toBe(false);
  });

  it('should revoke and restore all tokens for a user', () => {
    const userId = 'user_all_revocation';

    revocationStore.revokeAllUserTokens(userId, 'test_bulk_revocation');

    expect(revocationStore.isTokenRevoked('any_token', userId)).toBe(true);
    expect(revocationStore.isUserRevoked(userId)).toBe(true);

    revocationStore.restoreUser(userId);

    expect(revocationStore.isTokenRevoked('any_token', userId)).toBe(false);
    expect(revocationStore.isUserRevoked(userId)).toBe(false);
  });

  it('should return revocation info for tokens and users', () => {
    const userId = 'user_revocation_info';
    const tokenId = generateTokenId(userId, 1700000002);
    const expiresAt = Math.floor(Date.now() / 1000) + 600;

    revocationStore.revokeToken(tokenId, userId, expiresAt, 'token_reason');

    const tokenInfo = revocationStore.getRevocationInfo(tokenId, userId);
    expect(tokenInfo?.userId).toBe(userId);
    expect(tokenInfo?.reason).toBe('token_reason');

    const userIdAll = 'user_revocation_info_all';
    revocationStore.revokeAllUserTokens(userIdAll, 'user_reason');
    const userInfo = revocationStore.getRevocationInfo('missing_token', userIdAll);
    expect(userInfo?.userId).toBe(userIdAll);
    expect(userInfo?.reason).toBe('user_reason');
  });
});
