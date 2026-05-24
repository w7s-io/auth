/**
 * Structured logging utility for the authentication service
 */

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

export interface LogContext {
    timestamp: string;
    level: LogLevel;
    message: string;
    [key: string]: unknown;
}

export class Logger {
    private service: string;

    constructor(service: string = 'auth-service') {
        this.service = service;
    }

    private log(level: LogLevel, message: string, context?: Record<string, unknown>): void {
        const logEntry: LogContext = {
            timestamp: new Date().toISOString(),
            level,
            service: this.service,
            message,
            ...context
        };

        const logString = JSON.stringify(logEntry);

        switch (level) {
            case 'error':
                console.error(logString);
                break;
            case 'warn':
                console.warn(logString);
                break;
            case 'info':
                console.info(logString);
                break;
            case 'debug':
                console.debug(logString);
                break;
        }
    }

    debug(message: string, context?: Record<string, unknown>): void {
        this.log('debug', message, context);
    }

    info(message: string, context?: Record<string, unknown>): void {
        this.log('info', message, context);
    }

    warn(message: string, context?: Record<string, unknown>): void {
        this.log('warn', message, context);
    }

    error(message: string, error?: Error | unknown, context?: Record<string, unknown>): void {
        const errorContext = {
            ...context,
            error: error instanceof Error ? {
                name: error.name,
                message: error.message,
                stack: error.stack
            } : error
        };
        this.log('error', message, errorContext);
    }

    // Specialized logging methods for auth service
    authAttempt(email: string, success: boolean, context?: Record<string, unknown>): void {
        this.info('Authentication attempt', {
            email,
            success,
            ...context
        });
    }

    tokenCreated(userId: string, email: string): void {
        this.info('JWT token created', { userId, email });
    }

    tokenVerified(userId: string, email: string): void {
        this.debug('JWT token verified', { userId, email });
    }

    tokenVerificationFailed(reason: string, context?: Record<string, unknown>): void {
        this.warn('JWT token verification failed', { reason, ...context });
    }

    accessDenied(email: string, reason: string): void {
        this.warn('Access denied', { email, reason });
    }

    oauthError(error: string, context?: Record<string, unknown>): void {
        this.error('OAuth error', new Error(error), context);
    }

    rateLimitExceeded(identifier: string, endpoint: string): void {
        this.warn('Rate limit exceeded', { identifier, endpoint });
    }

    sessionRevoked(userId: string, reason: string): void {
        this.info('Session revoked', { userId, reason });
    }
}

// Default logger instance
export const logger = new Logger('w7s-auth');
