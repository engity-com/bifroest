import { describe, expect, it } from 'vitest';
import {
    browserTransportURL,
    sameWebSocketOrigin,
    webSocketProtocol,
} from '../src/shared/transport';

describe('loopback HTTP development transport', () => {
    it('allows HTTPS normally and only literal loopback names for HTTP', () => {
        for (const value of [
            'https://example.org',
            'http://localhost:8081',
            'http://127.0.0.1:8081',
            'http://[::1]:8081',
        ]) {
            expect(browserTransportURL(new URL(value))).toBe(true);
        }
        for (const value of [
            'http://example.org',
            'http://keycloak:8080',
            'http://localhost.example.org',
            'http://localhost.',
            'http://192.168.1.1',
            'http://0.0.0.0',
        ]) {
            expect(browserTransportURL(new URL(value))).toBe(false);
        }
    });

    it('keeps WebSockets on the exact original scheme, host and port', () => {
        expect(webSocketProtocol('http://localhost:8081')).toBe('ws:');
        expect(webSocketProtocol('https://localhost:8081')).toBe('wss:');
        expect(sameWebSocketOrigin('ws://localhost:8081/api', 'http://localhost:8081')).toBe(true);
        expect(sameWebSocketOrigin('wss://localhost:8081/api', 'https://localhost:8081')).toBe(
            true,
        );
        expect(sameWebSocketOrigin('ws://localhost:8082/api', 'http://localhost:8081')).toBe(false);
        expect(sameWebSocketOrigin('ws://127.0.0.1:8081/api', 'http://localhost:8081')).toBe(false);
        expect(sameWebSocketOrigin('ws://localhost:8081/api', 'https://localhost:8081')).toBe(
            false,
        );
    });
});
