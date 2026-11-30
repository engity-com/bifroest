// Syntax only: the server still requires explicit HTTP loopback opt-in and
// validates its listener, actual peer and authority. Never relax HTTPS checks.
export function browserTransportURL(url: URL): boolean {
    return (
        url.protocol === 'https:' ||
        (url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))
    );
}

export function webSocketProtocol(origin: string): 'ws:' | 'wss:' {
    const url = new URL(origin);
    if (!browserTransportURL(url) || url.username || url.password) {
        throw new Error('Invalid browser transport');
    }
    return url.protocol === 'http:' ? 'ws:' : 'wss:';
}

export function sameWebSocketOrigin(address: string, origin: string): boolean {
    const url = new URL(address);
    if (url.protocol !== webSocketProtocol(origin)) {
        return false;
    }
    url.protocol = new URL(origin).protocol;
    return url.origin === origin && !url.username && !url.password;
}
