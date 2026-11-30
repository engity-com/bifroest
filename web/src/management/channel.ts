import {
    type ArtifactRequest,
    artifactFields,
    maximumTransferImageBytes,
    transferMediaType,
} from '../artifacts/protocol';
import { isCatalogWarmupResponse } from '../remember/catalog-error';
import type { AccessSnapshot } from '../remember/client';
import { type ArtifactResponseImage, object } from '../remember/http';
import { RememberMeError } from '../remember/protocol';
import { sameWebSocketOrigin, webSocketProtocol } from '../shared/transport';
import { publicPath } from '../shared/upstream';
import { resourceID } from '../shared/uuid';
import {
    defaultKeepAlive,
    type KeepAlivePolicy,
    keepAliveDuration,
    keepAlivePolicy,
} from '../terminal/keepalive';
import type { Socket, SocketFactory, TerminalState } from '../terminal/socket';
import { managementCapabilities, noManagementPermissions } from './permissions';
import { type ProgressListener, remoteReadProgress, streamingManagementAction } from './progress';
import { ManagementResponseBuffer } from './response-buffer';
import { ManagementSourceTransfer, type RecordingSourceImages } from './source-transfer';

const protocol = 'bifroest-management.v1';
const allowed = new Set([
    'management/flows/list',
    'management/version/show',
    'management/sessions/list',
    'management/sessions/show',
    'management/auditlogs/list',
    'management/recordings/list',
    'management/recordings/verify',
    'management/audit-events/list',
    'management/sessions/prepare',
    'management/sessions/confirm',
    'management/sessions/cancel',
    'management/artifacts/recording',
    'management/artifacts/audit',
]);
interface Pending {
    action: string;
    status: number | null;
    media: string;
    buffer: ManagementResponseBuffer;
    length: number;
    maximum: number;
    expected: number;
    resolve(value: ArtifactResponseImage): void;
    reject(error: RememberMeError): void;
    retire(): void;
    aborted: boolean;
    progress?: ProgressListener;
}

// One pre-expiry admission, owned by one management tab. No reconnect, bearer
// renewal, persistence, shell execution or fallback to a different actor.
export class ManagementConnection {
    #capabilities = noManagementPermissions;
    capabilities() {
        return this.#capabilities;
    }
    readonly #socket: Socket;
    readonly #pending = new Map<string, Pending>();
    readonly #sources = new Map<string, ManagementSourceTransfer>();
    readonly #ready: Promise<void>;
    #resolveReady!: () => void;
    #rejectReady!: (error: RememberMeError) => void;
    #state: TerminalState = { phase: 'connecting' };
    #sequence = 0;
    #policy: KeepAlivePolicy;
    #settings: {
        id: string;
        resolve(value: KeepAlivePolicy): void;
        reject(error: RememberMeError): void;
        timer: ReturnType<typeof setTimeout>;
    } | null = null;
    #openTimer: ReturnType<typeof setTimeout>;
    #proof: (() => string) | null;
    readonly #changed: (state: TerminalState) => void;

    constructor(
        access: { snapshot(): AccessSnapshot; managementToken(): string },
        changed: (state: TerminalState) => void,
        factory: SocketFactory = (url, selected) => {
            if (!sameWebSocketOrigin(url, location.origin)) {
                throw new Error('foreign management origin');
            }
            return new WebSocket(url, selected);
        },
        options: { keepAlive?: string } = {},
    ) {
        const snapshot = access.snapshot();
        if (snapshot.environment !== 'management') {
            throw new RememberMeError('denied');
        }
        this.#changed = changed;
        this.#policy = snapshot.keepAlive ?? defaultKeepAlive;
        this.#proof = () => access.managementToken();
        this.#ready = new Promise((resolve, reject) => {
            this.#resolveReady = resolve;
            this.#rejectReady = reject;
        });
        void this.#ready.catch(() => {});
        const url = new URL(publicPath('/api/v1/management/channel'), snapshot.scope.origin);
        url.protocol = webSocketProtocol(snapshot.scope.origin);
        this.#socket = factory(url.href, protocol);
        this.#socket.binaryType = 'arraybuffer';
        this.#openTimer = setTimeout(() => this.#stop('timeout'), 5000);
        this.#socket.onopen = () => {
            const proof = this.#proof;
            this.#proof = null;
            if (this.#state.phase !== 'connecting') {
                return;
            }
            try {
                if (this.#socket.protocol !== protocol || proof === null) {
                    throw new Error();
                }
                const preference =
                    !this.#policy.locked && keepAliveDuration(options.keepAlive) !== null
                        ? options.keepAlive
                        : undefined;
                this.#socket.send(
                    JSON.stringify({
                        type: 'open',
                        slug: snapshot.scope.slug,
                        accessToken: proof(),
                        progress: 'counts-v1',
                        ...(preference === undefined ? {} : { keepAlive: preference }),
                    }),
                );
            } catch {
                this.#stop('access-required');
            }
        };
        this.#socket.onmessage = (event) => {
            try {
                this.#message(event.data as unknown);
            } catch {
                this.#stop('protocol');
            }
        };
        this.#socket.onerror = () => this.#stop('connection-lost');
        this.#socket.onclose = () => this.#stop('connection-lost');
    }
    state(): TerminalState {
        return this.#state;
    }
    connected(): boolean {
        return this.#state.phase === 'connected';
    }
    available(): boolean {
        return this.#state.phase === 'connecting' || this.connected();
    }
    keepAliveSettings = (): KeepAlivePolicy => this.#policy;
    disconnect = (): void => this.#stop();
    async setKeepAlive(interval: string): Promise<KeepAlivePolicy> {
        await this.#ready;
        if (!this.connected() || this.#policy.locked || keepAliveDuration(interval) === null) {
            throw new RememberMeError('denied');
        }
        if (this.#settings !== null) {
            throw new RememberMeError('busy');
        }
        return new Promise((resolve, reject) => {
            const id = String(++this.#sequence);
            const timer = setTimeout(() => this.#stop('timeout'), 5000);
            this.#settings = { id, resolve, reject, timer };
            this.#send({ type: 'keepalive', requestId: id, interval });
        });
    }
    async post(
        action: string,
        fields: Record<string, string>,
        expected: number,
        signal?: AbortSignal,
        progress?: ProgressListener,
    ): Promise<unknown> {
        const result = await this.#request(action, fields, expected, 64 << 10, signal, progress);
        try {
            if (expected === 204) {
                if (result.bytes.byteLength !== 0) {
                    throw new Error();
                }
                return undefined;
            }
            if (result.mediaType !== 'application/json; charset=utf-8') {
                throw new Error();
            }
            return JSON.parse(
                new TextDecoder('utf-8', { fatal: true }).decode(result.bytes),
            ) as unknown;
        } catch {
            throw new RememberMeError('unavailable');
        } finally {
            new Uint8Array(result.bytes).fill(0);
        }
    }
    async artifactImage(
        request: ArtifactRequest,
        signal: AbortSignal,
        progress?: ProgressListener,
    ): Promise<ArtifactResponseImage> {
        const result = await this.#request(
            `management/artifacts/${request.kind}`,
            artifactFields(request),
            200,
            maximumTransferImageBytes,
            signal,
            progress,
        );
        if (result.mediaType !== transferMediaType) {
            new Uint8Array(result.bytes).fill(0);
            throw new RememberMeError('unavailable');
        }
        return result;
    }
    async recordingSource(
        source: string,
        signal: AbortSignal,
        progress?: ProgressListener,
    ): Promise<RecordingSourceImages> {
        artifactFields({ kind: 'audit', auditlog: source });
        if (signal.aborted) {
            throw new RememberMeError('cancelled');
        }
        await this.#ready;
        if (signal.aborted) {
            throw new RememberMeError('cancelled');
        }
        if (!this.connected()) {
            throw new RememberMeError('denied');
        }
        if (this.#pending.size + this.#sources.size >= 4) {
            throw new RememberMeError('busy');
        }
        const id = String(++this.#sequence);
        const stream = new ManagementSourceTransfer(
            id,
            source,
            signal,
            (message) => this.#send(message),
            () => this.#sources.delete(id),
            () => this.#stop('timeout'),
            progress,
        );
        this.#sources.set(id, stream);
        this.#send({
            type: 'request',
            requestId: id,
            action: 'management/artifacts/recordings',
            fields: { auditlog: source },
        });
        if (signal.aborted) {
            stream.cancel();
        }
        return stream.ready;
    }
    async #request(
        action: string,
        fields: Record<string, string>,
        expected: number,
        maximum: number,
        signal?: AbortSignal,
        progress?: ProgressListener,
    ): Promise<ArtifactResponseImage> {
        if (!allowed.has(action) || 'slug' in fields) {
            throw new RememberMeError('unavailable');
        }
        if (signal?.aborted) {
            throw new RememberMeError('cancelled');
        }
        await this.#ready;
        if (signal?.aborted) {
            throw new RememberMeError('cancelled');
        }
        if (!this.connected()) {
            throw new RememberMeError('denied');
        }
        if (this.#pending.size + this.#sources.size >= 4) {
            throw new RememberMeError('busy');
        }
        const id = String(++this.#sequence);
        return new Promise((resolve, reject) => {
            let retired: ReturnType<typeof setTimeout> | undefined;
            const abort = () => {
                const entry = this.#pending.get(id);
                if (!entry || entry.aborted) {
                    return;
                }
                entry.aborted = true;
                entry.buffer.wipe();
                reject(new RememberMeError(signal?.aborted ? 'cancelled' : 'unavailable'));
                this.#send({ type: 'cancel', requestId: id });
                retired = setTimeout(() => {
                    if (this.#pending.has(id)) {
                        this.#stop('timeout');
                    }
                }, 5000);
            };
            // A live scan/transfer has no aggregate wall-clock deadline. Transport
            // liveness and bounded cancellation acknowledgement remain independent.
            const timer = streamingManagementAction(action) ? undefined : setTimeout(abort, 20000);
            this.#pending.set(id, {
                action,
                status: null,
                media: '',
                buffer: new ManagementResponseBuffer(maximum),
                length: 0,
                maximum,
                expected,
                resolve,
                reject,
                aborted: false,
                ...(progress ? { progress } : {}),
                retire: () => {
                    clearTimeout(timer);
                    clearTimeout(retired);
                    signal?.removeEventListener('abort', abort);
                },
            });
            signal?.addEventListener('abort', abort, { once: true });
            this.#send({ type: 'request', requestId: id, action, fields });
            if (signal?.aborted) {
                abort();
            }
        });
    }
    #send(value: unknown): void {
        try {
            const encoded = JSON.stringify(value);
            if (
                new TextEncoder().encode(encoded).byteLength > 16 << 10 ||
                this.#socket.bufferedAmount > 64 << 10
            ) {
                throw new Error();
            }
            this.#socket.send(encoded);
        } catch {
            this.#stop('input-limit');
        }
    }
    #message(data: unknown): void {
        if (!this.available()) {
            return;
        }
        if (data instanceof ArrayBuffer) {
            if (!this.connected() || data.byteLength < 9 || data.byteLength > 16 << 10) {
                throw new Error();
            }
            const id = new DataView(data).getBigUint64(0);
            if (id > BigInt(Number.MAX_SAFE_INTEGER)) {
                throw new Error();
            }
            const entry = this.#pending.get(String(id));
            const source = this.#sources.get(String(id));
            if (source) {
                source.append(new Uint8Array(data, 8));
                return;
            }
            if (!entry || entry.status === null) {
                throw new Error();
            }
            entry.length += data.byteLength - 8;
            if (entry.length > entry.maximum) {
                throw new Error();
            }
            if (!entry.aborted) {
                entry.buffer.append(new Uint8Array(data, 8));
                if (entry.action.startsWith('management/artifacts/')) {
                    entry.progress?.({ phase: 'receiving', completed: entry.length, total: -1 });
                }
            }
            return;
        }
        if (typeof data !== 'string' || new TextEncoder().encode(data).byteLength > 4096) {
            throw new Error();
        }
        const decoded = JSON.parse(data) as Record<string, unknown>;
        if (decoded?.type === 'ready') {
            const value = object(decoded, ['type', 'connectionId', 'keepAlive', 'capabilities']);
            if (
                this.#state.phase !== 'connecting' ||
                typeof value.connectionId !== 'string' ||
                !resourceID(value.connectionId)
            ) {
                throw new Error();
            }
            this.#policy = keepAlivePolicy(value.keepAlive) ?? defaultKeepAlive;
            this.#capabilities = managementCapabilities(value.capabilities);
            clearTimeout(this.#openTimer);
            this.#state = { phase: 'connected' };
            this.#resolveReady();
            this.#changed(this.#state);
            return;
        }
        if (!this.connected()) {
            throw new Error();
        }
        if (decoded?.type === 'keepalive') {
            const value = object(decoded, ['type', 'requestId', 'keepAlive']);
            const settings = this.#settings;
            if (!settings || value.requestId !== settings.id) {
                throw new Error();
            }
            this.#policy = keepAlivePolicy(value.keepAlive) ?? defaultKeepAlive;
            clearTimeout(settings.timer);
            this.#settings = null;
            settings.resolve(this.#policy);
            return;
        }
        if (typeof decoded?.requestId === 'string') {
            const source = this.#sources.get(decoded.requestId);
            if (source) {
                source.receive(decoded);
                return;
            }
        }
        if (
            !['progress', 'response', 'complete', 'canceled'].includes(String(decoded?.type)) ||
            typeof decoded.requestId !== 'string'
        ) {
            throw new Error();
        }
        const entry = this.#pending.get(decoded.requestId);
        if (!entry) {
            throw new Error();
        }
        if (decoded.type === 'progress') {
            const value = object(decoded, ['type', 'requestId', 'phase', 'completed', 'total']);
            if (!streamingManagementAction(entry.action) || entry.status !== null) {
                throw new Error();
            }
            const progress = remoteReadProgress({
                phase: value.phase,
                completed: value.completed,
                total: value.total,
            });
            if (!entry.aborted) {
                entry.progress?.(progress);
            }
            return;
        }
        if (decoded.type === 'response') {
            const value = object(decoded, ['type', 'requestId', 'status', 'contentType']);
            if (
                entry.status !== null ||
                !Number.isInteger(value.status) ||
                Number(value.status) < 200 ||
                Number(value.status) > 599 ||
                typeof value.contentType !== 'string'
            ) {
                throw new Error();
            }
            entry.status = Number(value.status);
            entry.media = value.contentType;
            return;
        }
        object(decoded, ['type', 'requestId']);
        if (
            decoded.type === 'canceled' ||
            entry.status === null ||
            entry.status !== entry.expected ||
            entry.aborted
        ) {
            let warming = false;
            if (
                decoded.type === 'complete' &&
                !entry.aborted &&
                entry.action === 'management/recordings/list' &&
                entry.expected === 200 &&
                entry.status === 503 &&
                entry.media === 'application/json; charset=utf-8' &&
                entry.length <= 256
            ) {
                const bytes = entry.buffer.assemble();
                try {
                    warming = isCatalogWarmupResponse(
                        JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)),
                    );
                } catch {
                    /* Unknown error bodies remain private and generic. */
                } finally {
                    new Uint8Array(bytes).fill(0);
                }
            }
            this.#pending.delete(decoded.requestId);
            entry.retire();
            entry.buffer.wipe();
            entry.reject(
                new RememberMeError(
                    decoded.type === 'canceled'
                        ? 'cancelled'
                        : warming
                          ? 'catalog-incomplete'
                          : entry.status === 401 || entry.status === 403
                            ? 'denied'
                            : entry.status === 404
                              ? 'not-found'
                              : entry.status === 429
                                ? 'rate-limited'
                                : 'unavailable',
                ),
            );
            return;
        }
        // Keep this entry reachable until allocation/copy has succeeded. The outer
        // protocol failure path must still reject it and unblock awaiting cleanup.
        const result = entry.buffer.assemble();
        this.#pending.delete(decoded.requestId);
        entry.retire();
        entry.resolve({ bytes: result, mediaType: entry.media, status: entry.status });
    }
    #stop(
        reason?: 'timeout' | 'protocol' | 'connection-lost' | 'input-limit' | 'access-required',
    ): void {
        if (!this.available()) {
            return;
        }
        this.#state = reason ? { phase: 'interrupted', reason } : { phase: 'disconnected' };
        this.#proof = null;
        clearTimeout(this.#openTimer);
        const failure = new RememberMeError('denied');
        this.#rejectReady(failure);
        for (const entry of this.#pending.values()) {
            entry.retire();
            entry.buffer.wipe();
            entry.reject(failure);
        }
        this.#pending.clear();
        for (const source of this.#sources.values()) {
            source.interrupt(failure);
        }
        this.#sources.clear();
        if (this.#settings) {
            clearTimeout(this.#settings.timer);
            this.#settings.reject(failure);
            this.#settings = null;
        }
        this.#socket.onopen = null;
        this.#socket.onmessage = null;
        this.#socket.onerror = null;
        this.#socket.onclose = null;
        try {
            this.#socket.close();
        } finally {
            this.#changed(this.#state);
        }
    }
}
