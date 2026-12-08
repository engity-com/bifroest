import { webcrypto } from 'node:crypto';
import { buildCommand } from './build-command.ts';

buildCommand('check-bun', [`--version=${process.versions.bun}`]);
// Check/warm the pinned runtime before concurrent Go package startup. The real
// Go/WebCrypto possession test still creates independent keys and must run;
// this preflight is neither its substitute nor a credential/export operation.
await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
    'sign',
    'verify',
]);
await webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
