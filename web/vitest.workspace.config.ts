import { defineConfig } from 'vitest/config';

export default defineConfig({
    // Vitest calls its DOM-free API environment "node"; the runner and workers
    // execute with Bun via the explicit bun --bun invocation in package.json.
    test: { environment: 'node', include: ['test/**/*.node.test.ts'] },
});
