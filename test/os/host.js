// Sandbox host that runs in a container without network access (test/os/compose.yaml).
import { fileURLToPath } from 'node:url';
import { startSandboxHost } from '../../src/isolation/remote.js';

await startSandboxHost({
  socketPath: '/run/lootless/host.sock',
  appDir: fileURLToPath(new URL('../fixtures/', import.meta.url)),
});
