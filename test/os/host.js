// 네트워크 없는 컨테이너에서 실행되는 샌드박스 호스트 (test/os/compose.yaml).
import { fileURLToPath } from 'node:url';
import { startSandboxHost } from '../../src/isolation/remote.js';

await startSandboxHost({
  socketPath: '/run/lootless/host.sock',
  appDir: fileURLToPath(new URL('../fixtures/', import.meta.url)),
});
