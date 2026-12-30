// Run every database-independent Node test, including newly added suites.
// Integration tests deliberately require a separate, explicitly configured database.
import { readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = fileURLToPath(new URL('../../', import.meta.url));
const files = ['client/tests', 'server/tests', 'shared/tests'].flatMap((directory) =>
  readdirSync(path.join(root, directory), { recursive: true })
    .filter((name) => name.endsWith('.test.js') && !name.endsWith('.integration.test.js'))
    .map((name) => path.join(directory, name)),
);
if (files.length === 0) throw new Error('No offline tests found');
const result = spawnSync(process.execPath, ['--test', ...files.sort()], {
  cwd: root,
  stdio: 'inherit',
});
if (result.error) throw result.error;
process.exitCode = result.status ?? 1;
