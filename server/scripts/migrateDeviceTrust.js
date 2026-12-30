import { createInterface } from 'node:readline/promises';
import { createServer } from 'node:net';
import mongoose from 'mongoose';
import { getUserModel } from '../src/models/User.js';
import { getCryptoDeviceModel } from '../src/models/CryptoDevice.js';
import { createOfflineDeviceMigration } from '../src/services/deviceMigrationService.js';

// Intended for the local, development-only deployment. Reserve the exact API
// listen address while writing so it cannot be restarted on that address.
async function reserveApiPort(host, port) {
  const guard = createServer((socket) => socket.destroy());
  await new Promise((resolve, reject) => {
    guard.once('error', reject);
    guard.listen({ host, port, exclusive: true }, resolve);
  });
  return guard;
}

async function main() {
  const database = process.env.MONGODB_DB_NAME;
  const uri = process.env.MONGODB_URI;
  const host = process.env.HOST || '127.0.0.1';
  const port = Number(process.env.PORT || 5000);
  if (
    process.env.NODE_ENV !== 'development' ||
    !uri ||
    !database ||
    !/^[a-zA-Z0-9_-]{1,63}$/.test(database) ||
    /^(admin|local|config)$/i.test(database) ||
    !['127.0.0.1', 'localhost', '::1'].includes(host) ||
    !Number.isInteger(port) ||
    port < 1 ||
    port > 65535 ||
    !process.stdin.isTTY ||
    !process.stdout.isTTY
  ) {
    throw new Error(
      'This interactive tool requires the local development MongoDB and loopback API configuration.',
    );
  }

  const terminal = createInterface({ input: process.stdin, output: process.stdout });
  const connection = mongoose.createConnection();
  let guard;
  try {
    console.log('Legacy trust migration — development only');
    console.log('Target database:', database);
    console.log(
      'Use the known original browser you deliberately selected. Keep the developer server running for proof generation only.',
    );
    const username = (await terminal.question('Exact account username: ')).trim();
    const deviceId = (
      await terminal.question('Device ID shown in Settings → Encryption devices: ')
    ).trim();
    const fingerprint = (
      await terminal.question('Complete fingerprint from that same unlocked browser: ')
    )
      .replace(/[\s-]/g, '')
      .toUpperCase();
    await connection.openUri(uri, {
      dbName: database,
      autoCreate: false,
      autoIndex: false,
      maxPoolSize: 3,
      minPoolSize: 0,
      serverSelectionTimeoutMS: 10000,
    });
    const migration = createOfflineDeviceMigration({
      userModel: getUserModel(connection),
      deviceModel: getCryptoDeviceModel(connection),
      database,
    });
    const challenge = await migration.prepare({ username, deviceId, fingerprint });
    console.log(
      '\nCopy this complete JSON line into the migration proof form on the selected browser:',
    );
    console.log(JSON.stringify(challenge));
    console.log(
      '\nCopy the generated proof signature. Then STOP all API/dev server instances connected to this database, including other computers. Do not restart them until migration finishes.',
    );
    const signature = (await terminal.question('Paste the proof signature: ')).trim();
    console.log(
      'Only this explicitly selected active device will be authorized. No keys, device slots, browser data or history will be deleted.',
    );
    const confirmation = await terminal.question(
      'Confirm all API instances are stopped. Type MIGRATE ' + database + '/' + username + ': ',
    );
    if (confirmation !== 'MIGRATE ' + database + '/' + username)
      throw new Error('Migration cancelled; no changes made.');
    try {
      guard = await reserveApiPort(host, port);
    } catch {
      throw new Error(
        'Cannot reserve the local API port. Stop the dev server and retry with a fresh challenge.',
      );
    }
    const result = await migration.apply({ signature, confirmation });
    console.log('Migration committed. Authorized root:', result.rootDeviceId);
    console.log(
      'Restart the dev server, unlock the original browser and refresh Encryption devices.',
    );
  } finally {
    terminal.close();
    if (guard) await new Promise((resolve) => guard.close(resolve));
    await connection.close();
  }
}

main().catch((error) => {
  // Avoid printing database credentials, proof inputs or raw driver diagnostics.
  console.error(
    'Migration did not confirm success:',
    error.name === 'ApiError'
      ? error.message
      : ['MongooseServerSelectionError', 'MongoServerError', 'MongoNetworkError'].includes(
            error.name,
          )
        ? error.name
        : error.message.startsWith('This interactive tool') ||
            error.message.startsWith('Cannot reserve') ||
            error.message.startsWith('Migration cancelled')
          ? error.message
          : error.name,
  );
  console.error(
    'Do not automatically repeat a migration. Review the account authorization state first.',
  );
  process.exitCode = 1;
});
