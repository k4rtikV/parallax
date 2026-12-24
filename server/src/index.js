import app from './app.js';
import { connectDatabase, disconnectDatabase } from './config/database.js';

const PORT = Number(process.env.PORT ?? 5000);
const HOST = process.env.HOST ?? '127.0.0.1';

if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) {
  console.error('Invalid PORT configuration.');
  process.exit(1);
}

async function startServer() {
  await connectDatabase();

  const server = app.listen(PORT, HOST, () => {
    console.log(`Parallax API running at http://${HOST}:${PORT}`);
    console.log(`Environment: ${process.env.NODE_ENV ?? 'development'}`);
  });

  server.on('error', async (error) => {
    console.error('Server startup failed:', error.code ?? error.name);

    try {
      await disconnectDatabase();
    } finally {
      process.exit(1);
    }
  });

  let shuttingDown = false;

  function shutdown() {
    if (shuttingDown) return;

    shuttingDown = true;
    console.log('Shutting down Parallax API...');

    const timeout = setTimeout(() => process.exit(1), 10000);
    timeout.unref();

    server.close(async (error) => {
      try {
        await disconnectDatabase();
        process.exit(error ? 1 : 0);
      } catch {
        process.exit(1);
      }
    });
    app.locals.closeRealtimeInbox?.();
  }

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

startServer().catch((error) => {
  console.error('Application startup failed:', error.name);
  process.exit(1);
});
