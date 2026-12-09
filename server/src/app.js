import express from 'express';
import { isDatabaseConnected } from './config/database.js';

const app = express();

app.disable('x-powered-by');

app.get('/api/health', (_req, res) => {
  res.status(200).json({
    status: 'ok',
    service: 'parallax-api',
  });
});

app.get('/api/ready', (_req, res) => {
  const databaseConnected = isDatabaseConnected();

  res.status(databaseConnected ? 200 : 503).json({
    status: databaseConnected ? 'ready' : 'unavailable',
    database: databaseConnected ? 'connected' : 'disconnected',
  });
});

export default app;
