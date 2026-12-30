import express from 'express';

import helmet from 'helmet';

import { isDatabaseConnected } from './config/database.js';

import User from './models/User.js';

import { createAuthRouter } from './routes/authRoutes.js';

import { createCryptoRouter } from './routes/cryptoRoutes.js';
import { createConversationRouter } from './routes/conversationRoutes.js';
import { enforcementEnabled } from './services/deviceAuthorization.js';
import { createRealtimeInbox } from './services/realtimeInbox.js';

import { apiErrorHandler, sendApiError } from './errors/ApiError.js';

/* ========================================
   APPLICATION FACTORY
   ======================================== */

export function createApp({
  userModel = User,

  databaseConnected = isDatabaseConnected,
} = {}) {
  const app = express();

  const enforcement = enforcementEnabled();
  const isDevelopment = process.env.NODE_ENV === 'development';

  app.disable('x-powered-by');

  app.set('trust proxy', false);

  /* ======================================
     API SECURITY HEADERS
     ====================================== */

  app.use(
    '/api',

    helmet(
      isDevelopment
        ? {
            strictTransportSecurity: false,

            contentSecurityPolicy: {
              directives: {
                'upgrade-insecure-requests': null,
              },
            },
          }
        : {},
    ),
  );

  app.use('/api', (_req, res, next) => {
    res.set('Cache-Control', 'no-store');

    next();
  });

  /* ======================================
     HEALTH ENDPOINT
     ====================================== */

  app.get('/api/health', (_req, res) => {
    res.status(200).json({
      status: 'ok',

      service: 'parallax-api',
    });
  });

  /* ======================================
     READINESS ENDPOINT
     ====================================== */

  app.get('/api/ready', (_req, res) => {
    const connected = databaseConnected();

    res.status(connected ? 200 : 503).json({
      status: connected ? 'ready' : 'unavailable',

      database: connected ? 'connected' : 'disconnected',
    });
  });

  /* ======================================
     DEVELOPMENT API ROUTES
     ====================================== */

  /*
   * Authentication and cryptographic
   * registration remain development-only
   * until production hardening is complete.
   */

  if (isDevelopment) {
    app.use(
      '/api/auth',

      createAuthRouter({
        userModel,

        databaseConnected,
      }),
    );

    app.use(
      '/api/crypto',

      createCryptoRouter({
        userModel,
        enforcement,

        databaseConnected,
      }),
    );

    const realtime = createRealtimeInbox();
    app.locals.closeRealtimeInbox = realtime.closeAll;
    app.use(
      '/api/conversations',
      createConversationRouter({ userModel, databaseConnected, realtime, enforcement }),
    );
  }

  /* ======================================
     API NOT FOUND
     ====================================== */

  app.use('/api', (_req, res) =>
    sendApiError(
      res,

      404,

      'NOT_FOUND',

      'The requested endpoint does not exist.',
    ),
  );

  /* ======================================
     CENTRALIZED ERROR HANDLING
     ====================================== */

  app.use(apiErrorHandler);

  return app;
}

const app = createApp();

export default app;
