import express from 'express';

import helmet from 'helmet';

import { isDatabaseConnected } from './config/database.js';

import User from './models/User.js';

import { createAuthRouter } from './routes/authRoutes.js';

import { apiErrorHandler, sendApiError } from './errors/ApiError.js';

/* ========================================
   APPLICATION FACTORY
   ======================================== */

export function createApp({
  userModel = User,

  databaseConnected = isDatabaseConnected,
} = {}) {
  const app = express();

  const isDevelopment = process.env.NODE_ENV === 'development';

  app.disable('x-powered-by');

  /*
   * Do not trust arbitrary proxy headers.
   * Production proxy configuration is deferred.
   */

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

  /* Prevent caching of API responses. */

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
     DEVELOPMENT AUTHENTICATION ROUTES
     ====================================== */

  /*
   * Public registration remains unavailable
   * until the complete security architecture
   * has been implemented and audited.
   */

  if (isDevelopment) {
    app.use(
      '/api/auth',

      createAuthRouter({
        userModel,

        databaseConnected,
      }),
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
