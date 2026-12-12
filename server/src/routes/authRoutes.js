import express from 'express';

import { registerAccount } from '../services/authService.js';

import {
  createRegistrationLimiter,
  requireDevelopmentOrigin,
  requireJson,
} from '../middleware/authSecurity.js';

import { ApiError } from '../errors/ApiError.js';

export function createAuthRouter({
  userModel,

  databaseConnected,
}) {
  const router = express.Router();

  const registrationLimiter = createRegistrationLimiter();

  router.post(
    '/register',

    requireDevelopmentOrigin,

    registrationLimiter,

    requireJson,

    express.json({
      limit: '8kb',

      strict: true,

      inflate: false,
    }),

    async (req, res) => {
      if (!databaseConnected()) {
        throw new ApiError(
          503,

          'DATABASE_UNAVAILABLE',

          'The account service is temporarily unavailable.',
        );
      }

      const user = await registerAccount(
        req.body,

        userModel,
      );

      /*
       * Registration creates an account only.
       * Session issuance will arrive in P3.3.
       */

      return res.status(201).json({
        message: 'Account created successfully.',

        user,
      });
    },
  );

  return router;
}
