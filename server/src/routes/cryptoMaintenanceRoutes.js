import express from 'express';

import { rateLimit } from 'express-rate-limit';

import { requireDevelopmentOrigin, requireJson } from '../middleware/authSecurity.js';

import { createDeviceProofStore } from '../security/deviceProof.js';

import { getCryptoKeyInventory, replenishCryptoKeys } from '../services/cryptoKeyInventory.js';

import { ApiError, sendApiError } from '../errors/ApiError.js';

const DEVICE_PATTERN = /^[A-F0-9]{32}$/;

const NONCE_PATTERN = /^[A-Za-z0-9_-]{43}$/;

function invalidRequest() {
  return new ApiError(
    400,
    'INVALID_CRYPTO_MAINTENANCE',
    'The cryptographic maintenance request is invalid.',
  );
}

function exactFields(value, fields) {
  return (
    value !== null &&
    typeof value === 'object' &&
    !Array.isArray(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

function getScope(req) {
  const deviceId = req.params.deviceId;

  if (!DEVICE_PATTERN.test(deviceId)) {
    throw invalidRequest();
  }

  if (req.body?.sessionId !== req.auth.sessionId) {
    throw new ApiError(409, 'SESSION_CHANGED', 'Your authenticated session has changed.');
  }

  return {
    accountId: req.auth.userId,

    deviceId,

    sessionId: req.auth.sessionId,
  };
}

export function createCryptoMaintenanceRouter({ requireAuth, deviceModel, authorization }) {
  const router = express.Router();

  const proofs = createDeviceProofStore();

  const parseBody = express.json({
    limit: '256kb',
    strict: true,
    inflate: false,
  });

  const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,

    limit: 60,

    standardHeaders: 'draft-8',
    legacyHeaders: false,

    passOnStoreError: false,

    keyGenerator(req) {
      return req.auth.userId;
    },

    handler(_req, res) {
      return sendApiError(
        res,
        429,
        'CRYPTO_RATE_LIMITED',
        'Too many cryptographic maintenance requests.',
      );
    },
  });

  const writeBoundary = [requireDevelopmentOrigin, requireAuth, limiter, requireJson, parseBody];

  /* ======================================
     ISSUE SINGLE-USE DEVICE CHALLENGE
     ====================================== */

  router.post(
    '/devices/:deviceId/inventory/challenge',

    ...writeBoundary,

    async (req, res) => {
      if (!exactFields(req.body, ['sessionId'])) {
        throw invalidRequest();
      }

      const scope = getScope(req);

      const inventory = await getCryptoKeyInventory({
        userId: scope.accountId,

        deviceId: scope.deviceId,

        model: deviceModel,
      });

      const nonce = proofs.issue(
        scope,

        inventory.fallbackKeyId,
      );

      const publicationAllowed = authorization?.enabled
        ? await authorization.canUse(scope.accountId, scope.deviceId)
        : true;
      return res.status(200).json({
        nonce,
        inventory,
        ...(authorization?.enabled ? { enforced: true, publicationAllowed } : {}),
      });
    },
  );

  /* ======================================
     VERIFY PROOF AND MAINTAIN INVENTORY
     ====================================== */

  router.post(
    '/devices/:deviceId/inventory/maintenance',

    ...writeBoundary,

    async (req, res) => {
      if (!exactFields(req.body, ['sessionId', 'nonce', 'upload', 'signature'])) {
        throw invalidRequest();
      }

      const scope = getScope(req);

      const { nonce, upload, signature } = req.body;

      if (
        typeof nonce !== 'string' ||
        !NONCE_PATTERN.test(nonce) ||
        typeof upload !== 'string' ||
        typeof signature !== 'string'
      ) {
        throw invalidRequest();
      }

      /*
       * Obtain the registered device key
       * from the authenticated account's
       * server-side device record.
       */

      const device = await deviceModel
        .findOne({
          userId: scope.accountId,

          deviceId: scope.deviceId,
          status: 'pending',
        })
        .select('signingKey')
        .lean();

      if (!device) {
        throw new ApiError(
          404,
          'CRYPTO_DEVICE_NOT_FOUND',
          'The cryptographic device was not found.',
        );
      }

      const { expectedFallbackId } = proofs.consume({
        scope,
        nonce,
        upload,
        signature,

        signingKey: device.signingKey,
      });

      let payload;

      try {
        payload = JSON.parse(upload);
      } catch {
        throw invalidRequest();
      }

      /*
       * A null payload proves possession
       * without modifying the key inventory.
       *
       * A non-null payload additionally
       * requires signed prekey validation.
       */

      // Read-only possession proof stays available for enrollment. Initial
      // registration is separate; only authorized devices may publish more keys.
      if (payload !== null)
        await authorization?.assertSource(scope.accountId, scope.deviceId, device);
      const inventory =
        payload === null
          ? await getCryptoKeyInventory({
              userId: scope.accountId,

              deviceId: scope.deviceId,

              model: deviceModel,
            })
          : await replenishCryptoKeys({
              userId: scope.accountId,

              deviceId: scope.deviceId,

              payload,

              expectedFallbackId,

              model: deviceModel,
            });

      return res.status(200).json({
        inventory,

        one_time_key_counts: {
          signed_curve25519: inventory.availableOneTimeKeys,
        },
      });
    },
  );

  return router;
}
