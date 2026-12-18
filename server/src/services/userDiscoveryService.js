import { usernameSchema, normalizeUsername } from '@parallax/shared';

import { USER_STATUS } from '../models/User.js';
import { ApiError } from '../errors/ApiError.js';

const SESSION_ID_PATTERN = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;

export function parseDiscoveryRequest(body, auth) {
  if (
    !body ||
    typeof body !== 'object' ||
    Array.isArray(body) ||
    Object.keys(body).length !== 2 ||
    !Object.hasOwn(body, 'username') ||
    !Object.hasOwn(body, 'sessionId')
  ) {
    throw new ApiError(
      400,
      'INVALID_DISCOVERY_REQUEST',
      'Provide an exact username and session ID.',
    );
  }

  const result = usernameSchema.safeParse(body.username);
  if (
    !result.success ||
    typeof body.sessionId !== 'string' ||
    !SESSION_ID_PATTERN.test(body.sessionId)
  ) {
    throw new ApiError(
      400,
      'INVALID_DISCOVERY_REQUEST',
      'Provide a valid exact username and session ID.',
    );
  }

  if (body.sessionId !== auth.sessionId) {
    throw new ApiError(409, 'SESSION_CHANGED', 'Your authenticated session has changed.');
  }

  return normalizeUsername(result.data);
}

export async function discoverUser(username, auth, userModel) {
  if (username === auth.user.username) return null;

  const user = await userModel
    .findOne({ username, status: USER_STATUS.ACTIVE })
    .select('_id username')
    .lean();

  if (!user || String(user._id) === auth.userId) return null;

  return { id: String(user._id), username: user.username };
}
