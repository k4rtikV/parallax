export class ApiError extends Error {
  constructor(status, code, message) {
    super(message);

    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

export function sendApiError(res, status, code, message) {
  return res.status(status).json({
    error: {
      code,
      message,
    },
  });
}

export function apiErrorHandler(error, _req, res, next) {
  if (res.headersSent) {
    return next(error);
  }

  if (error instanceof ApiError) {
    if (error.code === 'HASHING_BUSY') {
      res.set('Retry-After', '2');
    }

    return sendApiError(res, error.status, error.code, error.message);
  }

  if (error.type === 'entity.parse.failed') {
    return sendApiError(res, 400, 'INVALID_JSON', 'The request contains invalid JSON.');
  }

  if (error.type === 'entity.too.large') {
    return sendApiError(
      res,
      413,
      'PAYLOAD_TOO_LARGE',
      'The request body exceeds the allowed size.',
    );
  }

  if (error.type === 'encoding.unsupported' || error.type === 'charset.unsupported') {
    return sendApiError(res, 415, 'UNSUPPORTED_ENCODING', 'The request encoding is not supported.');
  }

  if (error.type === 'request.aborted' || error.type === 'request.size.invalid') {
    return sendApiError(res, 400, 'INVALID_REQUEST', 'The request could not be processed.');
  }

  /*
   * Never log raw request bodies, database errors,
   * credentials, tokens or password hashes.
   */

  console.error('Unexpected API request failure.');

  return sendApiError(res, 500, 'INTERNAL_ERROR', 'An unexpected error occurred.');
}
