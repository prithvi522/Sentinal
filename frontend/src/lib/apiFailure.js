export function classifyApiFailure(error) {
  const status = error?.response?.status;

  if (status === 401) {
    return {
      state: 'SESSION_EXPIRED',
      message: 'Session expired. Please sign in again.',
      httpStatus: status,
    };
  }
  if (status === 403) {
    return {
      state: 'READ_ONLY',
      message: 'Read-only access. Contact your SentinelAI administrator to modify detector settings.',
      httpStatus: status,
    };
  }
  if (status === 422) {
    return {
      state: 'INVALID_CONFIGURATION',
      message: 'Configuration validation failed. Review the highlighted fields.',
      httpStatus: status,
    };
  }
  if (status === 404) {
    return {
      state: 'ROUTE_NOT_FOUND',
      message: 'The backend did not register this route (HTTP 404). Check the API target and backend version.',
      httpStatus: status,
    };
  }
  if (status && status >= 500) {
    return {
      state: 'BACKEND_UNAVAILABLE',
      message: 'Cannot retrieve detector status. Check backend connectivity.',
      httpStatus: status,
    };
  }
  if (status) {
    return {
      state: 'REQUEST_REJECTED',
      message: `The backend rejected this request (HTTP ${status}).`,
      httpStatus: status,
    };
  }

  return {
    state: 'BACKEND_UNREACHABLE',
    message: 'Cannot retrieve detector status. Check backend connectivity.',
    httpStatus: null,
  };
}
