export function classifyApiFailure(error) {
  const status = error?.response?.status;

  if (status === 401) {
    return {
      state: 'AUTHENTICATION_REQUIRED',
      message: 'The backend rejected the session (HTTP 401). Sign in again.',
      httpStatus: status,
    };
  }
  if (status === 403) {
    return {
      state: 'ACCESS_DENIED',
      message: 'The backend denied this request (HTTP 403). Check the signed-in role and permissions.',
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
  if (status >= 500) {
    return {
      state: 'BACKEND_ERROR',
      message: `The backend returned HTTP ${status}. Check its safe service logs.`,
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
    message: 'No HTTP response was received. Check the Vite API proxy and backend availability.',
    httpStatus: null,
  };
}
