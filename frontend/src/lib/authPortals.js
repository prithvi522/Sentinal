export function dashboardPathForRole(role) {
  if (role === 'admin') return '/admin/dashboard';
  if (role === 'analyst') return '/dashboard';
  return null;
}

export function loginPathForRole(role) {
  if (role === 'admin') return '/admin/login';
  if (role === 'analyst') return '/analyst/login';
  return '/';
}

export function roleMatchesPortal(portal, role) {
  return (portal === 'admin' || portal === 'analyst') && portal === role;
}

export function portalLoginPayload(portal, credentials) {
  if (portal !== 'admin' && portal !== 'analyst') {
    throw new TypeError('A valid authentication portal is required.');
  }
  return { ...credentials, portal };
}
