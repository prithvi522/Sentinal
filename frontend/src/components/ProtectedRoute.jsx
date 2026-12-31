import { useEffect, useState } from 'react';
import { Navigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { dashboardPathForRole, loginPathForRole } from '../lib/authPortals';

export default function ProtectedRoute({ children, requiredRole }) {
  const { user, loading, refreshUser } = useAuth();
  const [roleVerifiedUser, setRoleVerifiedUser] = useState(null);
  const [roleCheckLoading, setRoleCheckLoading] = useState(Boolean(requiredRole));

  useEffect(() => {
    let active = true;
    if (!requiredRole) {
      setRoleCheckLoading(false);
      setRoleVerifiedUser(null);
      return () => { active = false; };
    }

    if (loading) {
      setRoleCheckLoading(true);
      setRoleVerifiedUser(null);
      return () => { active = false; };
    }

    if (!user) {
      setRoleCheckLoading(false);
      setRoleVerifiedUser(null);
      return () => { active = false; };
    }

    setRoleCheckLoading(true);
    refreshUser()
      .then((profile) => { if (active) setRoleVerifiedUser(profile); })
      .catch(() => { if (active) setRoleVerifiedUser(null); })
      .finally(() => { if (active) setRoleCheckLoading(false); });
    return () => { active = false; };
  }, [requiredRole, loading, user?.id, user?.role, refreshUser]);

  if (loading || (requiredRole && user && roleCheckLoading)) {
    return <div className="min-h-screen grid place-items-center text-cyan">Authenticating secure channel...</div>;
  }

  if (!user) {
    return <Navigate to={loginPathForRole(requiredRole)} replace />;
  }

  const activeUser = requiredRole ? roleVerifiedUser : user;
  if (requiredRole && !activeUser) return <Navigate to={loginPathForRole(requiredRole)} replace />;
  if (requiredRole && activeUser.role !== requiredRole) {
    return <Navigate to={dashboardPathForRole(activeUser.role) || '/'} replace />;
  }

  return children;
}
