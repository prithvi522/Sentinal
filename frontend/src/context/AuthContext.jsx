import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { api, me } from '../lib/api';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  const refreshUser = useCallback(async () => {
    const token = localStorage.getItem('sentinel_token');
    if (!token) {
      setUser(null);
      return null;
    }

    api.defaults.headers.common.Authorization = `Bearer ${token}`;
    try {
      const profile = await me(token);
      setUser(profile);
      return profile;
    } catch (error) {
      localStorage.removeItem('sentinel_token');
      delete api.defaults.headers.common.Authorization;
      setUser(null);
      throw error;
    }
  }, []);

  useEffect(() => {
    let active = true;
    refreshUser()
      .catch(() => {})
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [refreshUser]);

  const loginUser = useCallback((token, profile) => {
    localStorage.setItem('sentinel_token', token);
    api.defaults.headers.common.Authorization = `Bearer ${token}`;
    setUser(profile || null);
  }, []);

  const logout = useCallback(() => {
    localStorage.removeItem('sentinel_token');
    delete api.defaults.headers.common.Authorization;
    setUser(null);
  }, []);

  const value = useMemo(
    () => ({
      user,
      loading,
      loginUser,
      setUser,
      logout,
      refreshUser,
    }),
    [user, loading, loginUser, logout, refreshUser]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
