import {
  createContext,
  type ReactNode,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";

import { request } from "./api";
import type { User } from "./types";

interface AuthValue {
  token: string | null;
  user: User | null;
  loading: boolean;
  authenticate: (email: string, password: string, register?: boolean) => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthValue | null>(null);
const TOKEN_KEY = "pdfsentry_access_token";

export function AuthProvider({ children }: { children: ReactNode }) {
  const [token, setToken] = useState(() => sessionStorage.getItem(TOKEN_KEY));
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(Boolean(token));

  const logout = () => {
    sessionStorage.removeItem(TOKEN_KEY);
    setToken(null);
    setUser(null);
    setLoading(false);
  };

  useEffect(() => {
    const unauthorized = () => logout();
    window.addEventListener("pdfsentry:unauthorized", unauthorized);
    return () => window.removeEventListener("pdfsentry:unauthorized", unauthorized);
  }, []);

  useEffect(() => {
    if (!token) return;
    request<User>("/auth/me", {}, token)
      .then(setUser)
      .catch(logout)
      .finally(() => setLoading(false));
  }, [token]);

  async function authenticate(email: string, password: string, register = false) {
    const result = await request<{
      access_token: string;
      user: User;
    }>(`/auth/${register ? "register" : "login"}`, {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
    sessionStorage.setItem(TOKEN_KEY, result.access_token);
    setToken(result.access_token);
    setUser(result.user);
  }

  const value = useMemo(
    () => ({ token, user, loading, authenticate, logout }),
    [token, user, loading],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

// eslint-disable-next-line react-refresh/only-export-components
export function useAuth() {
  const value = useContext(AuthContext);
  if (!value) throw new Error("useAuth must be used inside AuthProvider");
  return value;
}
