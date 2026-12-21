"use client";

import React, { createContext, useCallback, useContext, useEffect, useState } from "react";

export type AuthStatus = "checking" | "authenticated" | "unauthenticated" | "unconfigured";

interface SimulatorContextValue {
  enabled: boolean;
  toggling: boolean;
  tickCount: number;
  lastUpdated: Date | null;
  authStatus: AuthStatus;
  loginWithApiKey: (apiKey: string) => Promise<{ ok: boolean; error?: string }>;
  logout: () => Promise<void>;
  toggleSimulator: () => Promise<void>;
  triggerRefresh: () => void;
}

const SimulatorContext = createContext<SimulatorContextValue | null>(null);

export function SimulatorProvider({ children }: { children: React.ReactNode }) {
  const [enabled, setEnabled] = useState(false);
  const [toggling, setToggling] = useState(false);
  const [tickCount, setTickCount] = useState(0);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [authStatus, setAuthStatus] = useState<AuthStatus>("checking");

  useEffect(() => {
    let active = true;
    fetch("/api/auth/session", { cache: "no-store" })
      .then((res) => (res.ok ? res.json() : null))
      .then((data: { authenticated?: boolean; configured?: boolean } | null) => {
        if (!active) return;
        if (!data || data.configured === false) {
          setAuthStatus("unconfigured");
          return;
        }
        if (data.authenticated) {
          setAuthStatus("authenticated");
        } else {
          setAuthStatus("unauthenticated");
        }
      })
      .catch(() => {
        if (active) setAuthStatus("unauthenticated");
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (authStatus !== "authenticated") return;
    let active = true;
    fetch("/api/simulator", { cache: "no-store" })
      .then((res) => {
        if (res.status === 401 && active) {
          setAuthStatus("unauthenticated");
          setEnabled(false);
          return null;
        }
        return res.ok ? res.json() : null;
      })
      .then((data: { enabled?: boolean } | null) => {
        if (active && data && typeof data.enabled === "boolean") {
          setEnabled(data.enabled);
          setLastUpdated(new Date());
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [authStatus]);

  useEffect(() => {
    if (!enabled || authStatus !== "authenticated") return;
    let cancelled = false;
    const interval = setInterval(async () => {
      try {
        const res = await fetch("/api/simulator", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ tick: true }),
        });
        if (res.status === 401 && !cancelled) {
          setAuthStatus("unauthenticated");
          setEnabled(false);
          return;
        }
        if (res.ok && !cancelled) {
          setTickCount((c) => c + 1);
          setLastUpdated(new Date());
        }
      } catch {
        // Ignore transient network hiccups during simulation polling
      }
    }, 4000);

    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, [enabled, authStatus]);

  const loginWithApiKey = useCallback(async (apiKey: string) => {
    try {
      const res = await fetch("/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ apiKey }),
      });
      const json = (await res.json()) as { authenticated?: boolean; error?: string };
      if (!res.ok || !json.authenticated) {
        return { ok: false, error: json.error || "Authentication failed" };
      }
      setAuthStatus("authenticated");
      setTickCount((c) => c + 1);
      setLastUpdated(new Date());
      return { ok: true };
    } catch {
      return { ok: false, error: "Network error during authentication" };
    }
  }, []);

  const logout = useCallback(async () => {
    await fetch("/api/auth/session", { method: "DELETE" }).catch(() => {});
    setEnabled(false);
    setAuthStatus("unauthenticated");
  }, []);

  const toggleSimulator = useCallback(async () => {
    if (toggling || authStatus !== "authenticated") return;
    setToggling(true);
    const next = !enabled;
    try {
      const res = await fetch("/api/simulator", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled: next, tick: next }),
      });
      if (res.status === 401) {
        setAuthStatus("unauthenticated");
        setEnabled(false);
        return;
      }
      if (res.ok) {
        setEnabled(next);
        setTickCount((c) => c + 1);
        setLastUpdated(new Date());
      }
    } finally {
      setToggling(false);
    }
  }, [authStatus, enabled, toggling]);

  const triggerRefresh = useCallback(() => {
    setTickCount((c) => c + 1);
    setLastUpdated(new Date());
  }, []);

  return (
    <SimulatorContext.Provider
      value={{
        enabled,
        toggling,
        tickCount,
        lastUpdated,
        authStatus,
        loginWithApiKey,
        logout,
        toggleSimulator,
        triggerRefresh,
      }}
    >
      {children}
    </SimulatorContext.Provider>
  );
}

export function useSimulator() {
  const ctx = useContext(SimulatorContext);
  if (!ctx) {
    throw new Error("useSimulator must be used within SimulatorProvider");
  }
  return ctx;
}
