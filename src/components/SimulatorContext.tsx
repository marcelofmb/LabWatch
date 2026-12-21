"use client";

import React, { createContext, useCallback, useContext, useEffect, useState } from "react";

interface SimulatorContextValue {
  enabled: boolean;
  toggling: boolean;
  tickCount: number;
  lastUpdated: Date | null;
  toggleSimulator: () => Promise<void>;
  triggerRefresh: () => void;
}

const SimulatorContext = createContext<SimulatorContextValue | null>(null);

export function SimulatorProvider({ children }: { children: React.ReactNode }) {
  const [enabled, setEnabled] = useState(false);
  const [toggling, setToggling] = useState(false);
  const [tickCount, setTickCount] = useState(0);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);

  useEffect(() => {
    let active = true;
    fetch("/api/simulator", { cache: "no-store" })
      .then((res) => (res.ok ? res.json() : null))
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
  }, []);

  useEffect(() => {
    if (!enabled) return;
    let cancelled = false;
    const interval = setInterval(async () => {
      try {
        const res = await fetch("/api/simulator", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ tick: true }),
        });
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
  }, [enabled]);

  const toggleSimulator = useCallback(async () => {
    if (toggling) return;
    setToggling(true);
    const next = !enabled;
    try {
      const res = await fetch("/api/simulator", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled: next, tick: next }),
      });
      if (res.ok) {
        setEnabled(next);
        setTickCount((c) => c + 1);
        setLastUpdated(new Date());
      }
    } finally {
      setToggling(false);
    }
  }, [enabled, toggling]);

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
