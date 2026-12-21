"use client";

import { useState } from "react";
import { Check, Copy } from "lucide-react";

interface CopyCommandButtonProps {
  command: string;
  label: string;
  variant?: "default" | "danger" | "subtle";
  id?: string;
  title?: string;
}

export function CopyCommandButton({
  command,
  label,
  variant = "default",
  id,
  title,
}: CopyCommandButtonProps) {
  const [status, setStatus] = useState<"idle" | "copied" | "unsupported">("idle");

  const handleCopy = async () => {
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(command);
        setStatus("copied");
        window.setTimeout(() => setStatus("idle"), 2000);
        return;
      }
    } catch {
      // Clipboard API rejected (e.g., non-HTTPS LAN origin)
    }
    setStatus("unsupported");
    window.setTimeout(() => setStatus("idle"), 2500);
  };

  const baseCls =
    "inline-flex items-center gap-1.5 rounded-md px-2 py-1 font-mono text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap";

  const styleCls =
    status === "copied"
      ? "bg-emerald-500/15 text-emerald-300 ring-1 ring-inset ring-emerald-500/35"
      : status === "unsupported"
        ? "bg-amber-500/15 text-amber-300 ring-1 ring-inset ring-amber-500/35"
        : variant === "danger"
          ? "bg-red-500/10 text-red-300 ring-1 ring-inset ring-red-500/25 hover:bg-red-500/20"
          : variant === "subtle"
            ? "bg-zinc-900 text-zinc-300 ring-1 ring-inset ring-zinc-700/80 hover:bg-zinc-800 hover:text-zinc-100"
            : "bg-zinc-800/90 text-zinc-200 ring-1 ring-inset ring-zinc-700 hover:bg-zinc-700 hover:text-white";

  return (
    <button
      id={id}
      type="button"
      onClick={handleCopy}
      title={title ?? `Copy: ${command}`}
      className={`${baseCls} ${styleCls}`}
    >
      {status === "copied" ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
      {status === "copied" ? "Copied" : status === "unsupported" ? "Use Ctrl+C" : label}
    </button>
  );
}
