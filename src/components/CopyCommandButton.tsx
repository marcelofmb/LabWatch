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
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(command);
      } else {
        throw new Error("Clipboard API unavailable");
      }
    } catch {
      const textarea = document.createElement("textarea");
      textarea.value = command;
      textarea.style.position = "fixed";
      textarea.style.left = "-9999px";
      document.body.appendChild(textarea);
      textarea.focus();
      textarea.select();
      document.execCommand("copy");
      document.body.removeChild(textarea);
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 2000);
  };

  const baseCls =
    "inline-flex items-center gap-1.5 rounded-md px-2 py-1 font-mono text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap";

  const styleCls = copied
    ? "bg-emerald-500/15 text-emerald-300 ring-1 ring-inset ring-emerald-500/35"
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
      {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
      {copied ? "Copied" : label}
    </button>
  );
}
