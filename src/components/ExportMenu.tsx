"use client";

import { Download } from "lucide-react";
import { exportToCsv, exportToJson } from "@/lib/export";

interface ExportMenuProps {
  filename: string;
  rows: unknown[];
  columns?: Array<{ key: string; label: string }>;
  idPrefix?: string;
}

export function ExportMenu({
  filename,
  rows,
  columns,
  idPrefix = "export",
}: ExportMenuProps) {
  const disabled = rows.length === 0;

  return (
    <div
      className="inline-flex items-center rounded-lg bg-zinc-900/90 p-0.5 ring-1 ring-inset ring-zinc-800"
      role="group"
      aria-label={`Export ${filename}`}
    >
      <span className="inline-flex items-center gap-1 px-2 text-[11px] font-medium text-zinc-500">
        <Download className="h-3 w-3" />
        <span className="hidden sm:inline">Export</span>
      </span>
      <button
        id={`${idPrefix}-csv`}
        type="button"
        disabled={disabled}
        onClick={() =>
          exportToCsv(filename, rows as Array<Record<string, unknown>>, columns)
        }
        title={disabled ? "No rows to export" : `Export ${rows.length} rows as CSV`}
        className="rounded-md px-2 py-1 font-mono text-[11px] font-medium text-zinc-300 transition-colors hover:bg-zinc-800 hover:text-white cursor-pointer disabled:cursor-not-allowed disabled:opacity-40"
      >
        CSV
      </button>
      <button
        id={`${idPrefix}-json`}
        type="button"
        disabled={disabled}
        onClick={() => exportToJson(filename, rows)}
        title={disabled ? "No rows to export" : `Export ${rows.length} rows as JSON`}
        className="rounded-md px-2 py-1 font-mono text-[11px] font-medium text-zinc-300 transition-colors hover:bg-zinc-800 hover:text-white cursor-pointer disabled:cursor-not-allowed disabled:opacity-40"
      >
        JSON
      </button>
    </div>
  );
}
