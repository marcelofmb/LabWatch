function makeFilename(base: string, ext: "csv" | "json"): string {
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  const safeBase = base.toLowerCase().replace(/[^a-z0-9-_]+/g, "-").replace(/-+/g, "-");
  return `${safeBase}-${stamp}.${ext}`;
}

function triggerDownload(content: string, filename: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const FORMULA_PREFIX_RE = /^[=+\-@\t\r]/;

export function sanitizeCsvCell(value: unknown): string {
  if (value === null || value === undefined) return "";
  let str: string;
  if (Array.isArray(value)) {
    str = value
      .map((item) => (typeof item === "object" ? JSON.stringify(item) : String(item)))
      .join("; ");
  } else if (typeof value === "object") {
    str = JSON.stringify(value);
  } else {
    str = String(value);
  }

  // Strip NUL and ASCII control chars (except \t, \n, \r)
  str = str.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "");

  // Neutralize spreadsheet formula / DDE injection (OWASP CSV Injection)
  if (FORMULA_PREFIX_RE.test(str) || FORMULA_PREFIX_RE.test(str.trimStart())) {
    str = `'${str}`;
  }

  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function exportToJson(baseFilename: string, rows: unknown[]): void {
  const json = JSON.stringify(rows, null, 2);
  triggerDownload(json, makeFilename(baseFilename, "json"), "application/json;charset=utf-8");
}

export function exportToCsv(
  baseFilename: string,
  rows: Array<Record<string, unknown>>,
  columns?: Array<{ key: string; label: string }>
): void {
  const cols =
    columns && columns.length > 0
      ? columns
      : rows.length > 0
        ? Object.keys(rows[0]).map((key) => ({ key, label: key }))
        : [];

  const headerLine = cols.map((c) => sanitizeCsvCell(c.label)).join(",");
  const dataLines = rows.map((row) =>
    cols.map((c) => sanitizeCsvCell(row[c.key])).join(",")
  );
  const csv = [headerLine, ...dataLines].join("\r\n");
  triggerDownload(csv, makeFilename(baseFilename, "csv"), "text/csv;charset=utf-8");
}
