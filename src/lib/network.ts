const IPV4_PART = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
const IPV4_RE = new RegExp(`^${IPV4_PART}(?:\\.${IPV4_PART}){3}$`);
const IPV6_RE = /^[0-9a-fA-F:]{2,45}$/;

export function isValidIpLiteral(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 45) return false;
  if (IPV4_RE.test(trimmed)) return true;
  if (trimmed.includes(":") && IPV6_RE.test(trimmed)) {
    // Require at least two colons and at most one "::" compression
    const colons = trimmed.split(":").length - 1;
    const doubleColons = trimmed.split("::").length - 1;
    return colons >= 2 && doubleColons <= 1;
  }
  return false;
}

export function sanitizeControlChars(value: string, maxLen = 4096): string {
  // Strip ASCII control characters except tab/newline where harmless, always strip NUL and ANSI ESC
  const cleaned = value.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "");
  return cleaned.length > maxLen ? cleaned.slice(0, maxLen) : cleaned;
}

export function buildUfwDenyCommand(ip: string, insertFirst = false): string | null {
  const trimmed = ip.trim();
  if (!isValidIpLiteral(trimmed)) return null;
  return insertFirst
    ? `sudo ufw insert 1 deny from ${trimmed} to any`
    : `sudo ufw deny from ${trimmed} to any`;
}

export function buildFail2BanCommand(ip: string): string | null {
  const trimmed = ip.trim();
  if (!isValidIpLiteral(trimmed)) return null;
  return `sudo fail2ban-client set sshd banip ${trimmed}`;
}
