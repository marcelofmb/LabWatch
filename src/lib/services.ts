const PORT_SERVICE_MAP: Record<number, string> = {
  21: "FTP",
  22: "SSH",
  23: "Telnet",
  25: "SMTP",
  53: "DNS",
  67: "DHCP",
  68: "DHCP",
  80: "HTTP",
  123: "NTP",
  139: "NetBIOS",
  443: "HTTPS",
  445: "SMB",
  514: "Syslog",
  1883: "MQTT",
  2049: "NFS",
  2375: "Docker API",
  2376: "Docker TLS",
  3000: "Grafana/Web",
  3001: "Uptime Kuma",
  3100: "Loki",
  3306: "MySQL",
  3389: "RDP",
  4444: "Unknown/Shell",
  5000: "Registry",
  5353: "mDNS",
  5432: "PostgreSQL",
  5900: "VNC",
  6379: "Redis",
  6443: "Kubernetes API",
  8000: "HTTP-Alt",
  8006: "Proxmox VE",
  8080: "HTTP-Alt",
  8123: "Home Assistant",
  8443: "HTTPS-Alt",
  8888: "Debug/HTTP",
  9000: "Portainer",
  9001: "Portainer Agent",
  9090: "Prometheus",
  9099: "Custom/Python",
  9100: "Node Exporter",
  9200: "Elasticsearch",
  9443: "Portainer TLS",
  51820: "WireGuard",
};

export function getServiceName(port: number): string {
  return PORT_SERVICE_MAP[port] ?? "Unknown";
}

export function isExposedAllInterfaces(bindAddress: string): boolean {
  const normalized = bindAddress.trim();
  return (
    normalized === "0.0.0.0" ||
    normalized === "::" ||
    normalized === "[::]" ||
    normalized === "*"
  );
}
