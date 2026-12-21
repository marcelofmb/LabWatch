import type { Metadata } from "next";
import { FirewallClient } from "@/components/FirewallClient";

export const metadata: Metadata = {
  title: "UFW Firewall Monitor",
};

export default function FirewallPage() {
  return <FirewallClient />;
}
