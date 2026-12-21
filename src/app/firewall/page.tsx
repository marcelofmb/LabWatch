import { Suspense } from "react";
import type { Metadata } from "next";
import { FirewallClient } from "@/components/FirewallClient";

export const metadata: Metadata = {
  title: "UFW Firewall Monitor",
};

export default function FirewallPage() {
  return (
    <Suspense fallback={<div className="py-12 text-center text-xs text-zinc-500">Loading firewall monitor...</div>}>
      <FirewallClient />
    </Suspense>
  );
}
