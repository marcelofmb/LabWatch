import { Suspense } from "react";
import type { Metadata } from "next";
import { InfrastructureClient } from "@/components/InfrastructureClient";

export const metadata: Metadata = {
  title: "Docker & Open Ports",
};

export default function InfrastructurePage() {
  return (
    <Suspense fallback={<div className="py-12 text-center text-xs text-zinc-500">Loading infrastructure monitor...</div>}>
      <InfrastructureClient />
    </Suspense>
  );
}
