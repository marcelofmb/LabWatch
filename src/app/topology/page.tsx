import { Suspense } from "react";
import type { Metadata } from "next";
import { TopologyClient } from "@/components/TopologyClient";

export const metadata: Metadata = {
  title: "Topology & Attack Map",
};

export default function TopologyPage() {
  return (
    <Suspense fallback={<div className="py-12 text-center text-xs text-zinc-500">Loading topology map...</div>}>
      <TopologyClient />
    </Suspense>
  );
}
