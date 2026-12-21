import { Suspense } from "react";
import { OverviewClient } from "@/components/OverviewClient";

export default function HomePage() {
  return (
    <Suspense fallback={<div className="py-12 text-center text-xs text-zinc-500">Loading overview...</div>}>
      <OverviewClient />
    </Suspense>
  );
}
