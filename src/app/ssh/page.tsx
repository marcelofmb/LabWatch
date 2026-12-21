import { Suspense } from "react";
import type { Metadata } from "next";
import { SshClient } from "@/components/SshClient";

export const metadata: Metadata = {
  title: "SSH & Auth Monitor",
};

export default function SshPage() {
  return (
    <Suspense fallback={<div className="py-12 text-center text-xs text-zinc-500">Loading SSH monitor...</div>}>
      <SshClient />
    </Suspense>
  );
}
