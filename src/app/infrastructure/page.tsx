import type { Metadata } from "next";
import { InfrastructureClient } from "@/components/InfrastructureClient";

export const metadata: Metadata = {
  title: "Docker & Open Ports",
};

export default function InfrastructurePage() {
  return <InfrastructureClient />;
}
