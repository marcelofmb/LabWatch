import type { Metadata } from "next";
import { RulesClient } from "@/components/RulesClient";

export const metadata: Metadata = {
  title: "Detection Rules & Alerting",
};

export default function RulesPage() {
  return <RulesClient />;
}
