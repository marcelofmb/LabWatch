import type { Metadata } from "next";
import { SshClient } from "@/components/SshClient";

export const metadata: Metadata = {
  title: "SSH & Auth Monitor",
};

export default function SshPage() {
  return <SshClient />;
}
