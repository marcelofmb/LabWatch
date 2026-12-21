import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import { SimulatorProvider } from "@/components/SimulatorContext";
import { AppShell } from "@/components/AppShell";
import "./globals.css";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-inter",
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-jetbrains-mono",
  display: "swap",
});

export const metadata: Metadata = {
  title: {
    default: "LabWatch — Home Lab & Linux Security Monitor",
    template: "%s | LabWatch",
  },
  description:
    "Self-hosted home lab and Linux security monitoring dashboard for SSH authentication, UFW firewall logs, Docker container health, and listening port drift detection.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html
      lang="en"
      className={`dark ${inter.variable} ${jetbrainsMono.variable}`}
    >
      <body className="min-h-screen bg-[#09090b] text-zinc-100 antialiased selection:bg-zinc-700 selection:text-zinc-50">
        <SimulatorProvider>
          <AppShell>{children}</AppShell>
        </SimulatorProvider>
      </body>
    </html>
  );
}
