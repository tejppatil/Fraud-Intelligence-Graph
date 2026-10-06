import type { Metadata } from "next";
import { IBM_Plex_Sans, JetBrains_Mono, Space_Grotesk } from "next/font/google";
import Shell from "@/components/Shell";
import SignInGate from "@/components/SignInGate";
import "./globals.css";

/* The three VIGILO faces, self-hosted.
 *
 * `next/font` downloads them at build time and serves them from this origin.
 * A plain `@import` from fonts.googleapis.com was the first attempt and it was
 * silently dropped during CSS compilation -- the families were declared but
 * never fetched, so every screen quietly fell back to system-ui.
 *
 * Self-hosting also matters for how this is demonstrated: the workbench is
 * opened on a local network, and a phone or laptop with no route to the
 * internet would otherwise render the whole product in the wrong typeface. */
const display = Space_Grotesk({
  subsets: ["latin"],
  weight: ["400", "500", "600", "700"],
  variable: "--font-display",
  display: "swap",
});

const body = IBM_Plex_Sans({
  subsets: ["latin"],
  weight: ["400", "500", "600"],
  variable: "--font-body",
  display: "swap",
});

const mono = JetBrains_Mono({
  subsets: ["latin"],
  weight: ["400", "500", "600"],
  variable: "--font-mono",
  display: "swap",
});

export const metadata: Metadata = {
  title: "VIGILO — Fraud Intelligence Graph",
  description:
    "Temporal graph platform for network-level fraud investigation: money tracing, cross-modal network discovery and explainable investigation priorities.",
};

export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    <html
      lang="en"
      className={`${display.variable} ${body.variable} ${mono.variable}`}
    >
      <body className="antialiased">
        <SignInGate>
          <Shell>{children}</Shell>
        </SignInGate>
      </body>
    </html>
  );
}
