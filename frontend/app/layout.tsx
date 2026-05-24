import type { Metadata } from "next";

import "./globals.css";

export const metadata: Metadata = {
  title: "Phishing Email & URL Triage",
  description: "Offline heuristic phishing risk assessment for suspicious email and URLs.",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
