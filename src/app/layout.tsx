import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "AI Code Pre-Merge Security Scanner",
  description:
    "Detect hallucinated packages, hardcoded secrets, and unsafe patterns in AI-generated code before merge.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
