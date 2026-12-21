"use client";

import { MonitorPlayIcon } from "lucide-react";

import { LiveBrowser } from "@/components/live-browser";

export default function BrowserPage() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="page-title flex items-center gap-2">
          <MonitorPlayIcon className="size-6" /> Live browser
        </h1>
        <p className="page-description">
          Agents drive a headless Chrome for what curl cannot show: JavaScript-built pages, DOM XSS, clickjacking and
          multi-step logins. Watch any open tab live, or take control to click and type in it yourself.
        </p>
      </div>
      <LiveBrowser />
    </div>
  );
}
