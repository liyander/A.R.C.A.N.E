"use client";

import { CloudCogIcon } from "lucide-react";

import { ScanModule } from "@/components/scans/scan-page";
import type { ScanData } from "@/lib/api";

import { NewCloudReview } from "./_new-review";

function Looked({ data }: { data?: ScanData | null }) {
  if (!data?.account) return null;
  const counts = Object.entries(data.counts ?? {}).filter(([, n]) => n > 0);
  return (
    <p className="text-sm">
      <span className="break-all font-medium">{data.account}</span>
      {counts.length > 0 && (
        <span className="text-muted-foreground">. Looked at: {counts.map(([k, n]) => `${k} ${n}`).join(", ")}.</span>
      )}
    </p>
  );
}

export default function Page() {
  return (
    <ScanModule
      kind="cloud"
      icon={CloudCogIcon}
      title="Cloud review"
      about="Look over your own AWS, Azure, Google Cloud or Kubernetes: what is open to the internet, who may do too much, and how somebody could get from there to administrator."
      empty="ARCANE only reads settings. It refuses to send any request that could change something, and it never opens files, databases or secrets. Your keys stay in memory until the review ends, and nothing has to be installed."
      form={NewCloudReview}
      extra={(d) => <Looked data={d.scan.data} />}
    />
  );
}
