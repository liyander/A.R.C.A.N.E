"use client";

import * as React from "react";

import { useSearchParams } from "next/navigation";

import { AppsView } from "./apps";
import { RowsSkeleton } from "./shared";
import { Workspace } from "./workspace";

function MobileInner() {
  const id = Number(useSearchParams().get("app"));
  return Number.isInteger(id) && id > 0 ? <Workspace key={id} id={id} /> : <AppsView />;
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function MobilePage() {
  return (
    <React.Suspense fallback={<RowsSkeleton />}>
      <MobileInner />
    </React.Suspense>
  );
}
