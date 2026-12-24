"use client";

import { WaypointsIcon } from "lucide-react";

import { ScanModule } from "@/components/scans/scan-page";

import { AccessTable } from "./_access-table";
import { NewAPITest } from "./_new-test";

export default function Page() {
  return (
    <ScanModule
      kind="api"
      icon={WaypointsIcon}
      title="API testing"
      about="Give ARCANE the description of an API and a few of your accounts. It calls every operation as each of them and shows who can reach what."
      empty="Works with OpenAPI, Swagger, Postman and GraphQL. With two normal accounts it finds out whether one can read the data of the other. With an administrator besides, whether normal accounts reach the administrator's functions."
      form={NewAPITest}
      extra={(d) => <AccessTable data={d.scan.data} />}
    />
  );
}
