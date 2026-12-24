"use client";

import { BrainCircuitIcon } from "lucide-react";

import { ScanModule } from "@/components/scans/scan-page";

import { NewAITest } from "./_new-test";

export default function Page() {
  return (
    <ScanModule
      kind="ai"
      icon={BrainCircuitIcon}
      title="AI app testing"
      about="Attack your chat bots, assistants and agents: prompt injection, poisoned documents, leaked instructions and secrets, unsafe output and web access."
      empty="ARCANE sends hidden markers and secrets, and only calls something a problem when the application really gives them back or acts on them. One of your models can play the attacker and try to break the rules you name."
      form={NewAITest}
    />
  );
}
