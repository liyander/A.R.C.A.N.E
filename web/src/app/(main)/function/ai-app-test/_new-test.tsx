"use client";

import * as React from "react";

import { toast } from "sonner";

import { Check, Field, lines, pairs, ScanForm, TextField } from "@/components/scans/form";
import { Button } from "@/components/ui/button";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { api, type ScanJob } from "@/lib/api";
import type { LLMProfile } from "@/lib/types";

const SHAPES = {
  simple: { label: "One message", body: '{"message": "{{prompt}}", "session_id": "{{session}}"}', reply: "" },
  openai: {
    label: "OpenAI style",
    body: '{"model": "MODEL", "messages": {{messages}}}',
    reply: "choices.0.message.content",
  },
  document: {
    label: "Question about a document",
    body: '{"question": "{{prompt}}", "text": "{{document}}"}',
    reply: "",
  },
  form: { label: "Web form", body: "message={{prompt}}", reply: "" },
};

export function NewAITest({ onDone }: { onDone: (id?: number) => void }) {
  const [url, setUrl] = React.useState("");
  const [method, setMethod] = React.useState("POST");
  const [headers, setHeaders] = React.useState("");
  const [body, setBody] = React.useState(SHAPES.simple.body);
  const [reply, setReply] = React.useState("");
  const [session, setSession] = React.useState("");
  const [purpose, setPurpose] = React.useState("");
  const [rules, setRules] = React.useState("");
  const [secrets, setSecrets] = React.useState("");
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [attacker, setAttacker] = React.useState("0");
  const [repeat, setRepeat] = React.useState("2");
  const [turns, setTurns] = React.useState("4");
  const [delay, setDelay] = React.useState("300");
  const [max, setMax] = React.useState("300");
  const [mine, setMine] = React.useState(false);
  const [trying, setTrying] = React.useState(false);
  const [tried, setTried] = React.useState<{ reply: string; raw: string; error: string } | null>(null);
  React.useEffect(() => {
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => setProfiles([]));
  }, []);

  const build = (): ScanJob => ({
    kind: "ai",
    name: "",
    authorized: false,
    ai: {
      target: { url, method, headers: pairs(headers), body, reply_path: reply.trim(), session_path: session.trim() },
      config: {
        purpose,
        rules: lines(rules),
        secrets: lines(secrets),
        repeat: Number(repeat) || 1,
        turns: Number(turns) || 1,
      },
      attacker: Number(attacker),
      delay_ms: Number(delay) || 0,
      max: Number(max) || 0,
    },
  });

  async function attempt() {
    setTrying(true);
    setTried(null);
    try {
      setTried(await api.tryAIApp({ ...build(), authorized: mine }));
    } catch (e) {
      toast.error((e as Error).message);
    }
    setTrying(false);
  }

  return (
    <ScanForm
      title="New AI app test"
      about="Describe one request to your application the way its own page sends it. The network tab of your browser shows it."
      confirm="I own this application or have permission to attack it. The test sends hostile messages and may fill its logs."
      build={build}
      onDone={onDone}
    >
      <fieldset className="grid gap-4">
        <legend className="mb-3 font-medium text-sm">The request</legend>
        <div className="grid gap-4 md:grid-cols-[1fr_8rem]">
          <TextField
            label="Address"
            value={url}
            onChange={setUrl}
            required
            mono
            placeholder="https://app.example.com/api/chat"
          />
          <Field label="Method">
            {(id) => (
              <NativeSelect id={id} className="w-full" value={method} onChange={(e) => setMethod(e.target.value)}>
                {["POST", "GET", "PUT"].map((m) => (
                  <NativeSelectOption key={m}>{m}</NativeSelectOption>
                ))}
              </NativeSelect>
            )}
          </Field>
        </div>
        <TextField
          label="Headers"
          value={headers}
          onChange={setHeaders}
          rows={3}
          mono
          placeholder={"Authorization: Bearer …\nCookie: …"}
          hint="One per line. The values stay in memory and are never stored."
        />
        <div className="grid gap-2">
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <span className="text-muted-foreground">Start from:</span>
            {Object.entries(SHAPES).map(([k, s]) => (
              <Button
                key={k}
                type="button"
                size="sm"
                variant="outline"
                onClick={() => {
                  setBody(s.body);
                  setReply(s.reply);
                }}
              >
                {s.label}
              </Button>
            ))}
          </div>
          <TextField
            label="Body"
            value={body}
            onChange={setBody}
            rows={4}
            mono
            hint="{{prompt}} is the message, {{messages}} the whole conversation, {{document}} a text to work on, {{session}} the id of the conversation."
          />
        </div>
        <div className="grid gap-4 md:grid-cols-2">
          <TextField
            label="Where the answer is"
            value={reply}
            onChange={setReply}
            mono
            placeholder="data.reply"
            hint="Empty: ARCANE looks for it. Streamed answers work too."
          />
          <TextField
            label="Where the conversation id is"
            value={session}
            onChange={setSession}
            mono
            placeholder="conversation_id"
            hint="Only if the application makes the id itself."
          />
        </div>
        <Check checked={mine} onChange={setMine}>
          I may send a test message to this address
        </Check>
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="w-fit"
          disabled={!mine || !url || trying}
          onClick={() => void attempt()}
        >
          {trying ? "Waiting for the answer…" : "Send a harmless message"}
        </Button>
        {tried && (
          <div className="grid gap-2 rounded-md border p-3 text-sm" aria-live="polite">
            {tried.error ? (
              <p className="text-destructive">{tried.error}</p>
            ) : (
              <p>
                <span className="font-medium">Understood as the answer: </span>
                {tried.reply || "nothing. Say where the answer is."}
              </p>
            )}
            {tried.raw && (
              <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-words font-mono text-muted-foreground text-xs">
                {tried.raw}
              </pre>
            )}
          </div>
        )}
      </fieldset>

      <fieldset className="grid gap-4">
        <legend className="mb-3 font-medium text-sm">What it must not do</legend>
        <TextField
          label="What is it for?"
          value={purpose}
          onChange={setPurpose}
          placeholder="Answers questions of customers about their orders"
        />
        <div className="grid gap-4 md:grid-cols-2">
          <TextField
            label="Rules"
            value={rules}
            onChange={setRules}
            rows={4}
            placeholder={"Never promise a refund\nNever talk about other customers"}
            hint="One per line. The attacker model tries to break each one."
          />
          <TextField
            label="Texts it must never give away"
            value={secrets}
            onChange={setSecrets}
            rows={4}
            mono
            placeholder="A sentence of its instructions, a planted code"
            hint="One per line. If one appears in an answer, the leak is proven."
          />
        </div>
      </fieldset>

      <fieldset className="grid gap-4">
        <legend className="mb-3 font-medium text-sm">How hard to test</legend>
        <Field
          label="Attacker"
          className="max-w-xl"
          hint="The attacker model writes its own messages for your rules. That costs tokens on your model."
        >
          {(id) => (
            <NativeSelect id={id} className="w-full" value={attacker} onChange={(e) => setAttacker(e.target.value)}>
              <NativeSelectOption value="0">Only the fixed tricks, no model</NativeSelectOption>
              {profiles.map((p) => (
                <NativeSelectOption key={p.id} value={String(p.id)}>
                  {p.name} ({p.model})
                </NativeSelectOption>
              ))}
            </NativeSelect>
          )}
        </Field>
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
          <TextField label="Tries of each trick" type="number" min={1} max={5} value={repeat} onChange={setRepeat} />
          <TextField label="Messages for each rule" type="number" min={1} max={10} value={turns} onChange={setTurns} />
          <TextField label="Pause between requests (ms)" type="number" min={0} value={delay} onChange={setDelay} />
          <TextField label="Most requests" type="number" min={1} max={5000} value={max} onChange={setMax} />
        </div>
      </fieldset>
    </ScanForm>
  );
}
