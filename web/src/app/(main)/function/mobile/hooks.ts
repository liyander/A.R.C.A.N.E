"use client";

import * as React from "react";

import { startVisiblePolling } from "@/lib/visible-polling";

export interface Resource<T> {
  data: T | null;
  /** Set when the last load failed. Older data, if any, stays in `data`. */
  error: Error | null;
  loading: boolean;
  reload: () => void;
  /** Replaces the data with a newer answer, such as the result of an action. */
  set: (data: T) => void;
}

/**
 * Loads `key`, and again every `everyMs` while the page is visible (0 = once).
 * A null key loads nothing. Answers that were already on their way when `set`
 * was called are dropped, so a slow poll cannot undo what an action returned.
 */
export function useResource<T>(key: string | null, load: () => Promise<T>, everyMs = 0): Resource<T> {
  const [state, setState] = React.useState<{ key: string | null; data: T | null; error: Error | null }>({
    key: null,
    data: null,
    error: null,
  });
  const [round, setRound] = React.useState(0);
  const latest = React.useRef(load);
  const generation = React.useRef(0);
  React.useEffect(() => {
    latest.current = load;
  });

  // biome-ignore lint/correctness/useExhaustiveDependencies: `round` is the retry trigger.
  React.useEffect(() => {
    if (key === null) return;
    let live = true;
    const run = async () => {
      const mine = generation.current;
      try {
        const data = await latest.current();
        if (live && mine === generation.current) setState({ key, data, error: null });
      } catch (e) {
        if (live && mine === generation.current)
          setState((s) => ({ key, data: s.key === key ? s.data : null, error: e as Error }));
      }
    };
    if (everyMs > 0) {
      const stop = startVisiblePolling(run, everyMs);
      return () => {
        live = false;
        stop();
      };
    }
    void run();
    return () => {
      live = false;
    };
  }, [key, everyMs, round]);

  const reload = React.useCallback(() => setRound((n) => n + 1), []);
  const set = React.useCallback(
    (data: T) => {
      generation.current++;
      setState({ key, data, error: null });
    },
    [key],
  );

  const current = key !== null && state.key === key;
  return {
    data: current ? state.data : null,
    error: current ? state.error : null,
    loading: key !== null && (!current || (state.data === null && state.error === null)),
    reload,
    set,
  };
}

export function useDebounced<T>(value: T, ms = 300): T {
  const [settled, setSettled] = React.useState(value);
  React.useEffect(() => {
    const t = window.setTimeout(() => setSettled(value), ms);
    return () => window.clearTimeout(t);
  }, [value, ms]);
  return settled;
}

/**
 * For dialogs opened from state instead of a trigger: remembers what had the
 * focus and gives it back. Pass the result to the content's `onCloseAutoFocus`.
 */
export function useReturnFocus(open: boolean) {
  const from = React.useRef<HTMLElement | null>(null);
  React.useLayoutEffect(() => {
    if (!open) return;
    const active = document.activeElement as HTMLElement | null;
    // A menu item is gone by then, so its menu button gets the focus.
    const menu = active?.closest("[role=menu]")?.getAttribute("aria-labelledby");
    from.current = menu ? document.getElementById(menu) : active;
  }, [open]);
  return React.useCallback((e: Event) => {
    e.preventDefault();
    from.current?.focus();
  }, []);
}

export function usePageVisible() {
  const [visible, setVisible] = React.useState(true);
  React.useEffect(() => {
    const on = () => setVisible(document.visibilityState === "visible");
    on();
    document.addEventListener("visibilitychange", on);
    return () => document.removeEventListener("visibilitychange", on);
  }, []);
  return visible;
}
