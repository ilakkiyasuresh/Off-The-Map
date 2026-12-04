import { useEffect, useImperativeHandle, useRef, useState, forwardRef } from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import type { MEvent } from "./types";

const ESC = "\x1b[";
const col = (c: string, s: string) => `${ESC}${c}m${s}${ESC}0m`;
const nl = (s: string) => s.replace(/\r?\n/g, "\r\n");

/** Turn one event into terminal text. Shell commands look exactly like the attacker saw them;
 *  web requests and Off The Map's own actions are shown as dim / coloured annotations. */
function render(e: MEvent): string {
  const p = e.payload;
  switch (e.kind) {
    case "command": {
      const out = p.output ? nl(p.output) : "";
      const note = p.improvised_by ? col("2;36", `  ↳ output for ${p.improvised.join(", ")} improvised live by Gemini`) + "\r\n" : "";
      return col("1;32", p.prompt ?? "$ ") + p.cmd + "\r\n" + out + note;
    }
    case "ssh_connect":
      return col("2", `── SSH connection from ${e.src_ip} (${p.client_version}) ──`) + "\r\n";
    case "auth_fail":
      return col("33", `[${e.decoy}] login failed  ${p.username} / ${p.password}`) + "\r\n";
    case "auth_success":
      return col("1;33", `[${e.decoy}] login OK  ${p.username} (${p.method})`) + "\r\n";
    case "sqli":
      return col("1;31", `[web] SQL injection: ${p.payload}`) + "\r\n";
    case "http_request":
      return col("2", `[web] ${p.method} ${p.path} → ${p.status}`) + "\r\n";
    case "db_browse":
    case "db_query":
    case "bait_access":
      return col("36", `[web] ${e.summary}`) + "\r\n";
    case "download":
      return col("1;33", `[web] ⤓ downloaded ${p.filename}  (canary ${p.token})`) + "\r\n";
    case "breadcrumb_planted":
      return col("1;35", `✱ OFF THE MAP planted ${p.path} — attacker is hunting ${p.theme}`) + "\r\n";
    case "canary_dns":
    case "canary_http":
    case "canary_cred":
      return col("1;41;97", ` ⚑ ${e.summary} `) + "\r\n";
    case "block_applied":
    case "block_enforced":
    case "refused":
      return col("1;36", `⛔ ${e.summary}`) + "\r\n";
    default:
      return col("2", `[${e.decoy}] ${e.summary}`) + "\r\n";
  }
}

/** True when the user asked the OS for less motion. */
const prefersReducedMotion = () => window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;

export interface ReplayHandle { jumpTo: (id: number) => void }

interface Props { events: MEvent[]; sessionId: string | null }

export const Replay = forwardRef<ReplayHandle, Props>(function Replay({ events, sessionId }, ref) {
  const host = useRef<HTMLDivElement>(null);
  const term = useRef<Terminal | null>(null);
  const fit = useRef<FitAddon | null>(null);
  const rendered = useRef(0); // id of last event written in live mode
  const playToken = useRef(0);
  const [mode, setMode] = useState<"live" | "playing" | "paused">("live");
  const [speed, setSpeed] = useState(2);

  useEffect(() => {
    const t = new Terminal({
      fontFamily: "JetBrains Mono, ui-monospace, Menlo, Consolas, monospace",
      fontSize: 12.5,
      theme: { background: "#05080f", foreground: "#d6deeb", cursor: "#22d3ee" },
      convertEol: false,
      scrollback: 5000,
      disableStdin: true,
      screenReaderMode: true, // mirrors terminal text into an accessible buffer for screen readers
    });
    const f = new FitAddon();
    t.loadAddon(f);
    t.open(host.current!);
    f.fit();
    term.current = t;
    fit.current = f;
    const ro = new ResizeObserver(() => { try { f.fit(); } catch { /* hidden */ } });
    ro.observe(host.current!);
    return () => { ro.disconnect(); t.dispose(); };
  }, []);

  const reset = () => {
    playToken.current++;
    term.current?.reset();
    rendered.current = 0;
  };

  // new session selected: draw everything so far, stay live
  useEffect(() => {
    reset();
    setMode("live");
    if (!sessionId) term.current?.write(col("2", "Select an attacker session to replay it.") + "\r\n");
  }, [sessionId]);

  // live mode: append any events we haven't drawn
  useEffect(() => {
    if (mode !== "live" || !term.current) return;
    for (const e of events) {
      if (e.id > rendered.current) {
        term.current.write(render(e));
        rendered.current = e.id;
      }
    }
  }, [events, mode]);

  const play = async () => {
    reset();
    setMode("playing");
    const my = playToken.current;
    const t = term.current!;
    let prev = events[0]?.ts ?? 0;
    for (const e of events) {
      if (playToken.current !== my) return;
      const gap = Math.min(1.5, Math.max(0.05, e.ts - prev)) / speed;
      prev = e.ts;
      await new Promise((r) => setTimeout(r, gap * 1000));
      if (e.kind === "command") {
        t.write(col("1;32", e.payload.prompt ?? "$ "));
        for (const ch of e.payload.cmd as string) {
          if (playToken.current !== my) return;
          t.write(ch);
          await new Promise((r) => setTimeout(r, 35 / speed));
        }
        t.write("\r\n" + (e.payload.output ? nl(e.payload.output) : ""));
        if (e.payload.improvised_by) t.write(col("2;36", `  ↳ output improvised live by Gemini`) + "\r\n");
      } else {
        t.write(render(e));
      }
      rendered.current = e.id;
    }
    if (playToken.current === my) setMode("live");
  };

  useImperativeHandle(ref, () => ({
    jumpTo(id: number) {
      reset();
      setMode("paused");
      const t = term.current!;
      for (const e of events) {
        if (e.id > id) break;
        if (e.id === id) t.write(col("1;43;30", ` ▶ evidence #${id} `) + "\r\n");
        t.write(render(e));
        rendered.current = e.id;
      }
      host.current?.scrollIntoView({ behavior: prefersReducedMotion() ? "auto" : "smooth", block: "nearest" });
    },
  }), [events]);

  return (
    <div className="replay">
      <div className="replay-bar" role="toolbar" aria-label="Replay controls">
        <button type="button" onClick={play} disabled={!events.length}><span aria-hidden="true">▶ </span>Replay from start</button>
        <button type="button" onClick={() => { reset(); setMode("live"); }} className={mode === "live" ? "on" : ""} aria-pressed={mode === "live"}>
          <span aria-hidden="true">● </span>Live
        </button>
        <label className="muted" htmlFor="replay-speed">speed</label>
        <select id="replay-speed" value={speed} onChange={(e) => setSpeed(Number(e.target.value))}>
          {[1, 2, 4, 8].map((s) => <option key={s} value={s}>{s}×</option>)}
        </select>
        <span className="muted right" role="status" aria-live="polite">{mode === "playing" ? "replaying…" : mode === "paused" ? "paused at evidence" : "live"}</span>
        {sessionId && (
          <a className="muted" href={`/api/sessions/${sessionId}/cast`} download>
            asciicast<span aria-hidden="true"> ⤓</span><span className="sr-only"> (download terminal recording)</span>
          </a>
        )}
      </div>
      <div ref={host} className="term" role="region" aria-label="Attacker terminal: what the attacker typed and saw" />
    </div>
  );
});
