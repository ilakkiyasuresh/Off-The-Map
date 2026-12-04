import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Replay, type ReplayHandle } from "./Replay";
import type { Block, Dossier, MEvent, Rule, Session, Stats, Technique, Token } from "./types";

const api = async <T,>(path: string, init?: RequestInit): Promise<T> => {
  const r = await fetch(path, init);
  if (!r.ok && r.status !== 409) throw new Error(`${r.status} ${path}`);
  return r.json();
};

const fmtTime = (ts: number) => new Date(ts * 1000).toLocaleTimeString([], { hour12: false });
const fmtDur = (s: number) => {
  s = Math.max(0, Math.floor(s));
  const m = Math.floor(s / 60);
  return `${String(m).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`;
};
const ago = (ts: number, now: number) => {
  const s = Math.max(0, Math.round(now - ts));
  return s < 60 ? `${s}s ago` : s < 3600 ? `${Math.round(s / 60)}m ago` : `${Math.round(s / 3600)}h ago`;
};

interface Toast { id: number; ev: MEvent }

export default function App() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [sessions, setSessions] = useState<Session[]>([]);
  const [feed, setFeed] = useState<MEvent[]>([]);
  const [tokens, setTokens] = useState<Token[]>([]);
  const [blocks, setBlocks] = useState<Block[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [sessEvents, setSessEvents] = useState<MEvent[]>([]);
  const [dossier, setDossier] = useState<Dossier | null>(null);
  const [dossierBusy, setDossierBusy] = useState(false);
  const [preview, setPreview] = useState<Rule | null>(null);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [attack, setAttack] = useState<{ tactics: string[]; techniques: Technique[] } | null>(null);
  const [connected, setConnected] = useState(false);
  const [cfg, setCfg] = useState<{ dossier_provider: string | null; gemini: boolean; gemini_model: string | null } | null>(null);
  const [now, setNow] = useState(Date.now() / 1000);
  const [tab, setTab] = useState<"replay" | "timeline">("replay");
  const replay = useRef<ReplayHandle>(null);
  const selectedRef = useRef<string | null>(null);
  selectedRef.current = selected;

  const refreshLists = useCallback(async () => {
    const [st, ss, fe, tk, bl] = await Promise.all([
      api<Stats>("/api/stats"), api<Session[]>("/api/sessions"), api<MEvent[]>("/api/events?limit=200"),
      api<Token[]>("/api/tokens"), api<Block[]>("/api/blocks"),
    ]);
    setStats(st); setSessions(ss); setFeed(fe.reverse()); setTokens(tk); setBlocks(bl);
    if (!selectedRef.current && ss.length) setSelected(ss[0].id);
  }, []);

  useEffect(() => {
    refreshLists().catch(() => {});
    api<{ tactics: string[]; techniques: Technique[] }>("/api/attack").then(setAttack).catch(() => {});
    api<{ dossier_provider: string | null; gemini: boolean; gemini_model: string | null }>("/api/config").then(setCfg).catch(() => {});
    const t = setInterval(() => setNow(Date.now() / 1000), 250);
    return () => clearInterval(t);
  }, [refreshLists]);

  // ---------------------------------------------------------------- live WebSocket
  useEffect(() => {
    let ws: WebSocket | null = null;
    let ping: number | undefined;
    let stop = false;
    const connect = () => {
      ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`);
      ws.onopen = () => { setConnected(true); refreshLists().catch(() => {}); ping = window.setInterval(() => ws?.send("ping"), 20000); };
      ws.onclose = () => { setConnected(false); clearInterval(ping); if (!stop) setTimeout(connect, 1500); };
      ws.onmessage = (m) => {
        const msg = JSON.parse(m.data);
        if (msg.stats) setStats(msg.stats);
        if (msg.type === "event") {
          const ev: MEvent = msg.event;
          setFeed((f) => [ev, ...f].slice(0, 300));
          if (msg.session) {
            setSessions((ss) => {
              const rest = ss.filter((s) => s.id !== msg.session.id);
              return [msg.session, ...rest].sort((a, b) => b.last_seen - a.last_seen);
            });
          }
          if (ev.session_id === selectedRef.current) setSessEvents((es) => (es.some((e) => e.id === ev.id) ? es : [...es, ev]));
          if (!selectedRef.current && ev.decoy !== "engine") setSelected(ev.session_id);
          if (ev.severity === "high" || ev.severity === "critical") {
            const id = ev.id;
            setToasts((t) => [...t.slice(-3), { id, ev }]);
            setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 7000);
          }
        } else if (msg.type === "token") {
          setTokens((ts) => [msg.token, ...ts.filter((t) => t.token !== msg.token.token)]);
        } else if (msg.type === "block") {
          setBlocks((bs) => [msg.block, ...bs.filter((b) => b.id !== msg.block.id)]);
          api<Session[]>("/api/sessions").then(setSessions).catch(() => {});
        } else if (msg.type === "dossier" && msg.session_id === selectedRef.current) {
          setDossier(msg.dossier);
        } else if (msg.type === "dossier_llm_unavailable" && msg.session_id === selectedRef.current) {
          setDossier((d) => (d ? { ...d, llm_pending: false } : d));
        } else if (msg.type === "reset") {
          setSelected(null); setSessEvents([]); setDossier(null); setPreview(null); refreshLists().catch(() => {});
        }
      };
    };
    connect();
    return () => { stop = true; ws?.close(); };
  }, [refreshLists]);

  // ---------------------------------------------------------------- selection
  useEffect(() => {
    setSessEvents([]); setDossier(null); setPreview(null);
    if (!selected) return;
    api<MEvent[]>(`/api/events?session_id=${selected}&limit=5000`).then((evs) =>
      setSessEvents((cur) => {
        const ids = new Set(evs.map((e) => e.id));
        return [...evs, ...cur.filter((e) => !ids.has(e.id))].sort((a, b) => a.id - b.id);
      })).catch(() => {});
    api<Dossier | null>(`/api/sessions/${selected}/dossier`).then((d) => setDossier(d)).catch(() => {});
  }, [selected]);

  const session = sessions.find((s) => s.id === selected) ?? null;
  const block = blocks.find((b) => b.session_id === selected && b.status !== "removed") ?? null;
  const sessTokens = tokens.filter((t) => t.session_id === selected);

  const litTechniques = useMemo(() => {
    const m = new Map<string, number>();
    const src = selected ? sessEvents : feed;
    for (const e of src) for (const t of e.techniques) m.set(t.id, (m.get(t.id) ?? 0) + 1);
    return m;
  }, [sessEvents, feed, selected]);

  const evidenceFor = (tid: string) => sessEvents.find((e) => e.techniques.some((t) => t.id === tid))?.id;

  // ---------------------------------------------------------------- actions
  const makeDossier = async () => {
    if (!selected) return;
    setDossierBusy(true);
    try { setDossier(await api<Dossier>(`/api/sessions/${selected}/dossier`, { method: "POST" })); }
    finally { setDossierBusy(false); }
  };
  const previewBlock = async () => {
    if (selected) setPreview(await api<Rule>(`/api/sessions/${selected}/block/preview`, { method: "POST" }));
  };
  const applyBlock = async () => {
    if (!selected) return;
    const r = await api<{ block?: Block; rule?: Rule }>(`/api/sessions/${selected}/block`, { method: "POST" });
    if (r.block) setBlocks((bs) => [r.block!, ...bs.filter((b) => b.id !== r.block!.id)]);
    if (r.rule) setPreview(r.rule);
  };
  const unblock = async (id: number) => { await api(`/api/blocks/${id}`, { method: "DELETE" }); };
  const resetAll = async () => {
    if (confirmReset()) await api("/api/reset", { method: "POST" });
  };
  const jump = (id: number) => { setTab("replay"); setTimeout(() => replay.current?.jumpTo(id), 30); };

  const ttb = session ? (session.blocked_at ?? now) - session.first_seen : null;

  return (
    <div className="app">
      <header className="top">
        <div className="brand"><span className="logo">◎</span> OFF THE MAP <span className="sub">living hacker trap</span></div>
        <div className="chips">
          <Chip label="live attackers" value={stats?.active_sessions ?? 0} tone={stats?.active_sessions ? "hot" : undefined} />
          <Chip label="events" value={stats?.events ?? 0} />
          <Chip label="bait issued" value={stats?.tokens_issued ?? 0} />
          <Chip label="bait phoned home" value={stats?.tokens_fired ?? 0} tone={stats?.tokens_fired ? "hot" : undefined} />
          <Chip label="blocks active" value={stats?.blocks_active ?? 0} tone={stats?.blocks_active ? "ok" : undefined} />
        </div>
        <div className={`ttb ${session?.blocked_at ? "done" : session ? "running" : ""}`}>
          <div className="ttb-label">first touch → block</div>
          <div className="ttb-value">{ttb === null ? "--:--" : fmtDur(ttb)}</div>
        </div>
        <div className={`ai ${cfg?.gemini ? "on" : ""}`} title={cfg?.gemini ? `Gemini (${cfg.gemini_model}) improvises unknown shell commands; dossier by ${cfg.dossier_provider}` : "Set GEMINI_API_KEY to enable live shell improvisation"}>
          {cfg?.gemini ? "✦ Gemini live" : "✦ Gemini off"}
        </div>
        <div className={`conn ${connected ? "on" : ""}`} title={connected ? "live" : "reconnecting"}>{connected ? "● live" : "○ offline"}</div>
      </header>

      <main className="grid">
        {/* ------------------------------------------------ left */}
        <section className="col left">
          <div className="panel">
            <h2>Attacker sessions</h2>
            {sessions.length === 0 && <p className="muted">Quiet. Every decoy is armed and waiting.</p>}
            <ul className="sessions">
              {sessions.map((s) => (
                <li key={s.id} className={`${s.id === selected ? "sel" : ""} sev-${s.max_severity}`} onClick={() => setSelected(s.id)}>
                  <div className="row1">
                    <span className="ip">{s.src_ip}</span>
                    {s.status === "blocked" ? <span className="badge blocked">BLOCKED</span> : <span className={`badge sev-${s.max_severity}`}>{s.max_severity}</span>}
                  </div>
                  <div className="row2 muted">
                    {s.id} · {s.decoys.join(" + ") || "—"} · {s.event_count} ev · {s.techniques.length} TTPs · {ago(s.last_seen, now)}
                  </div>
                </li>
              ))}
            </ul>
          </div>
          <div className="panel">
            <h2>Bait tracker</h2>
            {tokens.length === 0 && <p className="muted">No bait taken yet.</p>}
            <ul className="tokens">
              {tokens.slice(0, 12).map((t) => (
                <li key={t.token} className={t.fired ? "fired" : ""} onClick={() => t.session_id && setSelected(t.session_id)}>
                  <div className="row1"><span className="mono">{t.filename}</span>{t.fired ? <span className="badge crit">PHONED HOME</span> : <span className="badge dim">armed</span>}</div>
                  <div className="row2 muted mono">
                    {t.token} · taken by {t.src_ip}
                    {t.fired ? ` · opened from ${t.last_fire_ip} via ${t.last_fire_via?.replace("canary_", "")}, ${Math.round((t.first_fired ?? 0) - t.created)} s after theft` : ""}
                  </div>
                </li>
              ))}
            </ul>
          </div>
          <div className="panel">
            <h2>Live feed</h2>
            <ul className="feed">
              {feed.slice(0, 60).map((e) => (
                <li key={e.id} className={`sev-${e.severity}`} onClick={() => setSelected(e.session_id)}>
                  <span className="t mono">{fmtTime(e.ts)}</span>
                  <span className={`decoy d-${e.decoy}`}>{e.decoy}</span>
                  <span className="s">{e.summary}</span>
                </li>
              ))}
            </ul>
          </div>
        </section>

        {/* ------------------------------------------------ center */}
        <section className="col center">
          <div className="panel session-head">
            {session ? (
              <>
                <div>
                  <div className="big mono">{session.src_ip} <span className="muted">· {session.id}</span></div>
                  <div className="muted small">
                    first seen {fmtTime(session.first_seen)} · decoys: {session.decoys.join(", ") || "—"} · {session.fingerprints.join(" · ")}
                  </div>
                </div>
                <div className="tabs">
                  <button className={tab === "replay" ? "on" : ""} onClick={() => setTab("replay")}>Replay</button>
                  <button className={tab === "timeline" ? "on" : ""} onClick={() => setTab("timeline")}>Timeline ({sessEvents.length})</button>
                </div>
              </>
            ) : <div className="muted">No session selected. The first attacker to touch a decoy is selected automatically.</div>}
          </div>
          <div className="panel grow" style={{ display: tab === "replay" ? "flex" : "none" }}>
            <Replay ref={replay} events={sessEvents} sessionId={selected} />
          </div>
          {tab === "timeline" && (
            <div className="panel grow scroll">
              <table className="timeline">
                <tbody>
                  {sessEvents.map((e) => (
                    <tr key={e.id} className={`sev-${e.severity}`} onClick={() => jump(e.id)}>
                      <td className="mono muted">#{e.id}</td>
                      <td className="mono muted">{fmtTime(e.ts)}</td>
                      <td><span className={`decoy d-${e.decoy}`}>{e.decoy}</span></td>
                      <td className="s">{e.summary}</td>
                      <td>{e.techniques.map((t) => <span key={t.id} className="ttp" title={t.name}>{t.id}</span>)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="panel">
            <h2>MITRE ATT&CK {selected ? "· this session" : "· all activity"}</h2>
            {attack && (
              <div className="matrix">
                {attack.tactics.map((tac) => {
                  const techs = attack.techniques.filter((t) => t.tactic === tac);
                  return (
                    <div key={tac} className="tactic">
                      <div className="tname">{tac}</div>
                      {techs.map((t) => {
                        const n = litTechniques.get(t.id) ?? 0;
                        return (
                          <div key={t.id} className={`tech ${n ? "lit" : ""}`} title={`${t.id} ${t.name}`}
                               style={n ? { opacity: Math.min(1, 0.55 + n * 0.12) } : undefined}
                               onClick={() => { const id = evidenceFor(t.id); if (id) jump(id); }}>
                            <span className="tid">{t.id}</span> {t.name.replace(/^.*?: /, "")}
                            {n > 0 && <span className="n">{n}</span>}
                          </div>
                        );
                      })}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </section>

        {/* ------------------------------------------------ right */}
        <section className="col right">
          <div className={`panel blockpanel ${block ? "is-blocked" : ""}`}>
            <h2>Response</h2>
            {!selected && <p className="muted">Select a session.</p>}
            {selected && !block && (
              <>
                {!preview && <button className="danger big" onClick={previewBlock}>Generate block rule</button>}
                {preview && <RulePreview rule={preview} onApply={applyBlock} onCancel={() => setPreview(null)} />}
              </>
            )}
            {block && (
              <div className="blocked-info">
                <div className="big">⛔ {block.ip} blocked</div>
                <div className="muted small">
                  {block.status === "enforced" ? `enforced by ${block.method} at ${fmtTime(block.enforced_at!)}` : "waiting for gateway…"} ·
                  expires {fmtTime(block.expires)}
                </div>
                <div className="refused">{session?.refused_attempts ?? 0} attacker packets refused since</div>
                <pre className="mono small">{block.rule.dialects.nftables}</pre>
                <button onClick={() => unblock(block.id)}>Remove block</button>
              </div>
            )}
            {sessTokens.length > 0 && (
              <div className="small muted" style={{ marginTop: 10 }}>
                This attacker holds {sessTokens.length} bait file(s); {sessTokens.filter((t) => t.fired).length} phoned home.
              </div>
            )}
          </div>
          <div className="panel">
            <div className="panel-head">
              <h2>Attacker dossier</h2>
              <button disabled={!selected || dossierBusy} onClick={makeDossier}>{dossier ? "Refresh" : "Generate"}</button>
            </div>
            {!dossier && <p className="muted">Rules tag every event instantly. Generate builds the dossier; with a Claude or Gemini key the model enriches it, and every claim must cite real events.</p>}
            {dossier && (
              <div className="dossier">
                <div className="src">
                  {dossier.source === "rules" ? <span className="badge dim">rules</span> : <span className="badge ok">{dossier.source === "gemini" ? "Gemini" : "Claude"} · validated</span>}
                  {dossier.llm_pending && <span className="muted small"> · {cfg?.dossier_provider === "gemini" ? "Gemini" : "Claude"} is reading the session…</span>}
                  {!!dossier.data.dropped_claims && <span className="muted small"> · {dossier.data.dropped_claims} uncited claim(s) dropped</span>}
                </div>
                <dl>
                  <dt>Objective</dt><dd>{dossier.data.objective}</dd>
                  <dt>Skill</dt><dd>{dossier.data.skill_level} · confidence {Math.round(dossier.data.confidence * 100)}%</dd>
                  <dt>Next likely move</dt><dd className="next">{dossier.data.next_likely_move}</dd>
                </dl>
                <p className="summary">{dossier.data.analyst_summary}</p>
                <ul className="dtech">
                  {dossier.data.techniques.map((t) => (
                    <li key={t.id}>
                      <span className="ttp">{t.id}</span> <b>{t.name}</b>
                      <div className="muted small">{t.why}</div>
                      <div className="ev">{t.evidence_event_ids.map((id) => <a key={id} onClick={() => jump(id)}>#{id}</a>)}</div>
                    </li>
                  ))}
                </ul>
                {dossier.data.iocs.length > 0 && <div className="iocs mono small">{dossier.data.iocs.map((i) => <span key={i}>{i}</span>)}</div>}
              </div>
            )}
          </div>

          <div className="panel small muted">
            <a onClick={resetAll}>Reset demo data</a> · <a href="/api/events?limit=5000" target="_blank">raw events</a>
          </div>
        </section>
      </main>

      <div className="toasts">
        {toasts.map(({ id, ev }) => (
          <div key={id} className={`toast sev-${ev.severity}`} onClick={() => { setSelected(ev.session_id); jump(ev.id); }}>
            <div className="tt">{ev.severity === "critical" ? "CRITICAL" : "ALERT"} · {ev.src_ip}</div>
            <div>{ev.summary}</div>
          </div>
        ))}
      </div>
    </div>
  );
}

function confirmReset() {
  return window.confirm("Wipe all events, sessions, bait and blocks?");
}

function Chip({ label, value, tone }: { label: string; value: number; tone?: "hot" | "ok" }) {
  return <div className={`chip ${tone ?? ""}`}><b>{value}</b><span>{label}</span></div>;
}

function RulePreview({ rule, onApply, onCancel }: { rule: Rule; onApply: () => void; onCancel: () => void }) {
  const [d, setD] = useState("nftables");
  return (
    <div className="preview">
      <div className="blast">{rule.blast_radius}</div>
      <ul className="checks">
        {rule.checks.map((c) => (
          <li key={c.name} className={c.ok ? "ok" : c.hard ? "fail" : "warn"}>
            <span>{c.ok ? "✓" : c.hard ? "✕" : "!"}</span> {c.name} <span className="muted small">— {c.detail}</span>
          </li>
        ))}
      </ul>
      <div className="tabs small">
        {Object.keys(rule.dialects).map((k) => <button key={k} className={d === k ? "on" : ""} onClick={() => setD(k)}>{k}</button>)}
      </div>
      <pre className="mono small">{rule.dialects[d]}</pre>
      <div className="actions">
        <button className="danger big" disabled={!rule.allowed} onClick={onApply}>{rule.allowed ? "Apply block now" : "Refused by safety check"}</button>
        <button onClick={onCancel}>Cancel</button>
      </div>
    </div>
  );
}
