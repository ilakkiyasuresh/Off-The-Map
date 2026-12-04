import type React from "react";
import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { Replay, type ReplayHandle } from "./Replay";
import type { Block, CloudPush, Dossier, MEvent, Rule, Session, Stats, Technique, Token } from "./types";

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

// Friendly decoy labels for the feed and timeline.
const DECOY_LABEL: Record<string, string> = { web: "Web", ssh: "SSH", smb: "SMB", realapp: "Real app", canary: "Canary", engine: "Engine", gateway: "Gateway" };
const Decoy = ({ d }: { d: string }) => <span className={`decoy d-${d}`}>{DECOY_LABEL[d] ?? d}</span>;

// Short tags for the event types that matter most, shown next to the summary.
const KIND_TAG: Record<string, string> = {
  honeytoken_used: "Honeytoken", returning_attacker: "Returning", canary_aws: "AWS keys used", canary_dns: "Phoned home",
  canary_http: "Phoned home", canary_cred: "Creds reused", smb_download: "File stolen", smb_list: "Browsing",
  smb_connect: "SMB connect", cloud_push_dry_run: "Dry run",
};
const KindTag = ({ k }: { k: string }) => (KIND_TAG[k] ? <span className={`ktag k-${k}`}>{KIND_TAG[k]}</span> : null);

/** Severity shown as a shape and text as well as colour, so it never relies on colour alone. */
const SEV_MARK: Record<string, string> = { critical: "◆", high: "▲", medium: "●" };
const SevMark = ({ s }: { s: string }) => (
  <>
    {SEV_MARK[s] && <span className={`sevmark sev-${s}`} aria-hidden="true">{SEV_MARK[s]}</span>}
    <span className="sr-only">{s} severity: </span>
  </>
);

/** Text only screen readers announce. */
const SrOnly = ({ children }: { children: React.ReactNode }) => <span className="sr-only">{children}</span>;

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
  const [persona, setPersona] = useState<{ hostname: string; ssh_banner: string; web_banner: string } | null>(null);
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
    api<{ hostname: string; ssh_banner: string; web_banner: string }>("/api/persona").then(setPersona).catch(() => {});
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
  const [push, setPush] = useState<CloudPush | null>(null);
  useEffect(() => setPush(null), [selected]);
  const pushCloud = async (provider: "cloudflare" | "aws") => {
    if (selected) setPush(await api<CloudPush>(`/api/sessions/${selected}/push/${provider}`, { method: "POST" }));
  };
  const unblock = async (id: number) => { await api(`/api/blocks/${id}`, { method: "DELETE" }); };
  const resetAll = async () => {
    if (confirmReset()) await api("/api/reset", { method: "POST" });
  };
  const jump = (id: number) => { setTab("replay"); setTimeout(() => replay.current?.jumpTo(id), 30); };
  const dismissToast = (id: number) => setToasts((t) => t.filter((x) => x.id !== id));

  const ttb = session ? (session.blocked_at ?? now) - session.first_seen : null;

  const [onlyLit, setOnlyLit] = useState(true);

  // The attack story for the selected intruder, in plain language for the defender.
  const story = useMemo(() => {
    if (!session) return [];
    const first = (kinds: string[]) => sessEvents.find((e) => kinds.includes(e.kind))?.ts ?? null;
    const stolen = sessTokens.length ? Math.min(...sessTokens.map((t) => t.created)) : null;
    const fired = sessTokens.filter((t) => t.first_fired).map((t) => t.first_fired as number);
    return [
      { key: "detect", title: "Detected", hint: "touched a decoy", at: session.first_seen },
      { key: "trap", title: "Trapped", hint: "working inside a fake system", at: first(["auth_success", "command", "db_browse", "db_query", "sqli", "smb_share", "smb_list"]) },
      { key: "bait", title: "Bait stolen", hint: `${sessTokens.length || "no"} tracked file${sessTokens.length === 1 ? "" : "s"}`, at: stolen },
      { key: "phone", title: "Bait phoned home", hint: "stolen file was opened", at: fired.length ? Math.min(...fired) : null },
      { key: "abuse", title: "Stolen creds used", hint: "planted admin or AWS keys", at: first(["honeytoken_used", "canary_aws", "canary_cred"]) },
      { key: "profile", title: "Profiled", hint: "AI threat profile", at: dossier?.created ?? null },
      { key: "block", title: "Blocked", hint: "firewall rule enforced", at: session.blocked_at ?? (block?.enforced_at ?? null) },
    ];
  }, [session, sessEvents, sessTokens, dossier, block]);

  const status = !stats ? "idle" : stats.active_sessions > 0 ? "attack" : stats.blocks_active > 0 ? "contained" : "idle";
  const statusText = { idle: "All decoys armed", attack: "Intrusion in progress", contained: "Threat contained" }[status];

  return (
    <div className="app">
      <a className="skip-link" href="#main">Skip to main content</a>
      <header className="top">
        <div className="brand">
          <Shield />
          <div>
            <h1 className="brand-name">Off The Map</h1>
            <p className="brand-sub">Deception defense console</p>
          </div>
        </div>
        <div className={`status status-${status}`} role="status" aria-live="polite">
          <span className="dot" aria-hidden="true" />
          <span aria-hidden="true">{status === "attack" ? "⚠" : "✓"}</span>
          {statusText}
        </div>
        <div className="top-right">
          {persona && <div className="pill" title={`Decoy identity, rotated at startup: ${persona.ssh_banner} · ${persona.web_banner}`}>Decoy host {persona.hostname}</div>}
          <div className={`pill ai ${cfg?.gemini ? "on" : ""}`} title={cfg?.gemini ? `Gemini (${cfg.gemini_model}) writes realistic replies for unknown shell commands; profiles by ${cfg.dossier_provider}` : "Set GEMINI_API_KEY to enable live shell improvisation"}>
            <span aria-hidden="true">✦</span> {cfg?.gemini ? "Gemini AI active" : "Gemini AI off"}
          </div>
          <div className={`pill conn ${connected ? "on" : ""}`} role="status" aria-live="polite">
            <span className="dot" aria-hidden="true" />{connected ? "Live" : "Reconnecting…"}<SrOnly> connection to the engine</SrOnly>
          </div>
        </div>
      </header>

      <section className="kpis" aria-label="Key numbers">
        <Kpi label="Active intruders" value={stats?.active_sessions ?? 0} hint="attackers inside a decoy now" tone={stats?.active_sessions ? "hot" : undefined} />
        <Kpi label="Events captured" value={stats?.events ?? 0} hint="every login, command and request" />
        <Kpi label="Bait files stolen" value={stats?.tokens_issued ?? 0} hint="fake files with hidden trackers" tone={stats?.tokens_issued ? "warn" : undefined} />
        <Kpi label="Bait phoned home" value={stats?.tokens_fired ?? 0} hint="stolen files opened by the attacker" tone={stats?.tokens_fired ? "hot" : undefined} />
        <Kpi label="Attackers blocked" value={stats?.blocks_active ?? 0} hint="locked out at the firewall" tone={stats?.blocks_active ? "ok" : undefined} />
        <div className={`kpi ttb ${session?.blocked_at ? "done" : session ? "running" : ""}`} role="group" aria-label="Time to block">
          <div className="kpi-label">Time to block</div>
          <div className="kpi-value mono" aria-hidden={ttb === null}>{ttb === null ? "--:--" : fmtDur(ttb)}</div>
          <div className="kpi-hint">{session?.blocked_at ? "first touch to lockout" : session ? "clock is running" : "starts at first touch"}</div>
        </div>
      </section>

      <main className="grid" id="main" tabIndex={-1}>
        {/* ------------------------------------------------ left */}
        <section className="col left" aria-label="Intruders, bait files and activity">
          <Panel title="Intruders" sub="Each attacker gets their own session">
            {sessions.length === 0 && <Empty>Quiet. Every decoy is armed and waiting.</Empty>}
            <ul className="sessions">
              {sessions.map((s) => (
                <li key={s.id} className={`${s.id === selected ? "sel" : ""} sev-${s.status === "blocked" ? "blocked" : s.max_severity}`}>
                  <button type="button" className="rowbtn" onClick={() => setSelected(s.id)} aria-current={s.id === selected ? "true" : undefined}>
                    <span className="row1">
                      <span className="ip mono">{s.src_ip}</span>
                      {s.returning_of && <span className="badge returning" title={`same fingerprint as ${s.returning_of} (${s.returning_ip})`}>Returning</span>}
                      {s.allowlisted && <span className="badge allow" title={`allowlisted: ${s.allowlisted}`}>Allowlisted</span>}
                      {s.status === "blocked"
                        ? <span className="badge blocked"><span aria-hidden="true">✓ </span>Blocked</span>
                        : <span className={`badge sev-${s.max_severity}`}><SrOnly>risk </SrOnly>{s.max_severity}</span>}
                    </span>
                    <span className="meta">
                      <span>{s.decoys.join(" + ") || "—"}</span><span>{s.event_count} events</span><span>{s.techniques.length} techniques</span><span>{ago(s.last_seen, now)}</span>
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </Panel>
          <Panel title="Bait files" sub="Fake files that report back when opened">
            {tokens.length === 0 && <Empty>No bait taken yet.</Empty>}
            <ul className="tokens">
              {tokens.slice(0, 12).map((t) => (
                <li key={t.token} className={t.fired ? "fired" : ""}>
                  <button type="button" className="rowbtn" onClick={() => t.session_id && setSelected(t.session_id)}>
                    <span className="row1"><span className="mono fname">{t.filename}</span>{t.fired ? <span className="badge crit"><span aria-hidden="true">⚑ </span>Phoned home</span> : <span className="badge dim">Armed</span>}</span>
                    <span className="meta">
                      {t.fired
                        ? <span>Opened from <b className="mono">{t.last_fire_ip}</b> via {t.last_fire_via?.replace("canary_", "").toUpperCase()}, {Math.round((t.first_fired ?? 0) - t.created)} s after theft</span>
                        : <span>Taken by <span className="mono">{t.src_ip}</span> · waiting to be opened</span>}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </Panel>
          <Panel title="Activity feed" sub="Everything the decoys see, newest first" className="feed-panel">
            {feed.length === 0 && <Empty>No activity yet.</Empty>}
            <div role="log" aria-live="polite" aria-relevant="additions" aria-label="Live activity, newest first">
            <ul className="feed">
              {feed.slice(0, 60).map((e) => (
                <li key={e.id} className={`sev-${e.severity}`}>
                  <button type="button" className="rowbtn" onClick={() => setSelected(e.session_id)} title={e.summary}>
                    <span className="t mono">{fmtTime(e.ts)}</span>
                    <Decoy d={e.decoy} />
                    <span className="s"><SevMark s={e.severity} /><KindTag k={e.kind} />{e.summary}</span>
                  </button>
                </li>
              ))}
            </ul>
            </div>
          </Panel>
        </section>

        {/* ------------------------------------------------ center */}
        <section className="col center" aria-label="Selected intruder">
          <section className="panel session-head" aria-label="Intruder summary">
            {session ? (
              <>
                <div className="sh-top">
                  <div>
                    <div className="eyebrow">Selected intruder</div>
                    <div className="big mono">{session.src_ip} <span className="muted">· {session.id}</span></div>
                    <div className="muted small fp">
                      First seen {fmtTime(session.first_seen)} · decoys: {session.decoys.join(", ") || "—"} · {session.fingerprints.join(" · ")}
                    </div>
                  </div>
                  {session.status === "blocked" ? <span className="badge blocked lg">Blocked</span> : <span className={`badge sev-${session.max_severity} lg`}>{session.max_severity} risk</span>}
                </div>
                {session.returning_of && (
                  <div className="returning-banner">
                    <div>
                      <b>Returning attacker (was {session.returning_ip})</b>
                      <div className="small">Same fingerprint as session <span className="mono">{session.returning_of}</span>: new IP, same person or tooling.</div>
                    </div>
                    <div className="rb-btns">
                      <button type="button" onClick={() => setSelected(session.returning_of!)}>Open old session</button>
                      {!block && !session.allowlisted && <button type="button" className="danger" onClick={applyBlock}>Block new IP {session.src_ip}</button>}
                    </div>
                  </div>
                )}
                <ol className="story" aria-label="Attack progress">
                  {story.map((st, i) => (
                    <li key={st.key} className={st.at ? "done" : ""}>
                      <div className="node" aria-hidden="true">{st.at ? "✓" : i + 1}</div>
                      <SrOnly>{st.at ? "Done: " : "Not yet: "}</SrOnly>
                      <div className="st-title">{st.title}</div>
                      <div className="st-hint">{st.at ? fmtTime(st.at) : st.hint}</div>
                    </li>
                  ))}
                </ol>
              </>
            ) : (
              <div className="welcome">
                <div className="big">Waiting for an intruder</div>
                <p className="muted">Decoys are live: a fake admin console and database on port 8080, a fake Linux server on SSH port 2222, and a fake Windows file server (SMB) on port 1445. The first attacker to touch one is selected here automatically, and you can watch every move they make.</p>
              </div>
            )}
          </section>
          <section className="panel grow" aria-labelledby="replay-title">
            <div className="panel-head">
              <div>
                <h2 id="replay-title">{tab === "replay" ? "Session replay" : "Event timeline"}</h2>
                <div className="panel-sub">{tab === "replay" ? "Exactly what the attacker typed and saw" : "Every recorded event. Click one to jump to it in the replay"}</div>
              </div>
              <div className="seg" role="group" aria-label="View">
                <button type="button" className={tab === "replay" ? "on" : ""} aria-pressed={tab === "replay"} onClick={() => setTab("replay")}>Replay</button>
                <button type="button" className={tab === "timeline" ? "on" : ""} aria-pressed={tab === "timeline"} onClick={() => setTab("timeline")}>
                  Timeline <span className="count">{sessEvents.length}<SrOnly> events</SrOnly></span>
                </button>
              </div>
            </div>
            <div className="replay-wrap" style={{ display: tab === "replay" ? "flex" : "none" }}>
              <Replay ref={replay} events={sessEvents} sessionId={selected} />
            </div>
            {tab === "timeline" && (
              <div className="scroll tl-wrap">
                <table className="timeline">
                  <caption className="sr-only">Every event recorded for this intruder. Activate an event number to show it in the replay.</caption>
                  <thead className="sr-only">
                    <tr><th scope="col">Event</th><th scope="col">Time</th><th scope="col">Decoy</th><th scope="col">What happened</th><th scope="col">ATT&CK techniques</th></tr>
                  </thead>
                  <tbody>
                    {sessEvents.map((e) => (
                      <tr key={e.id} className={`sev-${e.severity}`} onClick={() => jump(e.id)}>
                        <td className="mono muted">
                          <button type="button" className="linkbtn mono" onClick={(ev) => { ev.stopPropagation(); jump(e.id); }} aria-label={`Show event ${e.id} in the replay`}>#{e.id}</button>
                        </td>
                        <td className="mono muted">{fmtTime(e.ts)}</td>
                        <td><Decoy d={e.decoy} /></td>
                        <td className="s"><SevMark s={e.severity} /><KindTag k={e.kind} />{e.summary}</td>
                        <td>{e.techniques.map((t) => <span key={t.id} className="ttp" title={t.name}>{t.id}</span>)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
          <section className="panel" aria-labelledby="attack-title">
            <div className="panel-head">
              <div>
                <h2 id="attack-title">MITRE ATT&CK techniques {selected ? "· this intruder" : "· all activity"}</h2>
                <div className="panel-sub">The industry-standard catalogue of attacker behaviour. Highlighted = seen in this attack. Click one to see the evidence.</div>
              </div>
              <div className="seg" role="group" aria-label="Techniques shown">
                <button type="button" className={onlyLit ? "on" : ""} aria-pressed={onlyLit} onClick={() => setOnlyLit(true)}>Detected</button>
                <button type="button" className={!onlyLit ? "on" : ""} aria-pressed={!onlyLit} onClick={() => setOnlyLit(false)}>Full matrix</button>
              </div>
            </div>
            {attack && (
              <div className="matrix">
                {attack.tactics.map((tac) => {
                  const techs = attack.techniques.filter((t) => t.tactic === tac && (!onlyLit || litTechniques.get(t.id)));
                  if (onlyLit && techs.length === 0) return null;
                  return (
                    <div key={tac} className="tactic" role="group" aria-label={`Tactic: ${tac}`}>
                      <div className="tname" aria-hidden="true">{tac}</div>
                      {techs.map((t) => {
                        const n = litTechniques.get(t.id) ?? 0;
                        const body = (
                          <>
                            <span className="tid">{t.id}</span>
                            <span className="tn">{t.name.replace(/^.*?: /, "")}</span>
                            {n > 0 && <span className="n"><SrOnly>seen </SrOnly>{n}<SrOnly> times</SrOnly></span>}
                          </>
                        );
                        return n > 0 ? (
                          <button type="button" key={t.id} className="tech lit" title={`${t.id} ${t.name}: show the evidence`}
                                  onClick={() => { const id = evidenceFor(t.id); if (id) jump(id); }}>{body}</button>
                        ) : (
                          <div key={t.id} className="tech" title={`${t.id} ${t.name}`}><SrOnly>Not seen: </SrOnly>{body}</div>
                        );
                      })}
                    </div>
                  );
                })}
                {onlyLit && litTechniques.size === 0 && <Empty>No techniques detected yet.</Empty>}
              </div>
            )}
          </section>
        </section>

        {/* ------------------------------------------------ right */}
        <section className="col right" aria-label="Response and threat profile">
          <section className={`panel blockpanel ${block ? "is-blocked" : ""}`} aria-labelledby="response-title">
            <div className="panel-head"><div><h2 id="response-title">Response</h2><div className="panel-sub">Lock this attacker out of the real network</div></div></div>
            {!selected && <Empty>Select an intruder to respond.</Empty>}
            {selected && !block && session?.allowlisted && (
              <div className="allow-info">
                <div className="blocked-title">Allowlisted address</div>
                <p className="muted small">{session.src_ip} matches the allowlist (<span className="mono">{session.allowlisted}</span>). Everything it does is still logged, but Off The Map will never offer to block it. Change <span className="mono">ALLOWLIST_CIDRS</span> to alter this.</p>
              </div>
            )}
            {selected && !block && !session?.allowlisted && (
              <>
                {!preview && (
                  <>
                    <button type="button" className="danger big wide" onClick={previewBlock}><span aria-hidden="true">⛔ </span>Block this attacker</button>
                    <p className="muted small explain">Generates a firewall rule for this IP and runs safety checks first, so you can never block your own admins or core servers.</p>
                  </>
                )}
                {preview && <RulePreview rule={preview} onApply={applyBlock} onCancel={() => setPreview(null)} />}
              </>
            )}
            {block && (
              <div className="blocked-info" role="status">
                <div className="blocked-title"><span aria-hidden="true">✓ </span>{block.ip} is blocked</div>
                <div className="muted small">
                  {block.status === "enforced" ? `Enforced by ${block.method} at ${fmtTime(block.enforced_at!)}` : "Waiting for the gateway to apply it…"} · expires {fmtTime(block.expires)}
                </div>
                <div className="refused"><b>{session?.refused_attempts ?? 0}</b> attacker connection attempts refused since</div>
                <pre className="mono small">{block.rule.dialects.nftables}</pre>
                <button type="button" onClick={() => unblock(block.id)}>Remove block</button>
              </div>
            )}
            {selected && !session?.allowlisted && (
              <div className="cloudpush">
                <div className="f-l">Push to the cloud edge <span className="badge dryrun">dry run</span></div>
                <div className="cp-btns">
                  <button type="button" onClick={() => pushCloud("cloudflare")}>Push to Cloudflare<SrOnly> (dry run)</SrOnly></button>
                  <button type="button" onClick={() => pushCloud("aws")}>Push to AWS<SrOnly> (dry run)</SrOnly></button>
                </div>
                {push && push.method && (
                  <div className="cp-req" role="status">
                    <div className="small"><span className="badge dryrun">dry run</span> {push.provider}: not sent. This is the exact request.</div>
                    <pre className="mono small">{`${push.method} ${push.url}\n${Object.entries(push.headers).map(([k, v]) => `${k}: ${v}`).join("\n")}\n\n${JSON.stringify(push.body, null, 2)}`}</pre>
                  </div>
                )}
              </div>
            )}
            {sessTokens.length > 0 && (
              <div className="holding">
                This attacker holds <b>{sessTokens.length}</b> bait file{sessTokens.length === 1 ? "" : "s"}; <b>{sessTokens.filter((t) => t.fired).length}</b> phoned home.
              </div>
            )}
          </section>
          <section className="panel" aria-labelledby="profile-title" aria-busy={dossierBusy || !!dossier?.llm_pending}>
            <div className="panel-head">
              <div><h2 id="profile-title">Threat profile</h2><div className="panel-sub">Who this attacker is and what they want</div></div>
              <button type="button" className="primary" disabled={!selected || dossierBusy} onClick={makeDossier}>
                {dossierBusy ? "Working…" : dossier ? "Refresh" : "Generate"}<SrOnly> threat profile</SrOnly>
              </button>
            </div>
            {!dossier && <Empty>Click Generate. Rules build a profile instantly, then {cfg?.dossier_provider === "claude" ? "Claude" : "Gemini"} enriches it. Every claim must cite a real recorded event.</Empty>}
            {dossier && (
              <div className="dossier">
                <div className="src" role="status">
                  {dossier.source === "rules" ? <span className="badge dim">Rules engine</span> : <span className="badge ok">{dossier.source === "gemini" ? "Gemini" : "Claude"} · evidence-checked</span>}
                  {dossier.llm_pending && <span className="muted small"> {cfg?.dossier_provider === "gemini" ? "Gemini" : "Claude"} is reading the session…</span>}
                  {!!dossier.data.dropped_claims && <span className="muted small"> · {dossier.data.dropped_claims} uncited claim(s) dropped</span>}
                </div>
                <div className="facts">
                  <div><div className="f-l">Objective</div><div className="f-v">{dossier.data.objective}</div></div>
                  <div><div className="f-l">Skill level</div><div className="f-v">{dossier.data.skill_level}</div></div>
                  <div><div className="f-l">Confidence</div><div className="f-v">{Math.round(dossier.data.confidence * 100)}%<div className="bar" role="progressbar" aria-label="Confidence" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(dossier.data.confidence * 100)}><span style={{ width: `${Math.round(dossier.data.confidence * 100)}%` }} /></div></div></div>
                </div>
                <div className="next"><div className="f-l">Next likely move</div>{dossier.data.next_likely_move}</div>
                <p className="summary">{dossier.data.analyst_summary}</p>
                <div className="f-l">Techniques with evidence</div>
                <ul className="dtech">
                  {dossier.data.techniques.map((t) => (
                    <li key={t.id}>
                      <div><span className="ttp">{t.id}</span> <b>{t.name}</b></div>
                      <div className="muted small">{t.why}</div>
                      <div className="ev">{t.evidence_event_ids.map((id) => <button type="button" className="evlink" key={id} onClick={() => jump(id)}>event #{id}</button>)}</div>
                    </li>
                  ))}
                </ul>
                {dossier.data.iocs.length > 0 && <><div className="f-l">Indicators of compromise</div><div className="iocs mono small">{dossier.data.iocs.map((i) => <span key={i}>{i}</span>)}</div></>}
              </div>
            )}
          </section>

          <footer className="footer-links small muted">
            <button type="button" className="linkbtn" onClick={resetAll}>Reset demo data</button><span aria-hidden="true">·</span>
            <a href="/api/events?limit=5000" target="_blank" rel="noopener noreferrer">Raw events (JSON)<SrOnly> (opens in a new tab)</SrOnly></a>
          </footer>
        </section>
      </main>

      <div className="toasts" role="region" aria-label="Alerts" aria-live="assertive">
        {toasts.map(({ id, ev }) => (
          <div key={id} className={`toast sev-${ev.severity}`}>
            <button type="button" className="toast-open" onClick={() => { setSelected(ev.session_id); jump(ev.id); }}>
              <span className="tt"><span aria-hidden="true">{ev.severity === "critical" ? "◆ " : "▲ "}</span>{ev.severity === "critical" ? "Critical alert" : "Alert"} · {ev.src_ip}</span>
              <span className="tbody">{ev.summary}</span>
            </button>
            <button type="button" className="toast-close" onClick={() => dismissToast(id)} aria-label="Dismiss alert"><span aria-hidden="true">✕</span></button>
          </div>
        ))}
      </div>
    </div>
  );
}

function confirmReset() {
  return window.confirm("Wipe all events, sessions, bait and blocks?");
}

function Shield() {
  return (
    <svg className="shield" viewBox="0 0 32 32" width="30" height="30" aria-hidden="true">
      <path d="M16 2.5 4.5 7v8.2c0 7.1 4.9 12.4 11.5 14.3 6.6-1.9 11.5-7.2 11.5-14.3V7L16 2.5Z" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinejoin="round" />
      <circle cx="16" cy="15.5" r="5" fill="none" stroke="currentColor" strokeWidth="2.2" />
      <circle cx="16" cy="15.5" r="1.8" fill="currentColor" />
    </svg>
  );
}

/** A titled card. Rendered as a labelled region so screen-reader users can jump between panels. */
function Panel({ title, sub, className, children }: { title: string; sub?: string; className?: string; children: React.ReactNode }) {
  const id = useId();
  return (
    <section className={`panel ${className ?? ""}`} aria-labelledby={id}>
      <div className="panel-head"><div><h2 id={id}>{title}</h2>{sub && <div className="panel-sub">{sub}</div>}</div></div>
      {children}
    </section>
  );
}

function Empty({ children }: { children: React.ReactNode }) {
  return <div className="empty" role="status">{children}</div>;
}

/** One headline number in the KPI strip. */
function Kpi({ label, value, hint, tone }: { label: string; value: number; hint: string; tone?: "hot" | "ok" | "warn" }) {
  return (
    <div className={`kpi ${tone ?? ""}`} role="group" aria-label={label}>
      <div className="kpi-label">{label}</div>
      <div className="kpi-value">{value}</div>
      <div className="kpi-hint">{hint}</div>
    </div>
  );
}

function RulePreview({ rule, onApply, onCancel }: { rule: Rule; onApply: () => void; onCancel: () => void }) {
  const [d, setD] = useState("nftables");
  return (
    <div className="preview">
      <div className="blast" role="status">{rule.blast_radius}</div>
      <div className="f-l">Safety checks</div>
      <ul className="checks">
        {rule.checks.map((c) => (
          <li key={c.name} className={c.ok ? "ok" : c.hard ? "fail" : "warn"}>
            <span className="ic" aria-hidden="true">{c.ok ? "✓" : c.hard ? "✕" : "!"}</span>
            <SrOnly>{c.ok ? "Passed: " : c.hard ? "Failed: " : "Warning: "}</SrOnly>
            <div><div>{c.name}</div><div className="muted small">{c.detail}</div></div>
          </li>
        ))}
      </ul>
      <div className="f-l">Firewall rule</div>
      <div className="seg small" role="group" aria-label="Firewall format">
        {Object.keys(rule.dialects).map((k) => <button type="button" key={k} className={d === k ? "on" : ""} aria-pressed={d === k} onClick={() => setD(k)}>{k}</button>)}
      </div>
      <pre className="mono small" tabIndex={0} aria-label={`${d} rule`}>{rule.dialects[d]}</pre>
      <div className="actions">
        <button type="button" className="danger big" disabled={!rule.allowed} onClick={onApply}>{rule.allowed ? "Apply block now" : "Refused by safety check"}</button>
        <button type="button" onClick={onCancel}>Cancel</button>
      </div>
    </div>
  );
}
