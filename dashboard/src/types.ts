export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface Technique { id: string; name: string; tactic: string }

export interface MEvent {
  id: number;
  ts: number;
  session_id: string;
  src_ip: string;
  decoy: string;
  kind: string;
  severity: Severity;
  summary: string;
  payload: Record<string, any>;
  techniques: Technique[];
  fingerprint?: string | null;
}

export interface Session {
  id: string;
  src_ip: string;
  first_seen: number;
  last_seen: number;
  fingerprints: string[];
  decoys: string[];
  techniques: string[];
  event_count: number;
  max_severity: Severity;
  status: "active" | "blocked";
  blocked_at: number | null;
  refused_attempts: number;
  allowlisted?: string | null;
  returning_of?: string | null;
  returning_ip?: string | null;
}

export interface CloudPush {
  provider: string;
  dry_run: boolean;
  method: string;
  url: string;
  headers: Record<string, string>;
  body: unknown;
}

export interface Token {
  token: string;
  kind: string;
  filename: string;
  session_id: string | null;
  src_ip: string | null;
  created: number;
  fired: number;
  first_fired: number | null;
  last_fire_ip: string | null;
  last_fire_via: string | null;
}

export interface Check { name: string; ok: boolean; hard: boolean; detail: string }

export interface Rule {
  ip: string;
  session_id: string;
  ttl_s: number;
  blast_radius: string;
  checks: Check[];
  allowed: boolean;
  dialects: Record<string, string>;
}

export interface Block {
  id: number;
  session_id: string;
  ip: string;
  created: number;
  expires: number;
  status: "pending" | "enforced" | "removed";
  method: string | null;
  enforced_at: number | null;
  rule: Rule;
}

export interface DossierTech { id: string; name: string; why: string; evidence_event_ids: number[] }

export interface Dossier {
  session_id: string;
  source: "rules" | "claude" | "gemini";
  created: number;
  event_count: number;
  llm_pending?: boolean;
  data: {
    objective: string;
    skill_level: string;
    techniques: DossierTech[];
    next_likely_move: string;
    iocs: string[];
    confidence: number;
    analyst_summary: string;
    dropped_claims?: number;
  };
}

export interface Stats {
  events: number;
  sessions: number;
  active_sessions: number;
  tokens_issued: number;
  tokens_fired: number;
  blocks_active: number;
}
