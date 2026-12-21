export type Severity = "low" | "medium" | "high" | "critical";

export interface RawLogEvent {
  timestamp?: string | number;
  source?: string;
  eventType?: string;
  severity?: string;
  srcIp?: string;
  actor?: string;
  action?: string;
  status?: string;
  message?: string;
  metadata?: Record<string, unknown>;
}

export interface NormalizedEvent {
  id: string;
  ts: number;
  source: string;
  eventType: string;
  severity: Severity;
  srcIp: string;
  actor: string;
  action: string;
  status: string;
  message: string;
  metadataJson: string;
}

const VALID_SEVERITIES = new Set<Severity>(["low", "medium", "high", "critical"]);

function cleanStr(val: unknown, fallback: string, maxLen: number): string {
  if (typeof val !== "string") return fallback;
  const trimmed = val.trim();
  return trimmed ? trimmed.slice(0, maxLen) : fallback;
}

function parseTimestamp(val: unknown): number {
  if (typeof val === "number" && Number.isFinite(val)) return Math.floor(val);
  if (typeof val === "string") {
    const parsed = Date.parse(val);
    if (Number.isFinite(parsed)) return parsed;
  }
  return Date.now();
}

export function normalizeEvent(raw: RawLogEvent, id: string): NormalizedEvent {
  const rawSev = typeof raw.severity === "string" ? raw.severity.toLowerCase() : "low";
  const severity: Severity = VALID_SEVERITIES.has(rawSev as Severity)
    ? (rawSev as Severity)
    : "low";

  let metadataJson = "{}";
  if (raw.metadata && typeof raw.metadata === "object" && !Array.isArray(raw.metadata)) {
    try {
      metadataJson = JSON.stringify(raw.metadata).slice(0, 4096);
    } catch {
      metadataJson = "{}";
    }
  }

  return {
    id,
    ts: parseTimestamp(raw.timestamp),
    source: cleanStr(raw.source, "unknown", 64).toLowerCase(),
    eventType: cleanStr(raw.eventType, "generic", 64).toLowerCase(),
    severity,
    srcIp: cleanStr(raw.srcIp, "0.0.0.0", 64),
    actor: cleanStr(raw.actor, "anonymous", 128),
    action: cleanStr(raw.action, "event", 128),
    status: cleanStr(raw.status, "info", 32).toLowerCase(),
    message: cleanStr(raw.message, "", 1024),
    metadataJson,
  };
}
