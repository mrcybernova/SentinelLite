import Database from "better-sqlite3";
import fs from "node:fs";
import path from "node:path";
import type { NormalizedEvent, Severity } from "./normalizer.js";

export type AlertStatus = "open" | "acknowledged" | "resolved" | "false_positive";

export interface AlertRecord {
  id: string;
  ruleId: string;
  ruleName: string;
  severity: Severity;
  status: AlertStatus;
  dedupeKey: string;
  groupValue: string;
  eventCount: number;
  firstEventTs: number;
  lastEventTs: number;
  summary: string;
  sampleEventId: string;
  createdAt: number;
  updatedAt: number;
}

export function initDb(dbPath: string) {
  const dir = path.dirname(dbPath);
  if (dir && dir !== "." && !fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }

  const db = new Database(dbPath);
  db.pragma("journal_mode = WAL");
  db.pragma("busy_timeout = 5000");

  db.exec(`
    CREATE TABLE IF NOT EXISTS events (
      id TEXT PRIMARY KEY,
      ts INTEGER NOT NULL,
      source TEXT NOT NULL,
      event_type TEXT NOT NULL,
      severity TEXT NOT NULL,
      src_ip TEXT NOT NULL,
      actor TEXT NOT NULL,
      action TEXT NOT NULL,
      status TEXT NOT NULL,
      message TEXT NOT NULL,
      metadata_json TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts DESC);
    CREATE INDEX IF NOT EXISTS idx_events_type_ip_ts ON events (event_type, src_ip, ts DESC);
    CREATE INDEX IF NOT EXISTS idx_events_source ON events (source);

    CREATE TABLE IF NOT EXISTS alerts (
      id TEXT PRIMARY KEY,
      rule_id TEXT NOT NULL,
      rule_name TEXT NOT NULL,
      severity TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open',
      dedupe_key TEXT NOT NULL,
      group_value TEXT NOT NULL,
      event_count INTEGER NOT NULL DEFAULT 1,
      first_event_ts INTEGER NOT NULL,
      last_event_ts INTEGER NOT NULL,
      summary TEXT NOT NULL,
      sample_event_id TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_alerts_status_ts ON alerts (status, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_alerts_dedupe ON alerts (dedupe_key, created_at DESC);
  `);

  const insertEventStmt = db.prepare(`
    INSERT INTO events (
      id, ts, source, event_type, severity, src_ip, actor, action, status, message, metadata_json
    ) VALUES (
      @id, @ts, @source, @eventType, @severity, @srcIp, @actor, @action, @status, @message, @metadataJson
    )
  `);

  const insertAlertStmt = db.prepare(`
    INSERT INTO alerts (
      id, rule_id, rule_name, severity, status, dedupe_key, group_value,
      event_count, first_event_ts, last_event_ts, summary, sample_event_id, created_at, updated_at
    ) VALUES (
      @id, @ruleId, @ruleName, @severity, @status, @dedupeKey, @groupValue,
      @eventCount, @firstEventTs, @lastEventTs, @summary, @sampleEventId, @createdAt, @updatedAt
    )
  `);

  const recentAlertByDedupeStmt = db.prepare(`
    SELECT id FROM alerts WHERE dedupe_key = ? AND created_at >= ? LIMIT 1
  `);

  const updateAlertStatusStmt = db.prepare(`
    UPDATE alerts SET status = ?, updated_at = ? WHERE id = ?
  `);

  return {
    db,
    insertEvent(event: NormalizedEvent) {
      insertEventStmt.run(event);
    },
    countMatchingEvents(
      eventType: string | undefined,
      source: string | undefined,
      groupField: "src_ip" | "actor" | "source",
      groupValue: string,
      sinceTs: number
    ): number {
      const clauses = ["ts >= ?", `${groupField} = ?`];
      const params: unknown[] = [sinceTs, groupValue];
      if (eventType) {
        clauses.push("event_type = ?");
        params.push(eventType.toLowerCase());
      }
      if (source) {
        clauses.push("source = ?");
        params.push(source.toLowerCase());
      }
      const row = db.prepare(`SELECT COUNT(*) AS cnt FROM events WHERE ${clauses.join(" AND ")}`).get(...params) as { cnt: number };
      return row.cnt;
    },
    hasRecentAlert(dedupeKey: string, sinceTs: number): boolean {
      return Boolean(recentAlertByDedupeStmt.get(dedupeKey, sinceTs));
    },
    insertAlert(alert: AlertRecord) {
      insertAlertStmt.run(alert);
    },
    listEvents(filters: { q?: string; source?: string; severity?: string; eventType?: string; limit?: number }) {
      const clauses: string[] = [];
      const params: unknown[] = [];
      if (filters.source) {
        clauses.push("source = ?");
        params.push(filters.source.toLowerCase());
      }
      if (filters.severity) {
        clauses.push("severity = ?");
        params.push(filters.severity.toLowerCase());
      }
      if (filters.eventType) {
        clauses.push("event_type = ?");
        params.push(filters.eventType.toLowerCase());
      }
      if (filters.q) {
        clauses.push("(message LIKE ? OR actor LIKE ? OR src_ip LIKE ? OR event_type LIKE ?)");
        const like = `%${filters.q}%`;
        params.push(like, like, like, like);
      }
      const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
      const limit = Math.min(Math.max(filters.limit ?? 50, 1), 200);
      return db
        .prepare(
          `SELECT id, ts, source, event_type AS eventType, severity, src_ip AS srcIp, actor, action, status, message, metadata_json AS metadataJson
           FROM events ${where} ORDER BY ts DESC LIMIT ?`
        )
        .all(...params, limit);
    },
    listAlerts(filters: { status?: string; severity?: string; limit?: number }) {
      const clauses: string[] = [];
      const params: unknown[] = [];
      if (filters.status) {
        clauses.push("status = ?");
        params.push(filters.status);
      }
      if (filters.severity) {
        clauses.push("severity = ?");
        params.push(filters.severity);
      }
      const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
      const limit = Math.min(Math.max(filters.limit ?? 50, 1), 200);
      return db
        .prepare(
          `SELECT id, rule_id AS ruleId, rule_name AS ruleName, severity, status,
                  dedupe_key AS dedupeKey, group_value AS groupValue, event_count AS eventCount,
                  first_event_ts AS firstEventTs, last_event_ts AS lastEventTs,
                  summary, sample_event_id AS sampleEventId, created_at AS createdAt, updated_at AS updatedAt
           FROM alerts ${where} ORDER BY created_at DESC LIMIT ?`
        )
        .all(...params, limit);
    },
    updateAlertStatus(id: string, status: AlertStatus, now: number) {
      const info = updateAlertStatusStmt.run(status, now, id);
      return info.changes > 0;
    },
    getStats() {
      const totalEvents = (db.prepare("SELECT COUNT(*) AS cnt FROM events").get() as { cnt: number }).cnt;
      const openAlerts = (db.prepare("SELECT COUNT(*) AS cnt FROM alerts WHERE status = 'open'").get() as { cnt: number }).cnt;
      const criticalOpen = (
        db.prepare("SELECT COUNT(*) AS cnt FROM alerts WHERE status = 'open' AND severity = 'critical'").get() as { cnt: number }
      ).cnt;
      const highOpen = (
        db.prepare("SELECT COUNT(*) AS cnt FROM alerts WHERE status = 'open' AND severity = 'high'").get() as { cnt: number }
      ).cnt;
      return { totalEvents, openAlerts, criticalOpen, highOpen };
    },
    close() {
      db.close();
    },
  };
}
