import crypto from "node:crypto";
import fs from "node:fs";
import type { AlertRecord } from "./db.js";
import type { NormalizedEvent, Severity } from "./normalizer.js";

export interface DetectionRule {
  id: string;
  name: string;
  description: string;
  severity: Severity;
  enabled: boolean;
  type: "match" | "threshold";
  match: {
    source?: string;
    eventType?: string;
    status?: string;
    messageContains?: string;
  };
  groupBy?: "srcIp" | "actor" | "source";
  threshold?: number;
  windowSeconds?: number;
  cooldownSeconds?: number;
}

export function loadRules(rulesPath: string): DetectionRule[] {
  const raw = fs.readFileSync(rulesPath, "utf8");
  const parsed = JSON.parse(raw);
  if (!Array.isArray(parsed)) return [];
  return parsed as DetectionRule[];
}

function matchesConditions(event: NormalizedEvent, rule: DetectionRule): boolean {
  const m = rule.match;
  if (m.source && event.source !== m.source.toLowerCase()) return false;
  if (m.eventType && event.eventType !== m.eventType.toLowerCase()) return false;
  if (m.status && event.status !== m.status.toLowerCase()) return false;
  if (m.messageContains) {
    if (!event.message.toLowerCase().includes(m.messageContains.toLowerCase())) {
      return false;
    }
  }
  return true;
}

export function evaluateRules(
  event: NormalizedEvent,
  rules: DetectionRule[],
  store: {
    countMatchingEvents: (
      eventType: string | undefined,
      source: string | undefined,
      groupField: "src_ip" | "actor" | "source",
      groupValue: string,
      sinceTs: number
    ) => number;
    hasRecentAlert: (dedupeKey: string, sinceTs: number) => boolean;
    insertAlert: (alert: AlertRecord) => void;
  },
  now = Date.now()
): AlertRecord[] {
  const created: AlertRecord[] = [];

  for (const rule of rules) {
    if (!rule.enabled) continue;
    if (!matchesConditions(event, rule)) continue;

    const cooldownMs = (rule.cooldownSeconds ?? 60) * 1000;
    const groupByField = rule.groupBy ?? "srcIp";
    const groupValue =
      groupByField === "actor"
        ? event.actor
        : groupByField === "source"
          ? event.source
          : event.srcIp;

    const dedupeKey = `${rule.id}:${groupByField}:${groupValue}`;

    if (store.hasRecentAlert(dedupeKey, now - cooldownMs)) {
      continue;
    }

    if (rule.type === "match") {
      const alert: AlertRecord = {
        id: crypto.randomUUID(),
        ruleId: rule.id,
        ruleName: rule.name,
        severity: rule.severity,
        status: "open",
        dedupeKey,
        groupValue,
        eventCount: 1,
        firstEventTs: event.ts,
        lastEventTs: event.ts,
        summary: `${rule.name}: ${event.actor} from ${event.srcIp} (${event.message || event.eventType})`,
        sampleEventId: event.id,
        createdAt: now,
        updatedAt: now,
      };
      store.insertAlert(alert);
      created.push(alert);
      continue;
    }

    if (rule.type === "threshold") {
      const windowMs = (rule.windowSeconds ?? 60) * 1000;
      const threshold = rule.threshold ?? 5;
      const sqlField =
        groupByField === "actor"
          ? "actor"
          : groupByField === "source"
            ? "source"
            : "src_ip";

      const count = store.countMatchingEvents(
        rule.match.eventType,
        rule.match.source,
        sqlField,
        groupValue,
        event.ts - windowMs
      );

      if (count >= threshold) {
        const alert: AlertRecord = {
          id: crypto.randomUUID(),
          ruleId: rule.id,
          ruleName: rule.name,
          severity: rule.severity,
          status: "open",
          dedupeKey,
          groupValue,
          eventCount: count,
          firstEventTs: event.ts - windowMs,
          lastEventTs: event.ts,
          summary: `${rule.name}: ${count} matching events for ${groupByField}=${groupValue} within ${rule.windowSeconds ?? 60}s`,
          sampleEventId: event.id,
          createdAt: now,
          updatedAt: now,
        };
        store.insertAlert(alert);
        created.push(alert);
      }
    }
  }

  return created;
}
