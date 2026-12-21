import Fastify from "fastify";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { initDb, type AlertRecord, type AlertStatus } from "./db.js";
import { evaluateRules, loadRules } from "./engine.js";
import { normalizeEvent, type RawLogEvent } from "./normalizer.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.join(__dirname, "public");

export interface AppConfig {
  port: number;
  host: string;
  dbPath: string;
  ingestApiKey: string;
  webhookUrl: string;
  rulesPath: string;
  maxBatchSize: number;
}

export function loadConfig(): AppConfig {
  return {
    port: Number(process.env.PORT ?? 3001),
    host: process.env.HOST ?? "127.0.0.1",
    dbPath: process.env.DB_PATH ?? "./data/sentinellite.sqlite",
    ingestApiKey: process.env.INGEST_API_KEY ?? "dev-ingest-key-change-me",
    webhookUrl: process.env.WEBHOOK_URL ?? "",
    rulesPath: process.env.RULES_PATH ?? path.join(__dirname, "..", "rules", "default-rules.json"),
    maxBatchSize: Number(process.env.MAX_BATCH_SIZE ?? 500),
  };
}

function verifyBearerKey(headerVal: string | undefined, expectedKey: string): boolean {
  if (!headerVal || !headerVal.startsWith("Bearer ")) return false;
  const provided = headerVal.slice("Bearer ".length).trim();
  const a = crypto.createHash("sha256").update(provided).digest();
  const b = crypto.createHash("sha256").update(expectedKey).digest();
  return crypto.timingSafeEqual(a, b);
}

async function dispatchWebhook(url: string, alert: AlertRecord) {
  if (!url) return;
  try {
    await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        source: "sentinel-lite",
        alert,
      }),
    });
  } catch {
    // Non-blocking best-effort delivery in MVP
  }
}

export function buildServer(config: AppConfig = loadConfig()) {
  const store = initDb(config.dbPath);
  const rules = loadRules(config.rulesPath);
  const app = Fastify({ logger: false, bodyLimit: 5 * 1024 * 1024 });

  app.addHook("onRequest", async (req, reply) => {
    reply.header("X-Content-Type-Options", "nosniff");
    reply.header("X-Frame-Options", "DENY");
    reply.header("Referrer-Policy", "no-referrer");
    reply.header(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; base-uri 'none'"
    );
    if (req.url.startsWith("/api/")) {
      reply.header("Cache-Control", "no-store");
    }
  });

  app.get("/health", async () => ({ status: "ok", rulesLoaded: rules.length }));

  app.get("/", async (_req, reply) => {
    const html = fs.readFileSync(path.join(publicDir, "index.html"), "utf8");
    return reply.type("text/html; charset=utf-8").send(html);
  });

  app.post("/api/ingest", async (req, reply) => {
    if (!verifyBearerKey(req.headers.authorization, config.ingestApiKey)) {
      return reply.code(401).send({ error: "Unauthorized collector API key" });
    }

    const body = req.body as any;
    const rawEvents: RawLogEvent[] = Array.isArray(body?.events)
      ? body.events
      : body && typeof body === "object"
        ? [body]
        : [];

    if (rawEvents.length === 0) {
      return reply.code(400).send({ error: "Provide an event object or { events: [...] }" });
    }
    if (rawEvents.length > config.maxBatchSize) {
      return reply.code(413).send({ error: `Batch exceeds max size of ${config.maxBatchSize}` });
    }

    const alertsCreated: AlertRecord[] = [];
    for (const raw of rawEvents) {
      const normalized = normalizeEvent(raw, crypto.randomUUID());
      store.insertEvent(normalized);
      const fired = evaluateRules(normalized, rules, store, normalized.ts);
      for (const alert of fired) {
        alertsCreated.push(alert);
        void dispatchWebhook(config.webhookUrl, alert);
      }
    }

    return reply.code(202).send({
      ingested: rawEvents.length,
      alertsTriggered: alertsCreated.length,
      alerts: alertsCreated,
    });
  });

  app.get("/api/stats", async () => store.getStats());

  app.get("/api/events", async (req) => {
    const q = req.query as Record<string, string | undefined>;
    return store.listEvents({
      q: q.q,
      source: q.source,
      severity: q.severity,
      eventType: q.eventType,
      limit: q.limit ? Number(q.limit) : 50,
    });
  });

  app.get("/api/alerts", async (req) => {
    const q = req.query as Record<string, string | undefined>;
    return store.listAlerts({
      status: q.status,
      severity: q.severity,
      limit: q.limit ? Number(q.limit) : 50,
    });
  });

  app.patch("/api/alerts/:id", async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = req.body as { status?: string } | undefined;
    const allowed = new Set<AlertStatus>(["open", "acknowledged", "resolved", "false_positive"]);
    if (!body?.status || !allowed.has(body.status as AlertStatus)) {
      return reply.code(400).send({ error: "Invalid alert status" });
    }
    const ok = store.updateAlertStatus(id, body.status as AlertStatus, Date.now());
    if (!ok) return reply.code(404).send({ error: "Alert not found" });
    return { id, status: body.status };
  });

  app.get("/api/rules", async () => rules);

  app.addHook("onClose", async () => {
    store.close();
  });

  return { app, store, rules };
}

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const config = loadConfig();
  const { app } = buildServer(config);
  app.listen({ port: config.port, host: config.host }).then(() => {
    console.log(`SentinelLite SIEM running at http://${config.host}:${config.port}`);
  });
}
