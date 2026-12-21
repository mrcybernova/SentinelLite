import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildServer } from "../dist/server.js";

test("ingestion auth, brute-force threshold, cooldown dedup, and triage workflow", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sentinellite-test-"));
  const dbPath = path.join(tmpDir, "test.sqlite");
  const apiKey = "test-key-123";

  const { app } = buildServer({
    port: 0,
    host: "127.0.0.1",
    dbPath,
    ingestApiKey: apiKey,
    webhookUrl: "",
    rulesPath: path.resolve("rules/default-rules.json"),
    maxBatchSize: 100,
  });

  await app.listen({ port: 0, host: "127.0.0.1" });
  const baseUrl = `http://127.0.0.1:${app.server.address().port}`;

  try {
    // 1. Unauthorized ingest must return 401
    const unauth = await fetch(`${baseUrl}/api/ingest`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ eventType: "login_failed" }),
    });
    assert.equal(unauth.status, 401);

    // 2. Send 6 failed logins from the same IP -> should trigger exactly 1 alert (cooldown dedup)
    const now = Date.now();
    const batch = Array.from({ length: 6 }, (_, i) => ({
      timestamp: now + i * 1000,
      source: "ssh",
      eventType: "login_failed",
      severity: "medium",
      srcIp: "203.0.113.55",
      actor: "root",
      message: "bad password",
    }));

    const ingestRes = await fetch(`${baseUrl}/api/ingest`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({ events: batch }),
    });
    assert.equal(ingestRes.status, 202);
    const body = await ingestRes.json();
    assert.equal(body.ingested, 6);
    assert.equal(body.alertsTriggered, 1);

    // 3. Triage alert to resolved
    const alertId = body.alerts[0].id;
    const patchRes = await fetch(`${baseUrl}/api/alerts/${alertId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status: "resolved" }),
    });
    assert.equal(patchRes.status, 200);
    const stats = await (await fetch(`${baseUrl}/api/stats`)).json();
    assert.equal(stats.totalEvents, 6);
    assert.equal(stats.openAlerts, 0);
  } finally {
    await app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
