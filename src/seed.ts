const baseUrl = process.env.SIEM_URL ?? "http://127.0.0.1:3001";
const apiKey = process.env.INGEST_API_KEY ?? "dev-ingest-key-change-me";

const now = Date.now();
const events = [
  // Normal baseline traffic
  {
    timestamp: now - 120_000,
    source: "app-auth",
    eventType: "login_success",
    severity: "low",
    srcIp: "10.0.0.15",
    actor: "ada@company.local",
    action: "session_create",
    status: "success",
    message: "SSO login succeeded",
  },
  // Brute-force burst (triggers brute-force-ip threshold rule)
  ...Array.from({ length: 6 }, (_, i) => ({
    timestamp: now - 30_000 + i * 2_000,
    source: "ssh",
    eventType: "login_failed",
    severity: "medium",
    srcIp: "203.0.113.42",
    actor: "root",
    action: "ssh_auth",
    status: "failure",
    message: "Failed password for root from 203.0.113.42 port 51234 ssh2",
  })),
  // Privilege escalation (triggers critical match rule)
  {
    timestamp: now - 12_000,
    source: "iam",
    eventType: "privilege_escalation",
    severity: "critical",
    srcIp: "198.51.100.24",
    actor: "svc-deploy",
    action: "role_assign",
    status: "success",
    message: "Assigned SuperAdmin role to svc-deploy outside change window",
  },
  // SQLi probe (triggers sqli-probe match rule)
  {
    timestamp: now - 5_000,
    source: "nginx",
    eventType: "http_request",
    severity: "high",
    srcIp: "192.0.2.99",
    actor: "anonymous",
    action: "GET /api/users",
    status: "blocked",
    message: "GET /api/users?id=1 UNION SELECT password_hash FROM users --",
  },
];

const res = await fetch(`${baseUrl}/api/ingest`, {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    Authorization: `Bearer ${apiKey}`,
  },
  body: JSON.stringify({ events }),
});

console.log("Seed status:", res.status, await res.json());
