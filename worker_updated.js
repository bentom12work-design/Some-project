/**
 * Enterprise Serverless Log Threat Scanner  -  v2 (tiered session classifier)
 *
 * Trigger : Supabase Database Webhook (POST) when a file lands in the
 *           "incoming-logs" storage bucket.
 * Output  : rows in `detected_threats` + one row in `scan_benchmarks`
 *           (table columns are unchanged from v1).
 *
 * Session classification (derived from the intrusion dataset analysis):
 *   BLOCK  - any hard rule matches (100% attack precision on the dataset)
 *              H1  failed_logins   >= 3
 *              H2  login attempts  >= 7
 *              H3  ip reputation   >  0.6
 *              H4  Unknown browser AND attempts >= 4
 *   REVIEW - no hard rule, but session duration > 3000 s (weak signal,
 *            roughly 1 in 3 are attacks -> human review, never auto-block)
 *   ALLOW  - everything else
 *
 * Features with no measurable signal (encryption, protocol, packet size,
 * unusual-time flag) are deliberately NOT used for classification.
 *
 * Log line format (key=value, any order). Short or dataset-style names work:
 *   session|session_id  attempts|login_attempts  failed_logins
 *   rep|ip_reputation_score  dur|session_duration  browser|browser_type
 *   pkt|network_packet_size  enc|encryption_used  unusual_time|unusual_time_access
 */

// ---- Tunable thresholds ---------------------------------------------------
const CFG = {
  FAILED_LOGINS_BLOCK: 3, // >= 3 failed logins
  ATTEMPTS_BLOCK: 7, // >= 7 login attempts
  REP_BLOCK: 0.6, // reputation strictly greater than 0.6
  UNKNOWN_BROWSER_ATTEMPTS: 4, // Unknown client AND >= 4 attempts
  REVIEW_DURATION_S: 3000, // long session -> REVIEW tier
  AGG_FAILED_AUTH_PER_IP: 5, // R12a
  AGG_HTTP_ERRORS_PER_IP: 15, // R12b
  INSERT_CHUNK: 500, // rows per Supabase insert request
};

// ---- Rule catalogue for the telemetry classifier --------------------------
const RULES = {
  H1: {
    name: `H1: Failed Logins >= ${CFG.FAILED_LOGINS_BLOCK}`,
    severity: "HIGH",
    score: 90,
    evidence: (s) => `failed_logins=${s.failed}`,
  },
  H2: {
    name: `H2: Login Attempts >= ${CFG.ATTEMPTS_BLOCK}`,
    severity: "HIGH",
    score: 88,
    evidence: (s) => `attempts=${s.attempts}`,
  },
  H3: {
    name: `H3: IP Reputation > ${CFG.REP_BLOCK}`,
    severity: "HIGH",
    score: 90,
    evidence: (s) => `rep=${s.rep}`,
  },
  H4: {
    name: `H4: Unknown Client + Attempts >= ${CFG.UNKNOWN_BROWSER_ATTEMPTS}`,
    severity: "HIGH",
    score: 86,
    evidence: (s) => `browser=Unknown, attempts=${s.attempts}`,
  },
  V1: {
    name: `V1: Long Session > ${CFG.REVIEW_DURATION_S}s (Review)`,
    severity: "MEDIUM",
    score: 55,
    evidence: (s) => `dur=${s.dur}s`,
  },
};

// ---- Field extraction (pre-compiled, with dataset-style aliases) ----------
const NUM = "([-+]?\\d+(?:\\.\\d+)?)";
const TOK = "([^\\s,;]+)";
const mk = (keys, valueRe) => keys.map((k) => new RegExp(`\\b${k}=${valueRe}`, "i"));
const FIELD = {
  session: mk(["session", "session_id"], TOK),
  failed: mk(["failed_logins"], NUM),
  attempts: mk(["attempts", "login_attempts"], NUM),
  rep: mk(["rep", "ip_reputation_score"], NUM),
  dur: mk(["dur", "session_duration"], NUM),
  browser: mk(["browser", "browser_type"], TOK),
};

function getNum(line, regexes) {
  for (const rx of regexes) {
    const m = line.match(rx);
    if (m) return Number(m[1]);
  }
  return null;
}

function getTok(line, regexes) {
  for (const rx of regexes) {
    const m = line.match(rx);
    if (m) return m[1];
  }
  return null;
}

// ---- The classifier -------------------------------------------------------
function classifySession(s) {
  const hard = [];
  if (s.failed >= CFG.FAILED_LOGINS_BLOCK) hard.push("H1");
  if (s.attempts !== null && s.attempts >= CFG.ATTEMPTS_BLOCK) hard.push("H2");
  if (s.rep !== null && s.rep > CFG.REP_BLOCK) hard.push("H3");
  if (
    s.browser &&
    s.browser.toLowerCase() === "unknown" &&
    s.attempts !== null &&
    s.attempts >= CFG.UNKNOWN_BROWSER_ATTEMPTS
  ) {
    hard.push("H4");
  }
  if (hard.length > 0) return { tier: "BLOCK", rules: hard };
  if (s.dur !== null && s.dur > CFG.REVIEW_DURATION_S) {
    return { tier: "REVIEW", rules: ["V1"] };
  }
  return { tier: "ALLOW", rules: [] };
}

// ---- Signature patterns for raw log text (R01 - R04) ----------------------
// v2 change: bare "--" and "/*" matched far too many ordinary log lines
// (separators, globs). They now require SQL-comment context.
const sqliPattern =
  /(' OR '1'='1|\bOR\s+1=1\b|\bUNION\s+SELECT\b|\bSELECT\s+.+\s+FROM\b|\bDROP\s+TABLE\b|\bINSERT\s+INTO\b|['";)]\s*--|\/\*.*?\*\/)/i;
const xssCodePattern =
  /(<script\b|javascript:|onerror\s*=|onload\s*=|\beval\s*\(|base64_decode\s*\(|\$\{[^}]+\})/i;
const pathRcePattern =
  /(\/etc\/passwd|\/etc\/shadow|win\.ini|\.\.\/|\.\.\\|cmd\.exe|\/bin\/sh|\bpowershell\b)/i;
const scannerToolPattern =
  /\b(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wpscan|hydra|curl|python-requests)\b/i;
const failedAuthTextPattern =
  /(Failed password|Invalid user|401 Unauthorized|authentication failure)/gi;
const httpErrorPattern = /\s(403|404|500|502|503)\s/;
const ipPattern =
  /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/;

// ---- Helpers --------------------------------------------------------------
const jsonHeaders = { "Content-Type": "application/json" };

async function insertInChunks(url, headers, rows, size) {
  for (let i = 0; i < rows.length; i += size) {
    const res = await fetch(url, {
      method: "POST",
      headers,
      body: JSON.stringify(rows.slice(i, i + size)),
    });
    if (!res.ok) return { ok: false, res };
  }
  return { ok: true };
}

export default {
  async fetch(request, env, ctx) {
    if (request.method !== "POST") {
      return new Response("Enterprise Serverless Log Threat Scanner is running.", {
        status: 200,
      });
    }

    // 1. Verify Bearer token sent by Supabase Database Webhook / caller
    const authHeader = request.headers.get("Authorization");
    if (!env.WEBHOOK_SECRET || authHeader !== `Bearer ${env.WEBHOOK_SECRET}`) {
      return new Response("Unauthorized", { status: 401 });
    }

    if (!env.SUPABASE_URL || !env.SUPABASE_SERVICE_KEY) {
      return new Response(
        JSON.stringify({
          status: "config_error",
          error: "Missing SUPABASE_URL or SUPABASE_SERVICE_KEY in Worker secrets",
        }),
        { status: 500, headers: jsonHeaders }
      );
    }

    const supabaseUrl = env.SUPABASE_URL.trim().replace(/\/+$/, "");
    const serviceKey = env.SUPABASE_SERVICE_KEY.trim();

    const startTime = performance.now();
    let payload;
    try {
      payload = await request.json();
    } catch {
      return new Response("Invalid JSON payload", { status: 400 });
    }

    const record = payload?.record;
    if (!record || record.bucket_id !== "incoming-logs" || !record.name) {
      return new Response(
        JSON.stringify({ status: "ignored", reason: "Not incoming-logs object" }),
        { status: 200, headers: jsonHeaders }
      );
    }

    // 2. Download uploaded log file from Supabase Storage
    const encodedPath = record.name
      .split("/")
      .map((segment) => encodeURIComponent(segment))
      .join("/");
    const downloadUrl = `${supabaseUrl}/storage/v1/object/${record.bucket_id}/${encodedPath}`;

    const fileRes = await fetch(downloadUrl, {
      headers: {
        apikey: serviceKey,
        Authorization: `Bearer ${serviceKey}`,
      },
    });

    if (!fileRes.ok) {
      const errText = await fileRes.text();
      return new Response(
        JSON.stringify({
          status: "storage_download_failed",
          http_status: fileRes.status,
          error: errText,
        }),
        { status: 502, headers: jsonHeaders }
      );
    }

    const logText = await fileRes.text();
    const lines = logText.split(/\r?\n/).filter((line) => line.trim().length > 0);

    // 3. Detection engine
    const threats = [];
    const ruleBreakdown = {};
    const tierCounts = { BLOCK: 0, REVIEW: 0, ALLOW: 0 };
    const failedAuthByIp = {};
    const errorCountByIp = {};

    function recordThreat(entry) {
      threats.push(entry);
      ruleBreakdown[entry.threat_type] = (ruleBreakdown[entry.threat_type] || 0) + 1;
    }

    for (const line of lines) {
      const ipMatch = line.match(ipPattern);
      const sourceIp = ipMatch ? ipMatch[0] : "unknown";
      const sessionId = getTok(line, FIELD.session);
      const lineTag = sessionId ? `[${sessionId}] ` : "";

      // R01: SQL Injection
      if (sqliPattern.test(line)) {
        recordThreat({
          file_name: record.name,
          source_ip: sourceIp,
          threat_type: "R01: SQL Injection Signature",
          severity: "CRITICAL",
          risk_score: 95,
          raw_evidence: `${lineTag}${line.slice(0, 220)}`,
        });
      }

      // R02: XSS / Script / Code Injection
      if (xssCodePattern.test(line)) {
        recordThreat({
          file_name: record.name,
          source_ip: sourceIp,
          threat_type: "R02: XSS / Code Injection",
          severity: "CRITICAL",
          risk_score: 92,
          raw_evidence: `${lineTag}${line.slice(0, 220)}`,
        });
      }

      // R03: Path Traversal / OS Command Execution
      if (pathRcePattern.test(line)) {
        recordThreat({
          file_name: record.name,
          source_ip: sourceIp,
          threat_type: "R03: Path Traversal / RCE",
          severity: "CRITICAL",
          risk_score: 96,
          raw_evidence: `${lineTag}${line.slice(0, 220)}`,
        });
      }

      // R04: Scanner / Offensive Tooling
      if (scannerToolPattern.test(line)) {
        recordThreat({
          file_name: record.name,
          source_ip: sourceIp,
          threat_type: "R04: Scanner / Automated Tooling",
          severity: "HIGH",
          risk_score: 88,
          raw_evidence: `${lineTag}${line.slice(0, 220)}`,
        });
      }

      // ---- Structured session telemetry -> tiered classifier ----
      const failedAttr = getNum(line, FIELD.failed);
      const attempts = getNum(line, FIELD.attempts);
      const rep = getNum(line, FIELD.rep);
      const dur = getNum(line, FIELD.dur);
      const browser = getTok(line, FIELD.browser);

      const authMatches = line.match(failedAuthTextPattern);
      const lineAuthFailures = Math.max(failedAttr ?? 0, authMatches ? authMatches.length : 0);

      // Per-IP aggregation inputs. Lines without an IP are skipped so that
      // unrelated lines are not lumped together under "unknown".
      if (sourceIp !== "unknown") {
        if (lineAuthFailures > 0) {
          failedAuthByIp[sourceIp] = (failedAuthByIp[sourceIp] || 0) + lineAuthFailures;
        }
        if (httpErrorPattern.test(line)) {
          errorCountByIp[sourceIp] = (errorCountByIp[sourceIp] || 0) + 1;
        }
      }

      const session = { failed: lineAuthFailures, attempts, rep, dur, browser };
      const verdict = classifySession(session);
      const hasTelemetry =
        failedAttr !== null || attempts !== null || rep !== null || dur !== null || browser !== null;

      if (hasTelemetry || verdict.tier !== "ALLOW") {
        tierCounts[verdict.tier] += 1;
      }

      for (const ruleId of verdict.rules) {
        const rule = RULES[ruleId];
        recordThreat({
          file_name: record.name,
          source_ip: sourceIp,
          threat_type: rule.name,
          severity: rule.severity,
          risk_score: rule.score,
          raw_evidence: `${lineTag}${verdict.tier}: ${rule.evidence(session)}`,
        });
      }
    }

    // R12a: Per-IP Brute-Force Aggregation
    for (const [ip, count] of Object.entries(failedAuthByIp)) {
      if (count >= CFG.AGG_FAILED_AUTH_PER_IP) {
        recordThreat({
          file_name: record.name,
          source_ip: ip,
          threat_type: "R12a: IP Brute-Force Campaign",
          severity: "HIGH",
          risk_score: 86,
          raw_evidence: `${count} aggregated failed authentication events from ${ip}`,
        });
      }
    }

    // R12b: Per-IP HTTP Error Burst / Reconnaissance
    for (const [ip, count] of Object.entries(errorCountByIp)) {
      if (count >= CFG.AGG_HTTP_ERRORS_PER_IP) {
        recordThreat({
          file_name: record.name,
          source_ip: ip,
          threat_type: "R12b: IP Reconnaissance / Error Burst",
          severity: "MEDIUM",
          risk_score: 65,
          raw_evidence: `${count} HTTP 4xx/5xx error responses from ${ip}`,
        });
      }
    }

    const latencyMs = Number((performance.now() - startTime).toFixed(2));

    const dbHeaders = {
      apikey: serviceKey,
      Authorization: `Bearer ${serviceKey}`,
      "Content-Type": "application/json",
      Prefer: "return=minimal",
    };

    // 4. Persist threats (chunked) & send alert for HIGH / CRITICAL findings
    if (threats.length > 0) {
      const ins = await insertInChunks(
        `${supabaseUrl}/rest/v1/detected_threats`,
        dbHeaders,
        threats,
        CFG.INSERT_CHUNK
      );

      if (!ins.ok) {
        const errBody = await ins.res.text();
        return new Response(
          JSON.stringify({
            status: "db_error_threats",
            http_status: ins.res.status,
            error: errBody,
          }),
          { status: 500, headers: jsonHeaders }
        );
      }

      const urgentThreats = threats.filter(
        (t) => t.severity === "HIGH" || t.severity === "CRITICAL"
      );
      if (urgentThreats.length > 0 && env.ALERT_WEBHOOK_URL) {
        const alertText = [
          `🚨 **Enterprise Threat Alert** | File: \`${record.name}\``,
          `Sessions - BLOCK: **${tierCounts.BLOCK}**, REVIEW: **${tierCounts.REVIEW}** | Urgent Findings: **${urgentThreats.length}** (Total Alerts: ${threats.length}) | Latency: **${latencyMs} ms**`,
          ...urgentThreats
            .slice(0, 6)
            .map((t) => `• [${t.severity}] ${t.threat_type} — IP \`${t.source_ip}\` (Risk: ${t.risk_score})`),
        ].join("\n");

        const alertTask = fetch(env.ALERT_WEBHOOK_URL, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ content: alertText }),
        }).catch((err) => console.error("Alert webhook error:", err));

        ctx.waitUntil(alertTask);
      }
    }

    // 5. Record scan performance metrics in scan_benchmarks
    const benchRes = await fetch(`${supabaseUrl}/rest/v1/scan_benchmarks`, {
      method: "POST",
      headers: dbHeaders,
      body: JSON.stringify({
        file_name: record.name,
        lines_processed: lines.length,
        threats_found: threats.length,
        latency_ms: latencyMs,
      }),
    });

    if (!benchRes.ok) {
      const errBody = await benchRes.text();
      return new Response(
        JSON.stringify({
          status: "db_error_benchmarks",
          http_status: benchRes.status,
          error: errBody,
        }),
        { status: 500, headers: jsonHeaders }
      );
    }

    return new Response(
      JSON.stringify({
        status: "completed",
        file: record.name,
        lines_processed: lines.length,
        threats_found: threats.length,
        session_tiers: tierCounts,
        rule_breakdown: ruleBreakdown,
        latency_ms: latencyMs,
      }),
      { status: 200, headers: jsonHeaders }
    );
  },
};
