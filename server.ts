/**
 * IDS/IPS Evasion & Snort Signature Detection Lab — Node.js Express Server
 *
 * Serves the Detection Engineering Workbench (frontend/index.html) and REST API
 * wrapping src/signatureEngine.ts on 0.0.0.0:3000.
 */

import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import type { Request, Response, NextFunction } from "express";
import {
  DEFAULT_PREPROCESSOR_CONFIG,
  type PreprocessorConfig,
} from "./src/preprocessors.ts";
import {
  BENIGN_CORPUS,
  EVASION_TECHNIQUES,
  PRESET_PAYLOADS,
  getEngine,
  getLog,
  parseSnortRuleLine,
  readSnortAlerts,
  runCoverageMatrix,
  runEvasionTest,
  simulateFragmentation,
  simulateSynScan,
  validatePcre,
} from "./src/signatureEngine.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const FRONTEND_DIR = path.join(__dirname, "frontend");
const PORT = Number(process.env.PORT) || 3000;

export function createApp() {
const app = express();

app.use(express.json({ limit: "1mb" }));

app.use((err: unknown, _req: Request, res: Response, next: NextFunction) => {
  if (err instanceof SyntaxError && "body" in err) {
    res.status(400).json({ error: "Invalid JSON request body." });
    return;
  }
  next(err);
});

app.use((req: Request, res: Response, next: NextFunction) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  if (req.method === "OPTIONS") {
    res.sendStatus(204);
    return;
  }
  next();
});

function parsePreprocessorConfig(
  raw: unknown
): Partial<PreprocessorConfig> | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const obj = raw as Record<string, unknown>;
  return {
    enableStreamReassembly:
      typeof obj.enableStreamReassembly === "boolean"
        ? obj.enableStreamReassembly
        : DEFAULT_PREPROCESSOR_CONFIG.enableStreamReassembly,
    enableHttpInspect:
      typeof obj.enableHttpInspect === "boolean"
        ? obj.enableHttpInspect
        : DEFAULT_PREPROCESSOR_CONFIG.enableHttpInspect,
    enableSqlNormalizer:
      typeof obj.enableSqlNormalizer === "boolean"
        ? obj.enableSqlNormalizer
        : DEFAULT_PREPROCESSOR_CONFIG.enableSqlNormalizer,
    enableShellDeobfuscator:
      typeof obj.enableShellDeobfuscator === "boolean"
        ? obj.enableShellDeobfuscator
        : DEFAULT_PREPROCESSOR_CONFIG.enableShellDeobfuscator,
    enablePcreWildcard:
      typeof obj.enablePcreWildcard === "boolean"
        ? obj.enablePcreWildcard
        : DEFAULT_PREPROCESSOR_CONFIG.enablePcreWildcard,
  };
}

// ---------------------------------------------------------------- GET
app.get(["/", "/index.html"], (_req: Request, res: Response) => {
  res.sendFile(path.join(FRONTEND_DIR, "index.html"));
});

app.get("/api/health", (_req: Request, res: Response) => {
  const engine = getEngine();
  res.json({
    status: "ok",
    rules: engine.rules.length,
    uptime_sec: Math.round(process.uptime()),
  });
});

app.get("/api/rules", (_req: Request, res: Response) => {
  const engine = getEngine();
  res.json({ count: engine.rules.length, rules: engine.listRules() });
});

app.get("/api/rules/export", (_req: Request, res: Response) => {
  const engine = getEngine();
  res.json({
    snort_rules: engine.exportSnortRules(),
    snort_lua: engine.exportSnortLua(),
  });
});

app.get("/api/techniques", (_req: Request, res: Response) => {
  res.json({ techniques: EVASION_TECHNIQUES });
});

app.get("/api/presets", (_req: Request, res: Response) => {
  res.json({ presets: PRESET_PAYLOADS, benign_corpus: BENIGN_CORPUS });
});

app.get("/api/log", (req: Request, res: Response) => {
  const rawLimit = req.query.limit;
  const parsed = Number.parseInt(
    typeof rawLimit === "string" ? rawLimit : "50",
    10
  );
  const limit = Number.isFinite(parsed) && parsed > 0 ? parsed : 50;
  res.json({ log: getLog(limit) });
});

app.get("/api/snort-alerts", (req: Request, res: Response) => {
  const rawLimit = req.query.limit;
  const parsed = Number.parseInt(
    typeof rawLimit === "string" ? rawLimit : "100",
    10
  );
  const limit =
    Number.isFinite(parsed) && parsed > 0 ? Math.min(500, parsed) : 100;
  res.json(readSnortAlerts(limit));
});

// --------------------------------------------------------------- POST
app.post("/api/test", (req: Request, res: Response) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const payload = String(body.payload ?? "").trim();
  const protocol = String(body.protocol ?? "http").trim().toLowerCase();
  const synFlag = Boolean(body.syn_flag ?? false);
  const recordLog =
    typeof body.record_log === "boolean" ? body.record_log : true;
  const srcKey = String(body.src_key ?? "lab-client");
  const preprocessorConfig = parsePreprocessorConfig(body.preprocessor_config);

  let techniqueInput: string | string[];
  if (Array.isArray(body.techniques) && body.techniques.length > 0) {
    techniqueInput = body.techniques.map((t) => String(t).trim()).filter(Boolean);
  } else {
    techniqueInput = String(body.technique ?? "none").trim();
  }

  if (!payload) {
    res.status(400).json({ error: "Missing required 'payload' field." });
    return;
  }

  const result = runEvasionTest(
    payload,
    techniqueInput,
    protocol,
    srcKey,
    synFlag,
    preprocessorConfig,
    { recordLog }
  );
  res.json(result);
});

app.post("/api/matrix", (req: Request, res: Response) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const preprocessorConfig = parsePreprocessorConfig(body.preprocessor_config);
  const report = runCoverageMatrix(preprocessorConfig);
  res.json(report);
});

app.post("/api/simulate/fragments", (req: Request, res: Response) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const payload = String(body.payload ?? "").trim();
  const protocol = String(body.protocol ?? "http").trim().toLowerCase();
  const mtuBytes = Number(body.mtu_bytes ?? 8);
  const outOfOrder = body.out_of_order !== false;

  if (!payload) {
    res.status(400).json({ error: "Missing required 'payload' field." });
    return;
  }

  const result = simulateFragmentation(
    payload,
    protocol,
    Number.isFinite(mtuBytes) ? mtuBytes : 8,
    outOfOrder
  );
  res.json(result);
});

app.post("/api/simulate/syn-scan", (req: Request, res: Response) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const packetCount = Number(body.packet_count ?? 12);
  const intervalMs = Number(body.interval_ms ?? 250);
  const thresholdCount = Number(body.threshold_count ?? 5);
  const thresholdWindowSec = Number(body.threshold_window_sec ?? 10);

  const result = simulateSynScan(
    Number.isFinite(packetCount) ? packetCount : 12,
    Number.isFinite(intervalMs) ? intervalMs : 250,
    Number.isFinite(thresholdCount) ? thresholdCount : 5,
    Number.isFinite(thresholdWindowSec) ? thresholdWindowSec : 10
  );
  res.json(result);
});

app.post("/api/rules/export-bundle", (req: Request, res: Response) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const cfg = {
    ...DEFAULT_PREPROCESSOR_CONFIG,
    ...(parsePreprocessorConfig(body.preprocessor_config) ?? {}),
  };
  const engine = getEngine();
  res.json({
    snort_rules: engine.exportSnortRules(),
    snort_lua: engine.exportSnortLua(cfg),
  });
});

app.post("/api/rules/add", (req: Request, res: Response) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const engine = getEngine();
  const msg = String(body.msg ?? "").trim();

  let content: string[] = [];
  if (typeof body.content === "string") {
    content = body.content
      .split(",")
      .map((c) => c.trim())
      .filter(Boolean);
  } else if (Array.isArray(body.content)) {
    content = body.content.map((c) => String(c).trim()).filter(Boolean);
  }

  let negatedContent: string[] = [];
  if (typeof body.negated_content === "string") {
    negatedContent = body.negated_content
      .split(",")
      .map((c) => c.trim())
      .filter(Boolean);
  } else if (Array.isArray(body.negated_content)) {
    negatedContent = body.negated_content
      .map((c) => String(c).trim())
      .filter(Boolean);
  }

  const pcreRaw = body.pcre ? String(body.pcre).trim() : null;
  if (pcreRaw) {
    const pcreCheck = validatePcre(pcreRaw);
    if (!pcreCheck.valid) {
      res.status(400).json({
        error: `Invalid PCRE pattern: ${pcreCheck.error}`,
      });
      return;
    }
  }

  const protocol = String(body.protocol ?? "any").trim().toLowerCase();
  const severity = String(body.severity ?? "medium").trim().toLowerCase();
  const category = String(body.category ?? "signature").trim().toLowerCase();
  const nocase =
    typeof body.nocase === "boolean" ? body.nocase : true;
  const flags = body.flags ? String(body.flags).trim() || null : null;

  const parseOptionalInt = (val: unknown): number | null => {
    if (val === undefined || val === null || val === "") return null;
    const n = Number.parseInt(String(val), 10);
    return Number.isFinite(n) ? n : null;
  };

  const minLen = parseOptionalInt(body.min_len);
  const thresholdCount = parseOptionalInt(body.threshold_count);
  const thresholdSeconds =
    parseOptionalInt(body.threshold_seconds) ??
    (thresholdCount !== null ? 10 : null);
  const sid = parseOptionalInt(body.sid);
  const rev = parseOptionalInt(body.rev) ?? 1;

  if (
    !msg ||
    (content.length === 0 &&
      negatedContent.length === 0 &&
      !pcreRaw &&
      minLen === null &&
      thresholdCount === null)
  ) {
    res.status(400).json({
      error:
        "'msg' and at least one 'content' token, 'pcre' pattern, 'min_len', or 'threshold_count' are required.",
    });
    return;
  }

  if (minLen !== null && minLen < 0) {
    res.status(400).json({ error: "'min_len' must be a non-negative integer." });
    return;
  }
  if (thresholdCount !== null && thresholdCount < 1) {
    res.status(400).json({ error: "'threshold_count' must be at least 1." });
    return;
  }
  if (thresholdSeconds !== null && thresholdSeconds < 1) {
    res.status(400).json({ error: "'threshold_seconds' must be at least 1." });
    return;
  }

  const newRule = engine.addRule(msg, content, protocol, severity, {
    sid,
    rev,
    negated_content: negatedContent,
    pcre: pcreRaw,
    nocase,
    flags,
    category,
    min_len: minLen,
    threshold_count: thresholdCount,
    threshold_seconds: thresholdSeconds,
  });
  res.json({ status: "created", rule: newRule });
});

app.post("/api/rules/import", (req: Request, res: Response) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const rawText = String(body.snort_text ?? "").trim();
  if (!rawText) {
    res.status(400).json({ error: "Provide at least one Snort rule line." });
    return;
  }

  const engine = getEngine();
  // Join Snort multi-line backslash continuations before splitting into rule lines
  const lines = rawText
    .replace(/\\\r?\n/g, " ")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith("#"));

  const imported = [];
  const errors: string[] = [];

  for (const line of lines) {
    const parsed = parseSnortRuleLine(line);
    if (!parsed) {
      errors.push(`Could not parse rule: ${line.slice(0, 80)}`);
      continue;
    }
    if (parsed.pcre) {
      const pcreCheck = validatePcre(parsed.pcre);
      if (!pcreCheck.valid) {
        errors.push(`Invalid PCRE in "${parsed.msg}": ${pcreCheck.error}`);
        continue;
      }
    }
    const created = engine.addRule(
      parsed.msg,
      parsed.content,
      parsed.protocol,
      parsed.severity,
      {
        sid: parsed.sid,
        rev: parsed.rev,
        negated_content: parsed.negated_content,
        pcre: parsed.pcre,
        nocase: parsed.nocase,
        flags: parsed.flags,
        min_len: parsed.min_len,
        threshold_count: parsed.threshold_count,
        threshold_seconds: parsed.threshold_seconds,
        category: parsed.category,
      }
    );
    imported.push(created);
  }

  if (imported.length === 0) {
    res.status(400).json({
      error: errors[0] || "No valid Snort rules found.",
      errors,
    });
    return;
  }

  res.json({ status: "imported", count: imported.length, rules: imported, errors });
});

app.post("/api/rules/delete", (req: Request, res: Response) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const engine = getEngine();
  const rawSid = body.sid;

  if (rawSid === undefined || rawSid === null || rawSid === "") {
    res.status(400).json({ error: "Missing required 'sid' field." });
    return;
  }

  const sid = Number.parseInt(String(rawSid), 10);
  if (!Number.isFinite(sid)) {
    res.status(400).json({ error: "Invalid 'sid' field." });
    return;
  }

  const ok = engine.deleteRule(sid);
  if (ok) {
    res.json({ status: "deleted", sid });
  } else {
    res.status(404).json({
      error: `No custom rule with sid ${sid} (built-in rules cannot be deleted).`,
    });
  }
});

  return app;
}

const isMain =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(__filename);

if (isMain) {
  const app = createApp();
  app.listen(PORT, "0.0.0.0", () => {
    console.log(
      `IDS/IPS Evasion & Snort Signature Detection Lab running at http://0.0.0.0:${PORT}/`
    );
  });
}
