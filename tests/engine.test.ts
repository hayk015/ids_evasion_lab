/**
 * Automated Unit & Live Express API Integration Tests
 *
 * Run: npm test
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import type { AddressInfo } from "node:net";
import type http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { createApp } from "../server.ts";
import { PreprocessorPipeline } from "../src/preprocessors.ts";
import {
  BENIGN_CORPUS,
  EVASION_TECHNIQUES,
  PRESET_PAYLOADS,
  SignatureEngine,
  decodeSnortContent,
  parseSnortFastLine,
  parseSnortRuleLine,
  resetEngineState,
  runCoverageMatrix,
  runEvasionTest,
  simulateFragmentation,
  simulateSynScan,
  validatePcre,
} from "../src/signatureEngine.ts";

let testLogDir: string;
let prevLogDir: string | undefined;

before(() => {
  prevLogDir = process.env.IDS_LOG_DIR;
  testLogDir = fs.mkdtempSync(path.join(os.tmpdir(), "ids-evasion-lab-tests-"));
  process.env.IDS_LOG_DIR = testLogDir;
  resetEngineState();
});

after(() => {
  resetEngineState();
  if (prevLogDir === undefined) {
    delete process.env.IDS_LOG_DIR;
  } else {
    process.env.IDS_LOG_DIR = prevLogDir;
  }
  fs.rmSync(testLogDir, { recursive: true, force: true });
});

describe("PreprocessorPipeline", () => {
  const pipe = new PreprocessorPipeline();

  it("reassembles fragmented packet streams", () => {
    const [norm, actions] = pipe.process(
      "GET /etc/pa \u2026[FRAGMENT BOUNDARY]\u2026 sswd HTTP/1.1",
      "tcp"
    );
    assert.ok(norm.includes("/etc/passwd"));
    assert.ok(actions.some((a) => a.includes("stream_reassembly")));
  });

  it("strips shell variable concatenation while preserving adjacent letters", () => {
    const evaded = "'$u $uU$u'N'$uI$u'O'$u'N'$u $uS$uE$u'L'$uE$uC$uT";
    const [norm, actions] = pipe.process(evaded, "http");
    assert.ok(norm.includes("UNION SELECT"));
    assert.ok(actions.some((a) => a.includes("shell_deobfuscator")));
  });

  it("preserves JNDI/template payloads and URI schemes (ldap://, http://)", () => {
    const [norm] = pipe.process("${jndi:ldap://evil.test/a}", "http");
    assert.equal(norm, "${jndi:ldap://evil.test/a}");

    const [httpNorm] = pipe.process(
      "http://evil.lab//assets/./../etc/passwd",
      "http"
    );
    assert.equal(httpNorm, "http://evil.lab/etc/passwd");
  });

  it("decodes base64 pipe commands", () => {
    const [norm, actions] = pipe.process(
      "echo Y2F0IC9ldGMvcGFzc3dk | base64 -d | sh",
      "tcp"
    );
    assert.equal(norm, "cat /etc/passwd");
    assert.ok(actions.some((a) => a.includes("base64")));
  });

  it("decodes double URL encoding and canonicalizes relative path traversal", () => {
    const [norm, actions] = pipe.process("/%252e/%252fetc%252fpasswd", "http");
    assert.ok(norm.includes("/etc/passwd"));
    assert.ok(actions.some((a) => a.includes("percent-decoded")));
  });

  it("decodes HTTP/1.1 chunked transfer bodies including embedded newlines and chunk extensions", () => {
    const chunked = "4\r\ncmd.\r\n3\r\nexe\r\n0\r\n\r\n";
    const [norm, actions] = pipe.process(chunked, "http");
    assert.equal(norm, "cmd.exe");
    assert.ok(actions.some((a) => a.includes("chunked")));

    // 11 bytes: "UNION\nSELEC" (includes an embedded newline) + 1 byte: "T"
    const multilineChunked = "b;ext=1\r\nUNION\nSELEC\r\n1\r\nT\r\n0\r\n\r\n";
    const [mlNorm, mlActions] = pipe.process(multilineChunked, "http");
    assert.equal(mlNorm, "UNION SELECT");
    assert.ok(mlActions.some((a) => a.includes("chunked")));
  });

  it("normalizes Unicode homoglyphs to ASCII", () => {
    const [norm, actions] = pipe.process("UN\u0456\u03bfN SELEC\u0442", "http");
    assert.ok(norm.includes("UNioN"));
    assert.ok(actions.some((a) => a.includes("homoglyphs")));
  });

  it("strips SQL inline comments and normalizes scientific notation", () => {
    const [norm, actions] = pipe.process(
      "admin' UN/**/ION SE/**/LECT 1e0=1e0--",
      "http"
    );
    assert.ok(norm.includes("UNION SELECT 1=1"));
    assert.ok(actions.some((a) => a.includes("sql_normalizer")));
  });

  it("decodes hex byte escapes and strips null bytes", () => {
    const [hexNorm] = pipe.process("\\x63\\x6d\\x64.exe", "tcp");
    assert.equal(hexNorm, "cmd.exe");

    const [nullNorm] = pipe.process("/etc/%00passwd", "http");
    assert.equal(nullNorm, "/etc/passwd");
  });
});

describe("SignatureEngine & Simulators", () => {
  it("remediates all 98 preset x evasion combinations with 0% false positives", () => {
    const report = runCoverageMatrix();
    assert.equal(
      report.summary.total_tests,
      PRESET_PAYLOADS.length * (Object.keys(EVASION_TECHNIQUES).length - 1)
    );
    assert.equal(report.summary.blind_spots, 0);
    assert.equal(report.summary.tuned_remediation_rate, 100);
    assert.equal(report.summary.false_positives, 0);
    assert.equal(report.summary.benign_total, BENIGN_CORPUS.length);
  });

  it("exposes blind spots when http_inspect is disabled", () => {
    const report = runCoverageMatrix({ enableHttpInspect: false });
    assert.ok(report.summary.blind_spots > 0);
  });

  it("defeats 3-layer chained multi-pass evasions", () => {
    const res = runEvasionTest(
      "' UNION SELECT username, password FROM users-- -",
      ["inline_comment", "double_url_encode", "fragmentation"],
      "http",
      "chain-unit-test",
      false,
      undefined,
      { recordLog: false, incrementHits: false }
    );
    assert.equal(res.baseline.blocked, true);
    assert.equal(res.bypassed_detection, true);
    assert.equal(res.remediated_detection, true);
    assert.ok(res.preprocessor_trace.length >= 3);
  });

  it("triggers TCP SYN port scan threshold on the 5th SYN packet", () => {
    const eng = new SignatureEngine();
    eng.tracker.reset();
    for (let i = 0; i < 4; i++) {
      assert.deepEqual(
        eng.evaluate("SYN", "tcp", "scanner-unit", true, false, false),
        []
      );
    }
    const matches = eng.evaluate("SYN", "tcp", "scanner-unit", true, false, false);
    assert.ok(matches.some((m) => m.sid === 1000009));
  });

  it("does not trigger TCP SYN scan threshold across 6 consecutive TCP evasion runs with synFlag=false", () => {
    for (let i = 0; i < 6; i++) {
      const res = runEvasionTest(
        "; cat /etc/passwd",
        "base64_pipe",
        "tcp",
        "tcp-nosyn-regression",
        false,
        undefined,
        { recordLog: false, incrementHits: false }
      );
      assert.equal(res.baseline.blocked, true);
      assert.equal(res.after_evasion.blocked, false);
      assert.equal(res.bypassed_detection, true);
      assert.equal(res.remediated_detection, true);
    }
  });

  it("parses sid, rev, strict nocase, negated hex content, and exports $HTTP_PORTS", () => {
    const parsedCaseSensitive = parseSnortRuleLine(
      'alert http any any -> any any (msg:"CASE SENSITIVE LFI"; content:"/etc/passwd"; sid:1000210; rev:3;)'
    );
    assert.ok(parsedCaseSensitive !== null);
    assert.equal(parsedCaseSensitive.sid, 1000210);
    assert.equal(parsedCaseSensitive.rev, 3);
    assert.equal(parsedCaseSensitive.nocase, false);

    const parsedNegHex = parseSnortRuleLine(
      'alert icmp any any -> any any (msg:"ICMP NON-ZERO"; dsize:>64; content:"|00 00 00 00|", offset 0, depth 4, not; sid:1000211; rev:2;)'
    );
    assert.ok(parsedNegHex !== null);
    assert.equal(parsedNegHex.category, "anomaly");
    assert.equal(parsedNegHex.min_len, 64);
    assert.deepEqual(parsedNegHex.negated_content, ["|00 00 00 00|"]);
    assert.equal(decodeSnortContent("|00 00 00 00|"), "\x00\x00\x00\x00");

    assert.equal(validatePcre("/[unclosed/i").valid, false);
    assert.equal(validatePcre("/valid|pattern/i").valid, true);

    const eng = new SignatureEngine();
    const csRule = eng.addRule(
      parsedCaseSensitive.msg,
      parsedCaseSensitive.content,
      parsedCaseSensitive.protocol,
      parsedCaseSensitive.severity,
      {
        sid: parsedCaseSensitive.sid,
        rev: parsedCaseSensitive.rev,
        nocase: parsedCaseSensitive.nocase,
      }
    );
    const icmpRule = eng.addRule(
      parsedNegHex.msg,
      parsedNegHex.content,
      parsedNegHex.protocol,
      parsedNegHex.severity,
      {
        sid: parsedNegHex.sid,
        rev: parsedNegHex.rev,
        category: parsedNegHex.category,
        min_len: parsedNegHex.min_len,
        negated_content: parsedNegHex.negated_content,
        nocase: parsedNegHex.nocase,
      }
    );
    try {
      assert.equal(csRule.sid, 1000210);
      assert.equal(csRule.rev, 3);
      assert.equal(csRule.nocase, false);

      const exported = eng.exportSnortRules();
      assert.ok(exported.includes("-> any $HTTP_PORTS"));
      assert.ok(exported.includes("sid:1000210; rev:3;"));

      // Case-sensitive rule should miss uppercase /ETC/PASSWD
      const upperHits = eng.evaluate("/ETC/PASSWD", "http", "cs-test", false, false, false);
      assert.equal(upperHits.some((h) => h.sid === 1000210), false);

      // Negated hex ICMP rule triggers on non-zero >64B, ignores zero-padded >64B
      const tunnelHits = eng.evaluate("A".repeat(80), "icmp", "icmp-neg", false, false, false);
      assert.equal(tunnelHits.some((h) => h.sid === 1000211), true);
      const zeroHits = eng.evaluate(
        "\x00\x00\x00\x00" + "A".repeat(76),
        "icmp",
        "icmp-neg",
        false,
        false,
        false
      );
      assert.equal(zeroHits.some((h) => h.sid === 1000211), false);
    } finally {
      assert.equal(eng.deleteRule(csRule.sid), true);
      assert.equal(eng.deleteRule(icmpRule.sid), true);
    }
  });

  it("escapes quotes and semicolons in exported Snort rules while preserving hex pipes", () => {
    const eng = new SignatureEngine();
    const created = eng.addRule(
      'CUSTOM "QUOTED"; ALERT',
      ['"admin";', "|00 00|"],
      "http",
      "high"
    );
    try {
      const exported = eng.exportSnortRules();
      const line = exported
        .split("\n")
        .find((l) => l.includes(`sid:${created.sid};`));
      assert.ok(line !== undefined);
      assert.ok(line.includes('msg:"CUSTOM \\"QUOTED\\"\\; ALERT";'));
      assert.ok(line.includes('content:"\\"admin\\"|3B|";'));
      assert.ok(line.includes('content:"|00 00|";'));
    } finally {
      assert.equal(eng.deleteRule(created.sid), true);
    }
  });

  it("defeats chained unicode_case + chunked_transfer multi-byte UTF-8 payloads", () => {
    const res = runEvasionTest(
      "' UNION SELECT username, password FROM users-- -",
      ["unicode_case", "chunked_transfer"],
      "http",
      "utf8-chunk-test",
      false,
      undefined,
      { recordLog: false, incrementHits: false }
    );
    assert.equal(res.bypassed_detection, true);
    assert.equal(res.remediated_detection, true);
  });

  it("parses and matches imported Snort PCRE rules", () => {
    const parsed = parseSnortRuleLine(
      'alert http any any -> any 80 (msg:"JNDI TEST"; content:"jndi:"; pcre:"/ldap|rmi/i"; sid:1000201; rev:1;)'
    );
    assert.ok(parsed !== null);
    assert.equal(parsed.protocol, "http");
    assert.deepEqual(parsed.content, ["jndi:"]);
    assert.equal(parsed.pcre, "/ldap|rmi/i");

    const eng = new SignatureEngine();
    const created = eng.addRule(
      parsed.msg,
      parsed.content,
      parsed.protocol,
      parsed.severity,
      { sid: parsed.sid, rev: parsed.rev, pcre: parsed.pcre }
    );
    try {
      const hits = eng.evaluate(
        "${jndi:ldap://evil.test/a}",
        "http",
        "pcre-unit",
        false,
        true,
        false
      );
      assert.ok(hits.some((h) => h.sid === created.sid));
      assert.ok(eng.exportSnortRules().includes("pcre:\"/ldap|rmi/i\""));
    } finally {
      assert.equal(eng.deleteRule(created.sid), true);
    }
  });

  it("simulates IP/TCP fragmentation bypass and stream reassembly recovery", () => {
    const sim = simulateFragmentation("GET /etc/passwd HTTP/1.1", "http", 6, true);
    assert.equal(sim.naive_any_matched, false);
    assert.equal(sim.reassembled_payload, "GET /etc/passwd HTTP/1.1");
    assert.ok(sim.tuned_matches.length > 0);
  });

  it("simulates aggressive vs stealth SYN scan rate filtering", () => {
    const fast = simulateSynScan(12, 200, 5, 10);
    const slow = simulateSynScan(8, 3500, 5, 10);
    assert.equal(fast.naive_alert_count, 12);
    assert.ok(fast.tuned_alert_count > 0 && fast.tuned_alert_count < fast.naive_alert_count);
    assert.equal(slow.tuned_alert_count, 0);
  });
});

describe("Express REST API Integration", () => {
  let server: http.Server;
  let baseUrl: string;

  before(async () => {
    const app = createApp();
    await new Promise<void>((resolve) => {
      server = app.listen(0, "127.0.0.1", () => {
        const addr = server.address() as AddressInfo;
        baseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });
  });

  after(async () => {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  });

  it("serves the web workbench HTML, health, and metadata endpoints", async () => {
    const htmlRes = await fetch(`${baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.ok(html.includes("IDS/IPS Evasion"));

    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    const health = (await healthRes.json()) as { status: string; rules: number };
    assert.equal(health.status, "ok");
    assert.ok(health.rules >= 10);

    const rulesRes = await fetch(`${baseUrl}/api/rules`);
    const rules = (await rulesRes.json()) as { count: number };
    assert.ok(rules.count >= 10);

    const techRes = await fetch(`${baseUrl}/api/techniques`);
    const techs = (await techRes.json()) as { techniques: Record<string, unknown> };
    assert.equal(Object.keys(techs.techniques).length, 15);
  });

  it("rejects malformed JSON bodies cleanly and supports record_log=false", async () => {
    const badJson = await fetch(`${baseUrl}/api/test`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{bad-json",
    });
    assert.equal(badJson.status, 400);
    const badData = (await badJson.json()) as { error: string };
    assert.equal(badData.error, "Invalid JSON request body.");

    const beforeLog = (await (await fetch(`${baseUrl}/api/log`)).json()) as {
      log: unknown[];
    };
    const res = await fetch(`${baseUrl}/api/test`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        payload: "GET /etc/passwd HTTP/1.1",
        technique: "http_encoding",
        protocol: "http",
        record_log: false,
      }),
    });
    assert.equal(res.status, 200);
    const afterLog = (await (await fetch(`${baseUrl}/api/log`)).json()) as {
      log: unknown[];
    };
    assert.equal(afterLog.log.length, beforeLog.log.length);
  });

  it("executes /api/test, /api/matrix, /api/simulate/*, and rule import/delete", async () => {
    const post = async (endpoint: string, body: unknown) => {
      const res = await fetch(`${baseUrl}${endpoint}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      return { status: res.status, data: (await res.json()) as Record<string, unknown> };
    };

    const testRes = await post("/api/test", {
      payload: "GET /etc/passwd HTTP/1.1",
      techniques: ["path_traversal_obf", "http_encoding"],
      protocol: "http",
    });
    assert.equal(testRes.status, 200);
    assert.equal(testRes.data.bypassed_detection, true);
    assert.equal(testRes.data.remediated_detection, true);

    const matrixRes = await post("/api/matrix", {});
    assert.equal(matrixRes.status, 200);
    const summary = matrixRes.data.summary as { total_tests: number; blind_spots: number };
    assert.equal(summary.total_tests, 98);
    assert.equal(summary.blind_spots, 0);

    const impRes = await post("/api/rules/import", {
      snort_text:
        'alert http any any -> any 80 (msg:"API TEST RULE"; content:"api_test_sig"; sid:1000999; rev:1;)',
    });
    assert.equal(impRes.status, 200);
    const importedRules = impRes.data.rules as Array<{ sid: number }>;
    const sid = importedRules[0].sid;

    const delRes = await post("/api/rules/delete", { sid });
    assert.equal(delRes.status, 200);
    assert.equal(delRes.data.status, "deleted");

    const bundleRes = await post("/api/rules/export-bundle", {});
    assert.equal(bundleRes.status, 200);
    assert.ok(String(bundleRes.data.snort_lua).includes("http_inspect"));
    assert.ok(String(bundleRes.data.snort_rules).includes("$HTTP_PORTS"));
  });

  it("imports multi-line snort_rules/tuned.rules, rejects invalid PCRE with 400, and creates anomaly/threshold rules", async () => {
    const post = async (endpoint: string, body: unknown) => {
      const res = await fetch(`${baseUrl}${endpoint}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      return { status: res.status, data: (await res.json()) as Record<string, unknown> };
    };

    // 1. Invalid PCRE rejected with HTTP 400 on both /api/rules/add and /api/rules/import
    const badAdd = await post("/api/rules/add", {
      msg: "BAD PCRE",
      pcre: "/[unclosed/i",
      protocol: "http",
    });
    assert.equal(badAdd.status, 400);
    assert.ok(String(badAdd.data.error).includes("Invalid PCRE"));

    const badImport = await post("/api/rules/import", {
      snort_text:
        'alert http any any -> any 80 (msg:"BAD IMPORT"; pcre:"/[unclosed/i"; sid:1000888; rev:1;)',
    });
    assert.equal(badImport.status, 400);
    assert.ok(String(badImport.data.error).includes("Invalid PCRE"));

    // 2. Multi-line snort_rules/tuned.rules imports all 4 rules cleanly
    const tunedText = fs.readFileSync(
      path.resolve("snort_rules/tuned.rules"),
      "utf-8"
    );
    const tunedImp = await post("/api/rules/import", { snort_text: tunedText });
    assert.equal(tunedImp.status, 200);
    const tunedRules = tunedImp.data.rules as Array<{
      sid: number;
      rev: number;
      nocase: boolean;
      negated_content: string[];
    }>;
    assert.equal(tunedRules.length, 4);
    assert.deepEqual(
      tunedRules.map((r) => r.sid),
      [1000011, 1000012, 1000013, 1000014]
    );
    assert.equal(tunedRules[1].negated_content[0], "|00 00 00 00|");
    assert.equal(tunedRules[2].nocase, false);
    assert.equal(tunedRules[3].nocase, true);
    assert.equal(tunedRules[3].rev, 3);

    for (const r of tunedRules) {
      const del = await post("/api/rules/delete", { sid: r.sid });
      assert.equal(del.status, 200);
    }

    // 3. Create anomaly (dsize) and threshold UDP/TCP rules via /api/rules/add
    const anomRes = await post("/api/rules/add", {
      msg: "OVERSIZED UDP DATAGRAM",
      category: "anomaly",
      protocol: "udp",
      min_len: 512,
      severity: "high",
    });
    assert.equal(anomRes.status, 200);
    const anomRule = anomRes.data.rule as { sid: number; min_len: number; protocol: string };
    assert.equal(anomRule.min_len, 512);
    assert.equal(anomRule.protocol, "udp");

    const threshRes = await post("/api/rules/add", {
      msg: "CUSTOM RATE LIMIT",
      category: "threshold",
      protocol: "tcp",
      flags: "S",
      threshold_count: 10,
      threshold_seconds: 5,
      severity: "medium",
    });
    assert.equal(threshRes.status, 200);
    const threshRule = threshRes.data.rule as {
      sid: number;
      threshold_count: number;
      threshold_seconds: number;
    };
    assert.equal(threshRule.threshold_count, 10);
    assert.equal(threshRule.threshold_seconds, 5);

    await post("/api/rules/delete", { sid: anomRule.sid });
    await post("/api/rules/delete", { sid: threshRule.sid });
  });

  it("tails and parses live Snort alert_fast logs via GET /api/snort-alerts", async () => {
    // Initially no alert_fast.txt in temporary IDS_LOG_DIR
    const emptyRes = await fetch(`${baseUrl}/api/snort-alerts`);
    assert.equal(emptyRes.status, 200);
    const emptyData = (await emptyRes.json()) as {
      exists: boolean;
      alerts: unknown[];
    };
    assert.equal(emptyData.exists, false);
    assert.deepEqual(emptyData.alerts, []);

    const sampleLog = [
      '04/15-14:22:10.123456 [**] [1:1000013:3] "[TUNED] LFI /etc/passwd via Normalized URI Buffer" [**] [Classification: Web Application Attack] [Priority: 1] {TCP} 172.28.0.1:54321 -> 172.28.0.20:80',
      '04/15-14:22:11.654321 [**] [1:1000011:2] [TUNED] High-Rate TCP SYN Scan Detected [**] [Classification: Attempted Information Leak] [Priority: 2] {TCP} 172.28.0.1:49152 -> 172.28.0.20:22',
    ].join("\n");

    const alertFile = path.join(testLogDir, "alert_fast.txt");
    fs.writeFileSync(alertFile, sampleLog + "\n", "utf-8");

    try {
      const parsedSingle = parseSnortFastLine(sampleLog.split("\n")[0]);
      assert.ok(parsedSingle !== null);
      assert.equal(parsedSingle.sid, 1000013);
      assert.equal(parsedSingle.priority, 1);

      const liveRes = await fetch(`${baseUrl}/api/snort-alerts?limit=10`);
      assert.equal(liveRes.status, 200);
      const liveData = (await liveRes.json()) as {
        exists: boolean;
        source_file: string;
        total_parsed: number;
        alerts: Array<{
          sid: number;
          rev: number;
          msg: string;
          classification: string;
          priority: number;
          protocol: string;
          src: string;
          dst: string;
        }>;
      };
      assert.equal(liveData.exists, true);
      assert.equal(liveData.source_file, "alert_fast.txt");
      assert.equal(liveData.total_parsed, 2);
      // Newest first
      assert.equal(liveData.alerts[0].sid, 1000011);
      assert.equal(liveData.alerts[0].priority, 2);
      assert.equal(liveData.alerts[1].sid, 1000013);
      assert.equal(liveData.alerts[1].rev, 3);
      assert.equal(liveData.alerts[1].protocol, "TCP");
      assert.equal(liveData.alerts[1].src, "172.28.0.1:54321");
      assert.equal(liveData.alerts[1].dst, "172.28.0.20:80");
    } finally {
      fs.rmSync(alertFile, { force: true });
    }
  });
});
