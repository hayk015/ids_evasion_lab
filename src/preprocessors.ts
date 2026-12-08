/**
 * IDS/IPS Preprocessors & Multi-Pass Fixed-Point De-obfuscation Pipeline
 *
 * Simulates Snort 3 / Suricata inspectors (stream_ip, stream_tcp, http_inspect,
 * shell_deobfuscator, sql_normalizer) with:
 * - Toggleable inspector modules for comparative defense analysis
 * - Bounded fixed-point iteration so chained/nested evasions peel cleanly
 * - Full stage-by-stage trace capturing exact buffer transformations
 */

export const HOMOGLYPH_MAP: Record<string, string> = {
  "\u0430": "a",
  "\u0435": "e",
  "\u03bf": "o",
  "\u0456": "i",
  "\u03f2": "c",
  "\u0440": "p",
  "\u0455": "s",
  "\u0445": "x",
  "\u0441": "c",
  "\u0443": "y",
  "\u043d": "h",
  "\u0442": "t",
};

export interface PreprocessorConfig {
  enableStreamReassembly: boolean;
  enableHttpInspect: boolean;
  enableSqlNormalizer: boolean;
  enableShellDeobfuscator: boolean;
  enablePcreWildcard: boolean;
}

export const DEFAULT_PREPROCESSOR_CONFIG: PreprocessorConfig = {
  enableStreamReassembly: true,
  enableHttpInspect: true,
  enableSqlNormalizer: true,
  enableShellDeobfuscator: true,
  enablePcreWildcard: true,
};

export interface PreprocessorTraceStep {
  pass: number;
  inspector: string;
  action: string;
  before: string;
  after: string;
}

export interface PreprocessorResult {
  normalized: string;
  actions: string[];
  trace: PreprocessorTraceStep[];
  passes: number;
}

function safePercentDecode(input: string): string {
  return input.replace(/(?:%[0-9A-Fa-f]{2})+/g, (match) => {
    try {
      return decodeURIComponent(match);
    } catch {
      return match.replace(/%([0-9A-Fa-f]{2})/g, (_m, hex: string) => {
        const code = parseInt(hex, 16);
        return code < 128 ? String.fromCharCode(code) : `%${hex}`;
      });
    }
  });
}

function decodeChunkedBody(input: string): string | null {
  // Byte-accurate HTTP/1.1 chunked transfer-encoding parser (handles embedded newlines inside chunks)
  const buf = Buffer.from(input, "utf-8");
  let offset = 0;

  // Skip optional leading whitespace before first chunk size
  while (offset < buf.length && (buf[offset] === 0x20 || buf[offset] === 0x09)) {
    offset += 1;
  }

  const chunks: Buffer[] = [];
  let sawTerminator = false;

  while (offset < buf.length) {
    const lfIdx = buf.indexOf(0x0a, offset);
    if (lfIdx === -1) {
      return null;
    }
    const lineEnd = lfIdx > offset && buf[lfIdx - 1] === 0x0d ? lfIdx - 1 : lfIdx;
    const headerLine = buf.subarray(offset, lineEnd).toString("ascii").trim();
    const sizeHex = headerLine.split(";")[0].trim();
    if (!/^[0-9a-fA-F]+$/.test(sizeHex)) {
      return null;
    }

    const chunkSize = parseInt(sizeHex, 16);
    if (!Number.isSafeInteger(chunkSize) || chunkSize < 0) {
      return null;
    }

    offset = lfIdx + 1;

    if (chunkSize === 0) {
      sawTerminator = true;
      break;
    }

    if (offset + chunkSize > buf.length) {
      return null;
    }

    chunks.push(buf.subarray(offset, offset + chunkSize));
    offset += chunkSize;

    // Consume trailing CRLF or LF after chunk payload
    if (offset < buf.length && buf[offset] === 0x0d) {
      offset += 1;
    }
    if (offset < buf.length && buf[offset] === 0x0a) {
      offset += 1;
    } else {
      return null;
    }
  }

  if (!sawTerminator || chunks.length === 0) {
    return null;
  }

  return Buffer.concat(chunks).toString("utf-8");
}

function canonicalizePathSegments(input: string): string {
  // Normalize Windows backslashes in URI-like paths and resolve /./ and /seg/../
  // Preserve URI scheme double-slashes such as http:// or ldap://
  let out = input.replace(/\\(?=[A-Za-z0-9_.-])/g, "/");
  out = out.replace(/\/\.(?:\/)+/g, "/");
  let prev = "";
  while (out !== prev) {
    prev = out;
    out = out.replace(/\/[^/\s]+\/\.\.\//g, "/");
    out = out.replace(/(?<!:)\/{2,}/g, "/");
  }
  return out;
}

function decodeHexEscapes(input: string): string {
  // Decodes \xNN byte escapes and 0xHEX literals (length >= 4 hex chars, even length)
  let out = input.replace(/\\x([0-9A-Fa-f]{2})/g, (_m, hex: string) => {
    const code = parseInt(hex, 16);
    return code >= 32 && code <= 126 ? String.fromCharCode(code) : _m;
  });
  out = out.replace(/\b0x([0-9A-Fa-f]{4,})\b/g, (full, hex: string) => {
    if (hex.length % 2 !== 0) return full;
    try {
      const decoded = Buffer.from(hex, "hex").toString("utf-8");
      if (/^[\x20-\x7E]+$/.test(decoded)) {
        return decoded;
      }
      return full;
    } catch {
      return full;
    }
  });
  return out;
}

export class PreprocessorPipeline {
  config: PreprocessorConfig;

  constructor(config: Partial<PreprocessorConfig> = {}) {
    this.config = { ...DEFAULT_PREPROCESSOR_CONFIG, ...config };
  }

  processDetailed(
    payload: string,
    _protocol: string = "http"
  ): PreprocessorResult {
    const actions: string[] = [];
    const trace: PreprocessorTraceStep[] = [];
    let current = payload;
    const maxPasses = 4;
    let passes = 0;

    const recordStep = (
      pass: number,
      inspector: string,
      action: string,
      before: string,
      after: string
    ) => {
      if (before !== after) {
        actions.push(`${inspector}: ${action}`);
        trace.push({ pass, inspector, action, before, after });
      }
    };

    for (let pass = 1; pass <= maxPasses; pass++) {
      const passStart = current;
      passes = pass;

      // 1. Stream Reassembly (stream_ip / stream_tcp)
      if (this.config.enableStreamReassembly) {
        if (
          current.includes("\u2026[FRAGMENT BOUNDARY]\u2026") ||
          current.includes("[FRAGMENT BOUNDARY]")
        ) {
          const before = current;
          current = current.replaceAll(" \u2026[FRAGMENT BOUNDARY]\u2026 ", "");
          current = current.replaceAll(" \u2026[FRAGMENT BOUNDARY]\u2026", "");
          current = current.replaceAll("[FRAGMENT BOUNDARY]", "");
          recordStep(
            pass,
            "stream_reassembly",
            "defragmented packet stream & merged segments",
            before,
            current
          );
        }
      }

      // 2. Shell De-obfuscator (Base64 pipes, empty var concat, hex escapes)
      if (this.config.enableShellDeobfuscator) {
        const b64Match = current.match(
          /echo\s+([A-Za-z0-9+/=]+)\s*\|\s*base64\s+-d\s*\|\s*(?:ba)?sh/i
        );
        if (b64Match) {
          try {
            const before = current;
            const decoded = Buffer.from(b64Match[1], "base64").toString("utf-8");
            if (decoded && decoded !== current) {
              current = decoded;
              recordStep(
                pass,
                "shell_deobfuscator",
                "decoded base64 pipe payload",
                before,
                current
              );
            }
          } catch {
            // ignore malformed base64
          }
        }

        if (
          current.includes("$u") ||
          current.includes("$@") ||
          /\$\{[A-Za-z0-9_]*\}/.test(current) ||
          current.includes("''")
        ) {
          const before = current;
          let cleaned = current.replace(/\$(?:u|@|\{[A-Za-z0-9_]*\})/g, "");
          cleaned = cleaned.replace(/['"]/g, "");
          cleaned = cleaned.replace(/\s+/g, " ");
          if (cleaned !== before) {
            current = cleaned;
            recordStep(
              pass,
              "shell_deobfuscator",
              "stripped empty variable concatenations and quotes",
              before,
              current
            );
          }
        }

        if (/\\x[0-9A-Fa-f]{2}|\b0x[0-9A-Fa-f]{4,}\b/.test(current)) {
          const before = current;
          const decodedHex = decodeHexEscapes(current);
          if (decodedHex !== before) {
            current = decodedHex;
            recordStep(
              pass,
              "shell_deobfuscator",
              "decoded hex-encoded byte sequences",
              before,
              current
            );
          }
        }
      }

      // 3. HTTP Inspect (Snort 3 http_inspect)
      if (this.config.enableHttpInspect) {
        // Chunked Transfer-Encoding de-chunking
        const dechunked = decodeChunkedBody(current);
        if (dechunked !== null && dechunked !== current) {
          const before = current;
          current = dechunked;
          recordStep(
            pass,
            "http_inspect",
            "reassembled HTTP/1.1 chunked transfer body",
            before,
            current
          );
        }

        // Recursive Percent-Decoding (single %2F, double %252F, triple)
        let depth = 0;
        let temp = current;
        while (depth < 4) {
          const unquoted = safePercentDecode(temp);
          if (unquoted === temp) {
            break;
          }
          temp = unquoted;
          depth += 1;
        }
        if (temp !== current) {
          const before = current;
          current = temp;
          recordStep(
            pass,
            "http_inspect",
            `percent-decoded URL encoding (${depth} pass${depth > 1 ? "es" : ""})`,
            before,
            current
          );
        }

        // Null-byte stripping (\x00)
        if (current.includes("\x00")) {
          const before = current;
          current = current.replace(/\x00+/g, "");
          recordStep(
            pass,
            "http_inspect",
            "stripped null-byte terminator injections",
            before,
            current
          );
        }

        // Unicode Homoglyph Normalization
        const normalizedChars: string[] = [];
        let replacedAny = false;
        for (const ch of current) {
          if (Object.prototype.hasOwnProperty.call(HOMOGLYPH_MAP, ch)) {
            normalizedChars.push(HOMOGLYPH_MAP[ch]);
            replacedAny = true;
          } else {
            normalizedChars.push(ch);
          }
        }
        if (replacedAny) {
          const before = current;
          current = normalizedChars.join("");
          recordStep(
            pass,
            "http_inspect",
            "normalized Unicode homoglyphs to ASCII",
            before,
            current
          );
        }

        // Whitespace and Control Character Normalization
        if (/[\r\n\t\x0c\x0b]/.test(current)) {
          const before = current;
          current = current.replace(/[\r\n\t\x0c\x0b]+/g, " ");
          recordStep(
            pass,
            "http_inspect",
            "normalized whitespace & control characters",
            before,
            current
          );
        }

        // Path Canonicalization (/././etc/foo/../passwd -> /etc/passwd)
        if (
          current.includes("/./") ||
          current.includes("/../") ||
          current.includes("\\") ||
          /(?<!:)\/\//.test(current)
        ) {
          const before = current;
          const cleanedPath = canonicalizePathSegments(current);
          if (cleanedPath !== before) {
            current = cleanedPath;
            recordStep(
              pass,
              "http_inspect",
              "canonicalized relative path traversals",
              before,
              current
            );
          }
        }
      }

      // 4. SQL Preprocessor (Snort / WAF SQL Normalizer)
      if (this.config.enableSqlNormalizer) {
        if (current.includes("/**/")) {
          const before = current;
          let temp = current;
          let prev = "";
          while (temp !== prev) {
            prev = temp;
            temp = temp.replace(/([A-Za-z])\/\*\*\/([A-Za-z])/g, "$1$2");
          }
          temp = temp.replaceAll("/**/", " ");
          temp = temp.replace(/\s+/g, " ");
          current = temp;
          recordStep(
            pass,
            "sql_normalizer",
            "stripped inline SQL comments (/**/)",
            before,
            current
          );
        }

        if (/\b(\d+)e0\s*=\s*(\d+)e0\b/i.test(current)) {
          const before = current;
          current = current.replace(/\b(\d+)e0\s*=\s*(\d+)e0\b/gi, "$1=$2");
          recordStep(
            pass,
            "sql_normalizer",
            "normalized scientific notation numerics",
            before,
            current
          );
        }

        if (/\b0x[0-9A-Fa-f]{4,}\b/.test(current)) {
          const before = current;
          const decodedSqlHex = decodeHexEscapes(current);
          if (decodedSqlHex !== before) {
            current = decodedSqlHex;
            recordStep(
              pass,
              "sql_normalizer",
              "decoded SQL hex string literals",
              before,
              current
            );
          }
        }
      }

      if (current === passStart) {
        break;
      }
    }

    return {
      normalized: current.trim(),
      actions,
      trace,
      passes,
    };
  }

  process(payload: string, protocol: string = "http"): [string, string[]] {
    const res = this.processDetailed(payload, protocol);
    return [res.normalized, res.actions];
  }
}
