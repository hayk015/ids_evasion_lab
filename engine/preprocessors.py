"""
IDS/IPS Preprocessors & De-obfuscation Pipeline
=================================================
Simulates industry-standard NIDS preprocessors (Snort 3 http_inspect, stream_ip,
stream_tcp, and protocol normalization decoders).

In Snort and Suricata, preprocessors run BEFORE the rule engine evaluates content signatures.
They reassemble fragmented packets and decode obfuscated representations into canonical
form so signature matching cannot be evaded by syntactic tricks.
"""
import re
import base64
import urllib.parse
from typing import Tuple, List, Dict

HOMOGLYPH_MAP = {
    "\u0430": "a", "\u0435": "e", "\u03bf": "o", "\u0456": "i",
    "\u03f2": "c", "\u0440": "p", "\u0455": "s", "\u0445": "x"
}

class PreprocessorPipeline:
    def __init__(self, enable_http_inspect=True, enable_stream_reassembly=True, 
                 enable_sql_normalizer=True, enable_shell_deobfuscator=True):
        self.enable_http_inspect = enable_http_inspect
        self.enable_stream_reassembly = enable_stream_reassembly
        self.enable_sql_normalizer = enable_sql_normalizer
        self.enable_shell_deobfuscator = enable_shell_deobfuscator

    def process(self, payload: str, protocol: str = "http") -> Tuple[str, List[str]]:
        """
        Runs payload through active preprocessors.
        Returns: (normalized_payload, list_of_applied_preprocessor_actions)
        """
        actions = []
        current = payload

        # 1. Stream Reassembly (stream_ip / stream_tcp)
        if self.enable_stream_reassembly:
            if "\u2026[FRAGMENT BOUNDARY]\u2026" in current or "[FRAGMENT BOUNDARY]" in current:
                current = current.replace(" \u2026[FRAGMENT BOUNDARY]\u2026 ", "")
                current = current.replace(" \u2026[FRAGMENT BOUNDARY]\u2026", "")
                current = current.replace("[FRAGMENT BOUNDARY]", "")
                actions.append("stream_reassembly: defragmented packet stream & merged segments")

        # 2. Shell De-obfuscator / Variable Stripper
        if self.enable_shell_deobfuscator:
            # Detect and resolve base64 pipes: echo <b64> | base64 -d | sh
            b64_match = re.search(r"echo\s+([A-Za-z0-9+/=]+)\s*\|\s*base64\s+-d\s*\|\s*sh", current, re.IGNORECASE)
            if b64_match:
                try:
                    decoded = base64.b64decode(b64_match.group(1)).decode("utf-8", errors="ignore")
                    current = decoded
                    actions.append("shell_deobfuscator: decoded base64 pipe payload")
                except Exception:
                    pass

            # Detect empty variable concatenation: e.g. cat$u /etc/passwd or $u'c'a't'
            if "$u" in current or "$@" in current or "${" in current or "''" in current:
                cleaned = re.sub(r"\$(?:u|@|\{[^}]*\})", "", current)
                cleaned = re.sub(r"['\"]", "", cleaned)
                # Normalize double spaces
                cleaned = re.sub(r"\s+", " ", cleaned)
                if cleaned != current:
                    current = cleaned
                    actions.append("shell_deobfuscator: stripped empty variable concatenations and quotes")

        # 3. HTTP Inspect (Snort 3 http_inspect)
        if self.enable_http_inspect:
            # Recursive Percent-Decoding (Handles single %2F and double encoding %252F)
            max_depth = 3
            depth = 0
            temp = current
            while depth < max_depth:
                unquoted = urllib.parse.unquote(temp)
                if unquoted == temp:
                    break
                temp = unquoted
                depth += 1
            if temp != current:
                current = temp
                actions.append(f"http_inspect: percent-decoded URL encoding ({depth} pass{'es' if depth > 1 else ''})")

            # Unicode Homoglyph Normalization
            normalized_chars = []
            replaced_any = False
            for ch in current:
                if ch in HOMOGLYPH_MAP:
                    normalized_chars.append(HOMOGLYPH_MAP[ch])
                    replaced_any = True
                else:
                    normalized_chars.append(ch)
            if replaced_any:
                current = "".join(normalized_chars)
                actions.append("http_inspect: normalized Unicode homoglyphs to ASCII")

            # Whitespace and Control Character Normalization (%0a, %0c, \t -> space)
            if re.search(r"[\r\n\t\x0c]", current):
                current = re.sub(r"[\r\n\t\x0c]+", " ", current)
                actions.append("http_inspect: normalized whitespace & control characters")

            # Path Canonicalization (/././etc/passwd -> /etc/passwd)
            if "/./" in current or "/../" in current:
                # Basic path canonicalization
                cleaned_path = re.sub(r"/\.(/)+", "/", current)
                if cleaned_path != current:
                    current = cleaned_path
                    actions.append("http_inspect: canonicalized relative path traversals")

        # 4. SQL Preprocessor (Snort / WAF SQL Normalizer)
        if self.enable_sql_normalizer:
            # Strip inline SQL comments (e.g. UN/**/ION -> UNION, or SELECT/**/col -> SELECT col)
            if "/**/" in current:
                # If /**/ splits an alphabetic keyword (e.g. UN/**/ION), strip it without space
                temp = re.sub(r'([A-Za-z])/\*\*/([A-Za-z])', r'\1\2', current)
                # Any remaining /**/ becomes a space
                temp = temp.replace("/**/", " ")
                temp = re.sub(r"\s+", " ", temp)
                current = temp
                actions.append("sql_normalizer: stripped inline SQL comments (/**/)")

            # Normalize scientific notation numerics (1e0=1e0 -> 1=1)
            sci_match = re.search(r"\b(\d+)e0\s*=\s*(\d+)e0\b", current, re.IGNORECASE)
            if sci_match:
                current = re.sub(r"\b(\d+)e0\s*=\s*(\d+)e0\b", r"\1=\2", current)
                actions.append("sql_normalizer: normalized scientific notation numerics")

        return current.strip(), actions
