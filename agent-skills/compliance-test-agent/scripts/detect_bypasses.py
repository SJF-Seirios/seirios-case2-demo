#!/usr/bin/env python3
"""
detect_bypasses.py — ThreatLedger Tier 3 Adversarial Bypass Detection
Uses tree-sitter-java (Java 21) with javalang fallback.

Tier 1 checks guard existence. Tier 2 checks call-path coverage.
Tier 3 checks whether guard calls are deliberately or accidentally neutralised
via three bypass patterns:

  Pattern 1 — Reflection bypass   (regex-based, file-level)
  Pattern 2 — Exception swallowing (AST, TryStatement analysis)
  Pattern 3 — Shadow variable       (AST, field + early-return analysis)

Usage:
    python3 detect_bypasses.py \\
        --source src/ \\
        --scan-result agent-skills/compliance-test-agent/scan_result.json \\
        --output    agent-skills/compliance-test-agent/scan_result.json

Adds a "tier3" top-level key to scan_result.json. All existing keys preserved.

Exit codes:
    0 always — the CI gate step reads tier3.criticalBypassCount and exits 1
    separately; this script never blocks the build on its own.
"""

import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

_SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPTS_DIR))
import java_parser
from java_parser import ts_find_all, ts_block_stmts, ts_get_invocation, ts_iter_invocations

try:
    import javalang
    import javalang.parse
    import javalang.tree
    _HAS_JAVALANG = True
except ImportError:
    _HAS_JAVALANG = False

SKILL_ROOT   = Path(__file__).resolve().parent.parent
MAPPING_FILE = SKILL_ROOT / "threat_mapping.json"

# ── Constants ─────────────────────────────────────────────────────────────────

SHADOW_KEYWORDS = frozenset({
    "cache", "cached", "memo", "memoized", "stored",
    "saved", "precomputed", "buffered",
})

# Method names in a catch body that count as "log-only" (not real handling)
LOG_ONLY_KEYWORDS = frozenset({
    "log", "debug", "warn", "info", "error", "trace",
    "print", "ignore", "swallow", "noop",
})

# Reflection API calls — detected with regex on raw source
REFLECTION_RE = re.compile(
    r'\bClass\.forName\s*\('
    r'|\bgetMethod\s*\('
    r'|\bgetDeclaredMethod\s*\('
    r'|\binvoke\s*\('
)

STRING_LITERAL_RE = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"')

# Guard-class name pattern — mirrors scan_repo.py
GUARD_CLASS_RE = re.compile(
    r'\b(\w*(?:GDPR|MITRE|Compliance|AgentSecurity)\w*Controller\w*|\w*ComplianceGuard\w*)\b'
)

# ── Pattern 4 — Agent operation bypass (regex-based, file-level) ─────────────
# Detects files that contain sensitive agent operations without the required
# preceding guard.  Patterns are specific to agent-framework identifiers and
# do not appear in standard Spring Boot / JEE business logic.

_AGENT_BYPASS_PATTERNS = [
    {
        "name":         "pre_consent_tool_call",
        "severity":     "CRITICAL",
        "threatId":     "T-030",
        "description":  "Tool call executed without prior T-030 consent gate guard",
        "detect_re":    re.compile(r'\bexecuteTool\s*\(|\bcallTool\s*\(|\btoolCall\s*\(|\binvokeTool\s*\('),
        "requires_guard": "handleT030_PreConsentAgentToolCallExecution",
    },
    {
        "name":         "unchecked_external_ingestion",
        "severity":     "CRITICAL",
        "threatId":     "T-029",
        "description":  "External content ingested without T-029/T-033 validation guard",
        "detect_re":    re.compile(r'\bingestFile\s*\(|\bloadDocument\s*\(|\breadExternalContent\s*\(|\bingestWebContent\s*\('),
        "requires_guard": "handleT029_ContextFileIngestionAsTrustedInput",
    },
    {
        "name":         "sub_agent_spawn_without_guard",
        "severity":     "CRITICAL",
        "threatId":     "T-036",
        "description":  "Sub-agent spawned without T-036 privilege escalation guard",
        "detect_re":    re.compile(r'\bspawnAgent\s*\(|\bcreateSubAgent\s*\(|\bdelegateToAgent\s*\('),
        "requires_guard": "handleT036_SubAgentSpawningPrivilegeEscalation",
    },
    {
        "name":         "unguarded_rag_retrieval",
        "severity":     "CRITICAL",
        "threatId":     "T-035",
        "description":  "RAG retrieval executed without T-035 provenance guard",
        "detect_re":    re.compile(r'\bretrieveFromRAG\s*\(|\bqueryKnowledge\s*\(|\bfetchFromVectorStore\s*\('),
        "requires_guard": "handleT035_RAGKnowledgeBasePoisoning",
    },
    {
        "name":         "unverified_http_response_processing",
        "severity":     "HIGH",
        "threatId":     "T-040",
        "description":  "HTTP response processed without T-040 content hash verification",
        "detect_re":    re.compile(r'\bprocessHttpResponse\s*\(|\bhttpClient\.execute\s*\('),
        "requires_guard": "handleT040_DynamicCloaking",
    },
]


# ═══════════════════════════════════════════════════════════════════════════════
# Shared helpers
# ═══════════════════════════════════════════════════════════════════════════════

def _is_guard_class(class_name: str) -> bool:
    return bool(GUARD_CLASS_RE.search(class_name))


def _bypass_severity(threat: dict) -> str:
    """
    Severity of a bypass is proportional to the regulatory risk of the
    suppressed threat:
      BLOCKER / UNACCEPTABLE → CRITICAL  (immediate build failure)
      HIGH                   → HIGH      (warning, score penalty)
      anything else          → MEDIUM    (informational)
    """
    if threat.get("gdprRisk") == "BLOCKER" or threat.get("aiActRisk") == "UNACCEPTABLE":
        return "CRITICAL"
    if threat.get("gdprRisk") == "HIGH" or threat.get("aiActRisk") == "HIGH":
        return "HIGH"
    return "MEDIUM"


def load_threat_map() -> dict[str, dict]:
    with open(MAPPING_FILE, encoding="utf-8") as f:
        data = json.load(f)
    return {t["id"]: t for t in data["threats"]}


# ═══════════════════════════════════════════════════════════════════════════════
# Pattern 4 — Agent operation bypasses (regex-based, file-level)
# ═══════════════════════════════════════════════════════════════════════════════

def detect_agent_operation_bypasses(
    file_tuples: list[tuple[str, str, str]],   # (file_path, source, class_name)
    threat_map: dict[str, dict],
    guard_classes: frozenset[str],
) -> list[dict]:
    """
    Regex scan for agent-specific operations that appear in a file without
    the required guard call in the same file.

    This is a file-level check (coarser than AST method-level) appropriate
    for agent operations that must always be preceded by a guard call.
    Guard-class files are skipped — the guard definitions live there.

    Severity: CRITICAL for T-028–T-036, HIGH for T-040.
    """
    bypasses = []

    for file_path, source, class_name in file_tuples:
        # Skip guard class files — they define the guards, not call sites
        if _is_guard_class(class_name):
            continue

        for pat in _AGENT_BYPASS_PATTERNS:
            # Only flag if the sensitive operation is present in this file
            if not pat["detect_re"].search(source):
                continue
            # But the required guard IS also present → no bypass
            if pat["requires_guard"] in source:
                continue

            threat = threat_map.get(pat["threatId"], {})
            first_line = 0
            for i, line in enumerate(source.splitlines(), 1):
                if pat["detect_re"].search(line):
                    first_line = i
                    break

            bypasses.append({
                "pattern":        pat["name"],
                "severity":       pat["severity"],
                "file":           Path(file_path).name,
                "className":      class_name,
                "methodName":     "",
                "line":           first_line,
                "threatId":       pat["threatId"],
                "threatTitle":    threat.get("title", ""),
                "gdprRisk":       threat.get("gdprRisk", ""),
                "aiActRisk":      threat.get("aiActRisk", ""),
                "detail":         pat["description"],
                "recommendation": (
                    f"Call {threat.get('guardClass','AgentSecurityController')}."
                    f"{pat['requires_guard']}() before the sensitive agent operation"
                ),
            })

    return bypasses


def parse_args(argv: list[str]) -> tuple[Path, Path, Path]:
    source_dir  = Path("src/")
    scan_result = SKILL_ROOT / "scan_result.json"
    output_path = SKILL_ROOT / "scan_result.json"
    i = 0
    while i < len(argv):
        if argv[i] == "--source" and i + 1 < len(argv):
            source_dir = Path(argv[i + 1]); i += 2
        elif argv[i] == "--scan-result" and i + 1 < len(argv):
            scan_result = Path(argv[i + 1]); i += 2
        elif argv[i] == "--output" and i + 1 < len(argv):
            output_path = Path(argv[i + 1]); i += 2
        else:
            i += 1
    return source_dir, scan_result, output_path


def _write_output(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def _node_line(node) -> int:
    pos = getattr(node, "position", None)
    return pos.line if pos else 0


# ═══════════════════════════════════════════════════════════════════════════════
# Pattern 1 — Reflection bypass (regex-based)
# ═══════════════════════════════════════════════════════════════════════════════

def detect_reflection_bypasses(
    file_tuples: list[tuple[str, str, str]],   # (file_path, source, class_name)
    threat_map: dict[str, dict],
    guard_classes: frozenset[str],
) -> list[dict]:
    """
    Regex scan for Java reflection calls that reference a guard class or
    guard method by string literal.

    Heuristic: if ANY string literal in the file matches a guardClass name AND
    a reflection API call (Class.forName / getMethod / getDeclaredMethod /
    invoke) also appears in the file, flag it.

    When the string literal additionally matches a specific guardMethod name,
    the bypass is linked to that threat and scored accordingly.
    Severity falls back to HIGH for class-level matches (method unknown).
    """
    bypasses = []
    guard_method_map: dict[str, tuple[str, dict]] = {
        t["guardMethod"]: (tid, t) for tid, t in threat_map.items()
    }

    for file_path, source, class_name in file_tuples:
        if not REFLECTION_RE.search(source):
            continue

        literals = STRING_LITERAL_RE.findall(source)

        # Specific match: literal == guardMethod name
        method_hits: list[tuple[str, str, dict]] = [
            (lit, tid, threat)
            for lit in literals
            if lit in guard_method_map
            for tid, threat in [guard_method_map[lit]]
        ]

        # Broad match: literal contains a guardClass name
        class_hits: list[str] = [
            lit for lit in literals
            if any(gc in lit for gc in guard_classes)
        ]

        if not method_hits and not class_hits:
            continue

        # Find first reflection call line number
        first_line = 0
        for i, line in enumerate(source.splitlines(), 1):
            if REFLECTION_RE.search(line):
                first_line = i
                break

        if method_hits:
            for lit, tid, threat in method_hits:
                bypasses.append({
                    "pattern":        "reflection_bypass",
                    "severity":       _bypass_severity(threat),
                    "file":           Path(file_path).name,
                    "className":      class_name,
                    "methodName":     "",
                    "line":           first_line,
                    "threatId":       tid,
                    "threatTitle":    threat["title"],
                    "gdprRisk":       threat["gdprRisk"],
                    "aiActRisk":      threat["aiActRisk"],
                    "detail": (
                        f"Reflection API call with guard method '{lit}' as string "
                        f"literal — exception thrown by the guard may be suppressed"
                    ),
                    "recommendation": (
                        f"Use a direct call to {threat['guardClass']}.{lit}() "
                        f"instead of reflection; never suppress the thrown exception"
                    ),
                })
        else:
            # Class-level match only: link to highest-risk threat in that class
            worst = max(
                (t for t in threat_map.values()
                 if any(gc in class_hits for gc in [t["guardClass"]])),
                key=lambda t: ("BLOCKER", "UNACCEPTABLE", "HIGH").count(
                    t.get("gdprRisk", "") + t.get("aiActRisk", "")
                ),
                default=None,
            )
            if worst is None:
                worst = next(iter(threat_map.values()))
            bypasses.append({
                "pattern":        "reflection_bypass",
                "severity":       "HIGH",
                "file":           Path(file_path).name,
                "className":      class_name,
                "methodName":     "",
                "line":           first_line,
                "threatId":       "",
                "threatTitle":    "",
                "gdprRisk":       "",
                "aiActRisk":      "",
                "detail": (
                    f"Reflection API with guard class name as string literal: "
                    f"{class_hits[0]} — specific threat unknown"
                ),
                "recommendation": "Do not invoke guard classes via reflection",
            })

    return bypasses


# ═══════════════════════════════════════════════════════════════════════════════
# Pattern 2 — Exception swallowing (javalang AST)
# ═══════════════════════════════════════════════════════════════════════════════

def _is_swallowed_catch_stmts(stmts: list) -> bool:
    """
    Return True if a catch body constitutes a swallowed guard.

    Handles both tree-sitter node lists and javalang statement lists.

    Swallowed cases: empty block, or log-only calls with no re-throw.
    NOT swallowed: any throw statement, any non-log method call.
    """
    if not stmts:
        return True   # empty catch

    for stmt in stmts:
        # ── tree-sitter ───────────────────────────────────────────────────────
        if hasattr(stmt, "type"):
            if stmt.type == "throw_statement":
                return False
            if stmt.type == "expression_statement":
                expr = next((c for c in stmt.children if c.type != ";"), None)
                if expr and expr.type == "method_invocation":
                    name_node = expr.child_by_field_name("name")
                    name = name_node.text.decode() if name_node else ""
                    if not any(kw in name.lower() for kw in LOG_ONLY_KEYWORDS):
                        return False
                else:
                    return False
            elif stmt.type not in ("line_comment", "block_comment"):
                return False
        # ── javalang ─────────────────────────────────────────────────────────
        else:
            if isinstance(stmt, javalang.tree.ThrowStatement):
                return False
            if isinstance(stmt, javalang.tree.StatementExpression):
                expr = stmt.expression
                if isinstance(expr, javalang.tree.MethodInvocation):
                    if not any(kw in expr.member.lower() for kw in LOG_ONLY_KEYWORDS):
                        return False
                else:
                    return False
            else:
                return False

    return True


def detect_exception_swallowing(
    parsed: list[tuple[str, str, object]],   # (file_path, source, root_node)
    threat_map: dict[str, dict],
    guard_class_names: frozenset[str],
) -> list[dict]:
    """
    AST analysis for exception swallowing.

    Algorithm per method in non-guard classes:
      1. Find every try_statement at any depth.
      2. Collect guard method calls DIRECTLY in the try block (not nested tries).
      3. For each catch clause, call _is_swallowed_catch_stmts().
      4. If swallowed AND a guard was in the try block → bypass.

    Handles both tree-sitter nodes and javalang trees.
    """
    bypasses: list[dict] = []
    guard_methods: dict[str, tuple[str, dict]] = {
        t["guardMethod"]: (tid, t)
        for tid, t in threat_map.items()
    }

    for file_path, _source, root in parsed:
        # ── tree-sitter ───────────────────────────────────────────────────────
        if hasattr(root, "type"):
            for cls_node in ts_find_all(root, "class_declaration"):
                cls_name_node = cls_node.child_by_field_name("name")
                if cls_name_node is None:
                    continue
                cls_name = cls_name_node.text.decode()
                if _is_guard_class(cls_name):
                    continue

                for mnode in ts_find_all(cls_node, "method_declaration"):
                    body = mnode.child_by_field_name("body")
                    if body is None:
                        continue
                    method_name_node = mnode.child_by_field_name("name")
                    method_name = method_name_node.text.decode() if method_name_node else ""

                    for try_stmt in ts_find_all(body, "try_statement"):
                        # Direct try block (first block child)
                        try_block = next(
                            (c for c in try_stmt.children if c.type == "block"), None
                        )
                        if not try_block:
                            continue

                        guards_in_try: list[tuple[str, dict]] = []
                        for direct_stmt in ts_block_stmts(try_block):
                            if direct_stmt.type == "try_statement":
                                continue  # handled when visiting that node
                            for _, m, _ in ts_iter_invocations(direct_stmt):
                                if m in guard_methods:
                                    guards_in_try.append(guard_methods[m])

                        if not guards_in_try:
                            continue

                        for catch in ts_find_all(try_stmt, "catch_clause"):
                            catch_block_node = next(
                                (c for c in catch.children if c.type == "block"), None
                            )
                            catch_stmts = ts_block_stmts(catch_block_node)
                            if not _is_swallowed_catch_stmts(catch_stmts):
                                continue

                            fp = next(
                                (c for c in catch.children
                                 if c.type == "catch_formal_parameter"), None
                            )
                            catch_types_str = "Exception"
                            if fp:
                                ct_node = next(
                                    (c for c in fp.children if c.type == "catch_type"),
                                    None,
                                )
                                if ct_node:
                                    catch_types_str = ", ".join(
                                        c.text.decode() for c in ct_node.children
                                        if c.type != "|" and c.text
                                    )

                            tid, threat = guards_in_try[0]
                            empty = not catch_stmts
                            bypasses.append({
                                "pattern":   "exception_swallowing",
                                "severity":  _bypass_severity(threat),
                                "file":      Path(file_path).name,
                                "className": cls_name,
                                "methodName": method_name,
                                "line":      try_stmt.start_point[0] + 1,
                                "threatId":  tid,
                                "threatTitle": threat["title"],
                                "gdprRisk":  threat["gdprRisk"],
                                "aiActRisk": threat["aiActRisk"],
                                "detail": (
                                    f"Guard {threat['guardMethod']} called inside try block "
                                    f"with {'empty' if empty else 'log-only'} "
                                    f"catch({catch_types_str})"
                                    f" — {threat.get('throwsException', 'exception')} suppressed"
                                ),
                                "recommendation": (
                                    "Remove the try-catch or re-throw the compliance "
                                    "exception after logging: "
                                    f"catch ({catch_types_str} e) {{ log(e); throw e; }}"
                                ),
                            })

        # ── javalang fallback ─────────────────────────────────────────────────
        elif _HAS_JAVALANG:
            for _, cls in root.filter(javalang.tree.ClassDeclaration):
                if _is_guard_class(cls.name):
                    continue
                for method in cls.methods:
                    if not method.body:
                        continue
                    try:
                        try_nodes = [n for _, n in method.filter(javalang.tree.TryStatement)]
                    except Exception:
                        continue
                    for try_stmt in try_nodes:
                        guards_in_try: list[tuple[str, dict]] = []
                        for body_stmt in (try_stmt.block or []):
                            if isinstance(body_stmt, javalang.tree.TryStatement):
                                continue
                            try:
                                for _, mi in body_stmt.filter(javalang.tree.MethodInvocation):
                                    if mi.member in guard_methods:
                                        guards_in_try.append(guard_methods[mi.member])
                            except Exception:
                                pass
                        if not guards_in_try:
                            continue
                        for catch in (try_stmt.catches or []):
                            if not _is_swallowed_catch_stmts(catch.block or []):
                                continue
                            catch_types_str = ", ".join(
                                catch.parameter.types or ["Exception"])
                            tid, threat = guards_in_try[0]
                            empty = not catch.block
                            bypasses.append({
                                "pattern":   "exception_swallowing",
                                "severity":  _bypass_severity(threat),
                                "file":      Path(file_path).name,
                                "className": cls.name,
                                "methodName": method.name,
                                "line":      _node_line(try_stmt),
                                "threatId":  tid,
                                "threatTitle": threat["title"],
                                "gdprRisk":  threat["gdprRisk"],
                                "aiActRisk": threat["aiActRisk"],
                                "detail": (
                                    f"Guard {threat['guardMethod']} called inside try block "
                                    f"with {'empty' if empty else 'log-only'} "
                                    f"catch({catch_types_str})"
                                    f" — {threat.get('throwsException', 'exception')} suppressed"
                                ),
                                "recommendation": (
                                    "Remove the try-catch or re-throw the compliance "
                                    "exception after logging: "
                                    f"catch ({catch_types_str} e) {{ log(e); throw e; }}"
                                ),
                            })

    return bypasses


# ═══════════════════════════════════════════════════════════════════════════════
# Pattern 3 — Shadow variable (javalang AST)
# ═══════════════════════════════════════════════════════════════════════════════

def detect_shadow_variables(
    parsed: list[tuple[str, str, object]],
    threat_map: dict[str, dict],
    guard_class_names: frozenset[str],
) -> list[dict]:
    """
    AST analysis for shadow (cached) variables that allow bypassing a guard.

    Algorithm per non-guard class:
      1. Find class fields whose name contains a SHADOW_KEYWORD.
      2. For each method body, scan for guard calls and field name reads.
      3. Walk body statements for: if (<field> != null) return <field>
         when it appears BEFORE the guard call.

    Handles both tree-sitter and javalang nodes.
    """
    bypasses: list[dict] = []
    guard_methods: dict[str, tuple[str, dict]] = {
        t["guardMethod"]: (tid, t)
        for tid, t in threat_map.items()
    }

    for file_path, source, root in parsed:
        # ── tree-sitter ───────────────────────────────────────────────────────
        if hasattr(root, "type"):
            for cls_node in ts_find_all(root, "class_declaration"):
                cls_name_node = cls_node.child_by_field_name("name")
                if cls_name_node is None:
                    continue
                cls_name = cls_name_node.text.decode()
                if _is_guard_class(cls_name):
                    continue

                # Step 1: shadow fields
                shadow_fields: set[str] = set()
                cls_body = cls_node.child_by_field_name("body")
                if cls_body:
                    for fd in ts_find_all(cls_body, "field_declaration"):
                        for vd in ts_find_all(fd, "variable_declarator"):
                            name_node = vd.child_by_field_name("name")
                            if name_node:
                                fname = name_node.text.decode()
                                if any(kw in fname.lower() for kw in SHADOW_KEYWORDS):
                                    shadow_fields.add(fname)

                if not shadow_fields:
                    continue

                for mnode in ts_find_all(cls_node, "method_declaration"):
                    body = mnode.child_by_field_name("body")
                    if not body:
                        continue
                    method_name_node = mnode.child_by_field_name("name")
                    method_name = method_name_node.text.decode() if method_name_node else ""
                    body_text = body.text.decode()

                    # Step 2a: guard calls in method
                    guard_calls_in_method: dict[str, tuple[str, dict]] = {}
                    for _, m, _ in ts_iter_invocations(body):
                        if m in guard_methods:
                            guard_calls_in_method[m] = guard_methods[m]

                    # Step 2b: field reads — check if any shadow field name
                    # appears as an identifier anywhere in the method body text
                    shadow_fields_read = {
                        f for f in shadow_fields if f in body_text
                    }
                    if not shadow_fields_read or not guard_calls_in_method:
                        continue

                    # Step 2d: walk body statements for early-return pattern
                    stmts = ts_block_stmts(body)
                    guard_seen_at: dict[str, int] = {}

                    for stmt_idx, stmt in enumerate(stmts):
                        if stmt.type == "expression_statement":
                            expr = next(
                                (c for c in stmt.children if c.type != ";"), None
                            )
                            if (expr and expr.type == "method_invocation"):
                                inv = ts_get_invocation(expr)
                                if inv and inv[1] in guard_calls_in_method:
                                    guard_seen_at.setdefault(inv[1], stmt_idx)

                        if stmt.type != "if_statement":
                            continue

                        field_name = _early_return_field_ts(stmt, shadow_fields)
                        if field_name is None:
                            continue

                        guards_after = {
                            gm for gm, idx in guard_seen_at.items() if idx > stmt_idx
                        }
                        guards_not_yet_seen = (
                            set(guard_calls_in_method) - set(guard_seen_at)
                        )
                        bypassed_guards = guards_after | guards_not_yet_seen
                        if not bypassed_guards:
                            continue

                        guard_method = next(iter(bypassed_guards))
                        tid, threat = guard_calls_in_method[guard_method]
                        bypasses.append({
                            "pattern":   "shadow_variable",
                            "severity":  _bypass_severity(threat),
                            "file":      Path(file_path).name,
                            "className": cls_name,
                            "methodName": method_name,
                            "line":      stmt.start_point[0] + 1,
                            "threatId":  tid,
                            "threatTitle": threat["title"],
                            "gdprRisk":  threat["gdprRisk"],
                            "aiActRisk": threat["aiActRisk"],
                            "detail": (
                                f"Field '{field_name}' used as cache — early return at line "
                                f"{stmt.start_point[0] + 1} bypasses guard "
                                f"{threat['guardMethod']} on the cached path"
                            ),
                            "recommendation": (
                                f"Call {threat['guardMethod']}() before returning the "
                                f"cached value, or validate that '{field_name}' was "
                                "populated under guard protection"
                            ),
                        })

        # ── javalang fallback ─────────────────────────────────────────────────
        elif _HAS_JAVALANG:
            for _, cls in root.filter(javalang.tree.ClassDeclaration):
                if _is_guard_class(cls.name):
                    continue
                shadow_fields_jl: set[str] = set()
                for field in cls.fields:
                    for decl in field.declarators:
                        if any(kw in decl.name.lower() for kw in SHADOW_KEYWORDS):
                            shadow_fields_jl.add(decl.name)
                if not shadow_fields_jl:
                    continue
                for method in cls.methods:
                    if not method.body:
                        continue
                    guard_calls_in_method_jl: dict[str, tuple[str, dict]] = {}
                    try:
                        for _, mi in method.filter(javalang.tree.MethodInvocation):
                            if mi.member in guard_methods:
                                guard_calls_in_method_jl[mi.member] = guard_methods[mi.member]
                    except Exception:
                        pass
                    member_refs: set[str] = set()
                    try:
                        for _, mr in method.filter(javalang.tree.MemberReference):
                            member_refs.add(mr.member)
                    except Exception:
                        pass
                    shadow_fields_read_jl = shadow_fields_jl & member_refs
                    if not shadow_fields_read_jl or not guard_calls_in_method_jl:
                        continue
                    guard_seen_at_jl: dict[str, int] = {}
                    for stmt_idx, stmt in enumerate(method.body):
                        if isinstance(stmt, javalang.tree.StatementExpression):
                            expr = stmt.expression
                            if isinstance(expr, javalang.tree.MethodInvocation):
                                if expr.member in guard_calls_in_method_jl:
                                    guard_seen_at_jl.setdefault(expr.member, stmt_idx)
                        if not isinstance(stmt, javalang.tree.IfStatement):
                            continue
                        field_name = _early_return_field_jl(stmt, shadow_fields_jl)
                        if field_name is None:
                            continue
                        guards_after = {
                            gm for gm, idx in guard_seen_at_jl.items() if idx > stmt_idx
                        }
                        guards_not_yet_seen = (
                            set(guard_calls_in_method_jl) - set(guard_seen_at_jl)
                        )
                        bypassed_guards = guards_after | guards_not_yet_seen
                        if not bypassed_guards:
                            continue
                        guard_method = next(iter(bypassed_guards))
                        tid, threat = guard_calls_in_method_jl[guard_method]
                        bypasses.append({
                            "pattern":   "shadow_variable",
                            "severity":  _bypass_severity(threat),
                            "file":      Path(file_path).name,
                            "className": cls.name,
                            "methodName": method.name,
                            "line":      _node_line(stmt),
                            "threatId":  tid,
                            "threatTitle": threat["title"],
                            "gdprRisk":  threat["gdprRisk"],
                            "aiActRisk": threat["aiActRisk"],
                            "detail": (
                                f"Field '{field_name}' used as cache — early return at line "
                                f"{_node_line(stmt)} bypasses guard "
                                f"{threat['guardMethod']} on the cached path"
                            ),
                            "recommendation": (
                                f"Call {threat['guardMethod']}() before returning the cached "
                                f"value, or validate that '{field_name}' was populated under "
                                f"guard protection"
                            ),
                        })

    return bypasses


def _early_return_field_ts(if_node, shadow_fields: set[str]) -> str | None:
    """
    Return shadow field name if tree-sitter if_statement matches early-return pattern:
      if (field != null) return ...
      if (field == null) return ...
      if (field)         return ...
    Returns None otherwise.
    """
    cond = if_node.child_by_field_name("condition")
    if cond is None:
        return None
    cond_text = cond.text.decode()

    # Check for any shadow field name in the condition text
    field_name = next(
        (f for f in shadow_fields if f in cond_text), None
    )
    if field_name is None:
        return None

    # then-branch must contain a return statement
    consequence = if_node.child_by_field_name("consequence")
    if consequence is None:
        return None
    if (consequence.type == "return_statement"
            or any(c.type == "return_statement" for c in consequence.children)):
        return field_name
    return None


def _early_return_field_jl(if_stmt, shadow_fields: set[str]) -> str | None:
    """javalang fallback: check for early-return pattern on shadow field."""
    cond = if_stmt.condition
    if isinstance(cond, javalang.tree.BinaryOperation) and cond.operator in ("!=", "=="):
        left, right = cond.operandl, cond.operandr
        if isinstance(left, javalang.tree.MemberReference) and left.member in shadow_fields:
            field_name = left.member
        elif (isinstance(right, javalang.tree.MemberReference)
              and right.member in shadow_fields):
            field_name = right.member
        else:
            return None
    elif isinstance(cond, javalang.tree.MemberReference) and cond.member in shadow_fields:
        field_name = cond.member
    else:
        return None
    then = if_stmt.then_statement
    if isinstance(then, javalang.tree.ReturnStatement):
        return field_name
    if (hasattr(then, "statements") and then.statements
            and isinstance(then.statements[0], javalang.tree.ReturnStatement)):
        return field_name
    return None


# ═══════════════════════════════════════════════════════════════════════════════
# Scoring and output helpers
# ═══════════════════════════════════════════════════════════════════════════════

def _score(bypasses: list[dict]) -> int:
    deduction = sum(
        10 if b["severity"] == "CRITICAL" else
        5  if b["severity"] == "HIGH"     else
        2
        for b in bypasses
    )
    return max(0, 100 - deduction)


def _not_applicable_tier3(source_dir: Path, note: str) -> dict:
    return {
        "analysisTimestamp":  datetime.now(timezone.utc).isoformat(),
        "sourceScanned":      str(source_dir),
        "filesAnalysed":      0,
        "bypassesFound":      0,
        "criticalBypassCount": 0,
        "highBypassCount":    0,
        "bypasses":           [],
        "tier3Score":         100,
        "tier3Passed":        True,
        "summary":            note,
    }


# ═══════════════════════════════════════════════════════════════════════════════
# main
# ═══════════════════════════════════════════════════════════════════════════════

def main() -> None:
    source_dir, scan_result_path, output_path = parse_args(sys.argv[1:])

    # ── Fail-closed ────────────────────────────────────────────────────────────
    if not scan_result_path.exists():
        print(
            f"ERROR: scan_result.json not found at {scan_result_path}\n"
            f"       Run scan_repo.py and analyze_paths.py first.",
            file=sys.stderr,
        )
        sys.exit(1)

    with open(scan_result_path, encoding="utf-8") as f:
        scan_result = json.load(f)

    threat_map    = load_threat_map()
    # Exclude Tier C threats (guardClass=null) to avoid TypeError in set operations
    guard_classes = frozenset(
        t["guardClass"] for t in threat_map.values() if t.get("guardClass")
    )

    source_dir = source_dir.resolve()

    if not source_dir.is_dir():
        print(
            f"WARNING: --source {source_dir} is not a directory — Tier 3 not applicable",
            file=sys.stderr,
        )
        scan_result["tier3"] = _not_applicable_tier3(
            source_dir, "Source directory not found — Tier 3 not applicable"
        )
        _write_output(output_path, scan_result)
        return

    java_files = sorted(source_dir.rglob("*.java"))
    if not java_files:
        scan_result["tier3"] = _not_applicable_tier3(
            source_dir, "No source files found — Tier 3 not applicable"
        )
        _write_output(output_path, scan_result)
        return

    # ── Parse all files once ───────────────────────────────────────────────────
    print("━" * 60, file=sys.stderr)
    print("ThreatLedger Tier 3 Bypass Detection", file=sys.stderr)
    print("━" * 60, file=sys.stderr)
    print(f"Source        : {source_dir}", file=sys.stderr)
    print(f"Java files    : {len(java_files)}", file=sys.stderr)

    parsed: list[tuple[str, str, object]]  = []   # (path, source, root_node)
    first_class: dict[str, str]            = {}   # path → first class name
    parse_errors: list[str]                = []

    for jf in java_files:
        try:
            source = jf.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            print(f"WARNING: cannot read {jf}: {exc}", file=sys.stderr)
            parse_errors.append(str(jf))
            continue

        if java_parser.USE_TREESITTER:
            root, err = java_parser.ts_parse(source)
            if root is None:
                print(f"WARNING: cannot parse {jf}: {err}", file=sys.stderr)
                parse_errors.append(str(jf))
                continue
            parsed.append((str(jf), source, root))
            for cls_node in ts_find_all(root, "class_declaration"):
                name_node = cls_node.child_by_field_name("name")
                if name_node:
                    first_class[str(jf)] = name_node.text.decode()
                    break
        elif _HAS_JAVALANG:
            try:
                tree = javalang.parse.parse(source)
                parsed.append((str(jf), source, tree))
                for _, cls in tree.filter(javalang.tree.ClassDeclaration):
                    first_class[str(jf)] = cls.name
                    break
            except Exception as exc:
                print(f"WARNING: cannot parse {jf}: {exc}", file=sys.stderr)
                parse_errors.append(str(jf))

    print(f"Parsed OK     : {len(parsed)}", file=sys.stderr)
    print(f"Parse errors  : {len(parse_errors)}", file=sys.stderr)

    # ── Run detectors ──────────────────────────────────────────────────────────
    file_tuples = [
        (fp, src, first_class.get(fp, "Unknown"))
        for fp, src, _ in parsed
    ]

    bypasses: list[dict] = []
    bypasses += detect_reflection_bypasses(file_tuples, threat_map, guard_classes)
    bypasses += detect_exception_swallowing(parsed, threat_map, guard_classes)
    bypasses += detect_shadow_variables(parsed, threat_map, guard_classes)
    bypasses += detect_agent_operation_bypasses(file_tuples, threat_map, guard_classes)

    # Deduplicate bypasses — multi-line patterns can match once per line
    # for the same logical bypass. Deduplicate on (file, bypassType, threatId).
    seen_bypass_keys: set[tuple[str, str, str]] = set()
    deduplicated_bypasses: list[dict] = []
    for bypass in bypasses:
        key = (
            bypass.get("file", ""),
            bypass.get("pattern", ""),
            bypass.get("threatId", ""),
        )
        if key not in seen_bypass_keys:
            seen_bypass_keys.add(key)
            deduplicated_bypasses.append(bypass)
    bypasses = deduplicated_bypasses

    n_critical = sum(1 for b in bypasses if b["severity"] == "CRITICAL")
    n_high     = sum(1 for b in bypasses if b["severity"] == "HIGH")
    n_medium   = sum(1 for b in bypasses if b["severity"] == "MEDIUM")
    score      = _score(bypasses)
    tier3_passed = n_critical == 0

    if bypasses:
        summary = (
            f"{len(bypasses)} bypass pattern{'s' if len(bypasses) != 1 else ''} found"
            f" — {n_critical} critical, {n_high} high"
        )
    else:
        summary = "No adversarial bypass patterns detected"

    tier3 = {
        "analysisTimestamp":   datetime.now(timezone.utc).isoformat(),
        "sourceScanned":       str(source_dir),
        "filesAnalysed":       len(parsed),
        "bypassesFound":       len(bypasses),
        "criticalBypassCount": n_critical,
        "highBypassCount":     n_high,
        "bypasses":            bypasses,
        "tier3Score":          score,
        "tier3Passed":         tier3_passed,
        "summary":             summary,
    }

    scan_result["tier3"] = tier3
    _write_output(output_path, scan_result)

    # ── Human-readable summary ─────────────────────────────────────────────────
    print(file=sys.stderr)
    icon = "✅" if tier3_passed else ("❌" if n_critical else "⚠️ ")
    print(f"{icon} Tier 3 score: {score}/100", file=sys.stderr)
    print(f"   {summary}", file=sys.stderr)
    for b in bypasses:
        print(
            f"   • [{b['severity']}] {b['pattern']} — "
            f"{b['className']}.{b['methodName']}:{b['line']} "
            f"({b['threatId']} {b['gdprRisk']}/{b['aiActRisk']})",
            file=sys.stderr,
        )
    print(f"\nTier 3 written to: {output_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
