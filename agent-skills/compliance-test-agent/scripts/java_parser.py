"""
java_parser.py — unified Java parser for Seirios CASE 2.0

Provides tree-sitter-java as primary parser (Java 21 support):
  records, sealed classes, text blocks, pattern-matching switch.

Falls back to javalang for callers that cannot be migrated yet.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterator, List, Optional, Tuple

# ── tree-sitter (primary) ─────────────────────────────────────────────────────

try:
    import tree_sitter_java as _tsjava
    from tree_sitter import Language as _Language, Parser as _TSParser, Node

    _TS_JAVA    = _Language(_tsjava.language())
    _TS_PARSER  = _TSParser(_TS_JAVA)
    USE_TREESITTER = True
except ImportError:
    USE_TREESITTER = False

# ── javalang (fallback) ───────────────────────────────────────────────────────

try:
    import javalang
    import javalang.parse
    import javalang.tree
    USE_JAVALANG = True
except ImportError:
    USE_JAVALANG = False


# ═══════════════════════════════════════════════════════════════════════════════
# Public data model
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class MethodCall:
    qualifier: Optional[str]   # receiver class / object name (None for bare calls)
    member: str                # method name
    line: int                  # 1-based source line


@dataclass
class MethodDef:
    class_name: str
    method_name: str
    start_line: int
    modifiers: frozenset          # e.g. frozenset({"public", "static"})
    body_calls: List[MethodCall]  # all calls anywhere in the body (flat)
    has_try_catch: bool
    catch_types: List[str]        # exception class names caught


@dataclass
class FieldDef:
    class_name: str
    field_name: str
    field_type: str
    initializer: Optional[str]    # text of initializer expression, or None


@dataclass
class ParseResult:
    methods: List[MethodDef]
    fields: List[FieldDef]
    parse_error: Optional[str]


# ═══════════════════════════════════════════════════════════════════════════════
# tree-sitter helpers
# ═══════════════════════════════════════════════════════════════════════════════

# Statement node types that carry executable code (skip punctuation / keywords)
_SKIP_TYPES = frozenset({
    "{", "}", ";", "(", ")", "[", "]", ",",
    "comment", "block_comment",
    "public", "private", "protected", "static", "final",
    "abstract", "synchronized", "native", "strictfp",
    "class", "interface", "enum", "record",
})

# Node types that represent complete Java statements
STMT_TYPES = frozenset({
    "expression_statement",
    "if_statement",
    "return_statement",
    "try_statement",
    "throw_statement",
    "while_statement",
    "for_statement",
    "enhanced_for_statement",
    "do_statement",
    "synchronized_statement",
    "local_variable_declaration",
    "labeled_statement",
    "switch_statement",
    "switch_expression",
    "block",
})


def ts_parse(source: str):
    """
    Parse Java source with tree-sitter.  Returns (root_node, error_msg).
    error_msg is None on success or a string describing why parsing failed.
    Always returns a tree — tree-sitter is error-tolerant and produces
    partial trees even for invalid input.
    """
    if not USE_TREESITTER:
        return None, "tree-sitter not installed"
    tree = _TS_PARSER.parse(source.encode("utf-8", errors="replace"))
    if tree.root_node.has_error:
        # Still return the tree — tree-sitter is error-tolerant
        return tree.root_node, "parse warnings (tree-sitter)"
    return tree.root_node, None


def ts_find_all(node, type_str: str) -> Iterator:
    """Yield all descendant nodes of the given type (depth-first)."""
    if node.type == type_str:
        yield node
    for child in node.children:
        yield from ts_find_all(child, type_str)


def ts_block_stmts(block_node) -> list:
    """
    Return the executable statement nodes inside a `block` node.
    Strips `{`, `}`, `;`, comments, and other punctuation.
    """
    if block_node is None:
        return []
    if block_node.type != "block":
        # Could be a bare statement (e.g., if without braces)
        return [block_node] if block_node.type in STMT_TYPES else []
    return [c for c in block_node.children if c.type in STMT_TYPES]


def ts_get_invocation(node) -> Optional[Tuple[str, str, int]]:
    """
    If node is a method_invocation, return (qualifier, member, line).
    qualifier is "" for bare calls.
    Returns None for non-invocation nodes.
    """
    if node.type != "method_invocation":
        return None
    name_node = node.child_by_field_name("name")
    obj_node  = node.child_by_field_name("object")
    member    = name_node.text.decode() if name_node else ""
    qualifier = obj_node.text.decode()  if obj_node  else ""
    line      = node.start_point[0] + 1  # 1-based
    return qualifier, member, line


def ts_iter_invocations(node) -> Iterator[Tuple[str, str, int]]:
    """Yield (qualifier, member, line) for every method_invocation in subtree."""
    for inv_node in ts_find_all(node, "method_invocation"):
        result = ts_get_invocation(inv_node)
        if result:
            yield result


def ts_method_modifiers(method_node) -> frozenset:
    """Return frozenset of modifier strings for a method_declaration node.

    In tree-sitter-java the `modifiers` node is an *unnamed* direct child of
    method_declaration (field_name_for_child returns None for it), so
    child_by_field_name("modifiers") always returns None.  We scan children
    by type instead.  Modifier keyword children have .type == "public" etc.
    """
    mods_node = next(
        (c for c in method_node.children if c.type == "modifiers"), None
    )
    if mods_node is None:
        return frozenset()
    # Each modifier child's .type IS the keyword string ("public", "static", …).
    # Annotation children have type "marker_annotation" or "annotation" — skip them.
    _ANNOTATION_TYPES = frozenset({"marker_annotation", "annotation", "modifiers"})
    return frozenset(
        c.type for c in mods_node.children if c.type not in _ANNOTATION_TYPES
    )


def ts_catch_types(try_node) -> List[str]:
    """Return all exception type names caught by a try_statement node."""
    types: List[str] = []
    for catch in ts_find_all(try_node, "catch_clause"):
        for ct in ts_find_all(catch, "catch_type"):
            for c in ct.children:
                if c.type not in ("|",) and c.text:
                    types.append(c.text.decode())
    return types


# ═══════════════════════════════════════════════════════════════════════════════
# High-level parse_java_file  (used by verify_calls.py, test suite)
# ═══════════════════════════════════════════════════════════════════════════════

def parse_java_file(source: str) -> ParseResult:
    """
    Parse a Java source file and return structured data.

    Uses tree-sitter if available; falls back to javalang.
    Java 21 constructs (records, sealed classes, text blocks,
    pattern-matching switch) are handled correctly by tree-sitter.

    The parse_error field is set when the file could not be parsed
    at all (tree-sitter is error-tolerant and will still return a
    partial result; javalang may raise on invalid syntax).
    """
    if USE_TREESITTER:
        return _parse_ts(source)
    if USE_JAVALANG:
        return _parse_jl(source)
    return ParseResult([], [], "No parser available (install tree-sitter or javalang)")


# ─────────────────────────────────────────────────────────────────────────────
# tree-sitter implementation
# ─────────────────────────────────────────────────────────────────────────────

def _parse_ts(source: str) -> ParseResult:
    root, err_msg = ts_parse(source)
    if root is None:
        return ParseResult([], [], err_msg or "tree-sitter unavailable")

    methods: List[MethodDef] = []
    fields:  List[FieldDef]  = []

    # Walk all class-like declarations (class + record; skip interface/enum)
    class_types = ("class_declaration", "record_declaration",
                   "enum_declaration", "interface_declaration")

    for class_node in ts_find_all(root, "class_declaration"):
        class_name = _ts_class_name(class_node)
        fields.extend(_ts_fields(class_node, class_name))
        methods.extend(_ts_methods(class_node, class_name))

    for class_node in ts_find_all(root, "record_declaration"):
        class_name = _ts_class_name(class_node)
        methods.extend(_ts_methods(class_node, class_name))

    parse_error: Optional[str] = None
    if root.has_error:
        parse_error = "tree-sitter: partial parse (source contains syntax errors)"

    return ParseResult(methods=methods, fields=fields, parse_error=parse_error)


def _ts_class_name(class_node) -> str:
    n = class_node.child_by_field_name("name")
    return n.text.decode() if n else "UnknownClass"


def _ts_fields(class_node, class_name: str) -> List[FieldDef]:
    result = []
    body = class_node.child_by_field_name("body")
    if body is None:
        return result
    for fd in body.children:
        if fd.type != "field_declaration":
            continue
        type_node = fd.child_by_field_name("type")
        field_type = type_node.text.decode() if type_node else ""
        for vd in ts_find_all(fd, "variable_declarator"):
            name_node = vd.child_by_field_name("name")
            val_node  = vd.child_by_field_name("value")
            if name_node:
                result.append(FieldDef(
                    class_name  = class_name,
                    field_name  = name_node.text.decode(),
                    field_type  = field_type,
                    initializer = val_node.text.decode() if val_node else None,
                ))
    return result


def _ts_methods(class_node, class_name: str) -> List[MethodDef]:
    result = []
    for mnode in ts_find_all(class_node, "method_declaration"):
        # Skip methods that belong to inner classes
        if _ts_enclosing_class(mnode, class_node) != class_node:
            continue
        name_node = mnode.child_by_field_name("name")
        method_name = name_node.text.decode() if name_node else ""

        body_node = mnode.child_by_field_name("body")
        body_calls: List[MethodCall] = []
        has_try = False
        catch_types_list: List[str] = []

        if body_node:
            for q, m, ln in ts_iter_invocations(body_node):
                body_calls.append(MethodCall(qualifier=q or None, member=m, line=ln))
            try_nodes = list(ts_find_all(body_node, "try_statement"))
            if try_nodes:
                has_try = True
                for tn in try_nodes:
                    catch_types_list.extend(ts_catch_types(tn))

        mods = ts_method_modifiers(mnode)
        result.append(MethodDef(
            class_name   = class_name,
            method_name  = method_name,
            start_line   = mnode.start_point[0] + 1,
            modifiers    = mods,
            body_calls   = body_calls,
            has_try_catch= has_try,
            catch_types  = catch_types_list,
        ))
    return result


def _ts_enclosing_class(method_node, expected_class_node) -> object:
    """
    Walk up the tree from method_node to find the nearest enclosing
    class_declaration or record_declaration.  Returns that node.
    Used to skip methods of inner classes when collecting for an outer class.
    """
    node = method_node.parent
    while node is not None:
        if node.type in ("class_declaration", "record_declaration",
                         "enum_declaration", "interface_declaration"):
            return node
        node = node.parent
    return None


# ─────────────────────────────────────────────────────────────────────────────
# javalang fallback implementation
# ─────────────────────────────────────────────────────────────────────────────

def _parse_jl(source: str) -> ParseResult:
    try:
        tree = javalang.parse.parse(source)
    except Exception as exc:
        return ParseResult([], [], str(exc) or type(exc).__name__)

    methods: List[MethodDef] = []
    fields:  List[FieldDef]  = []

    try:
        for _, cls in tree.filter(javalang.tree.ClassDeclaration):
            class_name = cls.name
            for f in cls.fields:
                ft = f.type.name if hasattr(f.type, "name") else str(f.type)
                for d in f.declarators:
                    fields.append(FieldDef(class_name, d.name, ft, None))

            for m in cls.methods:
                calls: List[MethodCall] = []
                has_try = False
                ctypes: List[str] = []
                if m.body:
                    for _, mi in m.filter(javalang.tree.MethodInvocation):
                        calls.append(MethodCall(
                            qualifier = mi.qualifier or None,
                            member    = mi.member,
                            line      = mi.position.line if mi.position else 0,
                        ))
                    for _, ts in m.filter(javalang.tree.TryStatement):
                        has_try = True
                        for catch in (ts.catches or []):
                            ctypes.extend(catch.parameter.types or [])
                mods = frozenset(m.modifiers or [])
                methods.append(MethodDef(
                    class_name    = class_name,
                    method_name   = m.name,
                    start_line    = m.position.line if m.position else 0,
                    modifiers     = mods,
                    body_calls    = calls,
                    has_try_catch = has_try,
                    catch_types   = ctypes,
                ))
    except Exception as exc:
        return ParseResult(methods, fields, str(exc))

    return ParseResult(methods, fields, None)
