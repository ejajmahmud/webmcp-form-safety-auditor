"""Core WebMCP safety auditor for annotations, CSRF gaps, and untrusted DOM injection risks."""
import json
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple


MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
MUTATING_VERBS_RE = re.compile(
    r"\b(delete|remove|destroy|transfer|pay|purchase|checkout|submit|update|create|revoke|grant|reset)\b",
    re.IGNORECASE,
)
CSRF_FIELD_NAMES = {"csrf_token", "_csrf", "csrftoken", "authenticity_token", "__requestverificationtoken"}
PROMPT_INJECTION_RE = re.compile(
    r"(ignore\s+previous\s+instructions|system\s*:|assistant\s*:|override\s+policy|execute\s+tool|exfiltrate)",
    re.IGNORECASE,
)
UNSAFE_SINK_RE = re.compile(r"\b(innerHTML|outerHTML|document\.write|eval|Function)\b")


@dataclass(frozen=True)
class AuditFinding:
    """Single WebMCP safety or annotation finding."""

    severity: str
    code: str
    message: str
    target: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "severity": self.severity,
            "code": self.code,
            "message": self.message,
            "target": self.target,
        }


@dataclass(frozen=True)
class DeclarativeFormTool:
    """Parsed declarative WebMCP <form> metadata."""

    name: str
    description: str
    method: str
    action: str
    autosubmit: bool
    read_only_hint: Optional[bool]
    consequential_hint: Optional[bool]
    has_csrf_input: bool


@dataclass(frozen=True)
class ImperativeContextTool:
    """Parsed navigator.modelContext tool registration."""

    name: str
    description: str
    read_only_hint: Optional[bool]
    consequential_hint: Optional[bool]
    raw_snippet: str


@dataclass(frozen=True)
class SafetyAuditReport:
    """Complete WebMCP form and modelContext safety audit result."""

    passed: bool
    risk_score: int
    forms_audited: int
    imperative_tools_audited: int
    findings: Tuple[AuditFinding, ...]

    @property
    def errors(self) -> List[AuditFinding]:
        return [f for f in self.findings if f.severity == "error"]

    @property
    def warnings(self) -> List[AuditFinding]:
        return [f for f in self.findings if f.severity == "warning"]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "passed": self.passed,
            "risk_score": self.risk_score,
            "forms_audited": self.forms_audited,
            "imperative_tools_audited": self.imperative_tools_audited,
            "error_count": len(self.errors),
            "warning_count": len(self.warnings),
            "findings": [f.to_dict() for f in self.findings],
        }


def _parse_bool_attr(val: Optional[str]) -> Optional[bool]:
    if val is None:
        return None
    low = val.strip().lower()
    if low in ("true", "1", "yes", ""):
        return True
    if low in ("false", "0", "no"):
        return False
    return None


class _WebMcpHtmlInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: List[DeclarativeFormTool] = []
        self.hidden_texts: List[str] = []
        self.dom_handlers: List[Tuple[str, str]] = []
        self._current_form: Optional[Dict[str, Any]] = None
        self._hidden_depth = 0
        self._hidden_buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): v for k, v in attrs}
        for k in attr_map:
            if k.startswith("on"):
                self.dom_handlers.append((tag_l, k))

        style = (attr_map.get("style") or "").replace(" ", "").lower()
        is_hidden = (
            "display:none" in style
            or "visibility:hidden" in style
            or (attr_map.get("aria-hidden") or "").lower() == "true"
            or "hidden" in attr_map
        )
        if is_hidden and tag_l != "input":
            self._hidden_depth += 1

        if tag_l == "form":
            tool_name = attr_map.get("toolname") or attr_map.get("tool-name")
            if tool_name is not None:
                self._current_form = {
                    "name": tool_name.strip(),
                    "description": (attr_map.get("tooldescription") or attr_map.get("tool-description") or "").strip(),
                    "method": (attr_map.get("method") or "GET").strip().upper(),
                    "action": (attr_map.get("action") or "").strip(),
                    "autosubmit": bool(_parse_bool_attr(attr_map.get("toolautosubmit") or attr_map.get("tool-autosubmit"))),
                    "read_only_hint": _parse_bool_attr(attr_map.get("toolreadonly") or attr_map.get("tool-readonly")),
                    "consequential_hint": _parse_bool_attr(attr_map.get("toolconsequential") or attr_map.get("tool-consequential")),
                    "has_csrf": False,
                }
        elif tag_l == "input" and self._current_form is not None:
            input_type = (attr_map.get("type") or "text").strip().lower()
            input_name = (attr_map.get("name") or "").strip().lower()
            if input_type == "hidden" and input_name in CSRF_FIELD_NAMES:
                self._current_form["has_csrf"] = True

    def handle_data(self, data: str) -> None:
        if self._hidden_depth > 0 and data.strip():
            self._hidden_buf.append(data.strip())

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "form" and self._current_form is not None:
            cf = self._current_form
            self.forms.append(
                DeclarativeFormTool(
                    name=cf["name"],
                    description=cf["description"],
                    method=cf["method"],
                    action=cf["action"],
                    autosubmit=cf["autosubmit"],
                    read_only_hint=cf["read_only_hint"],
                    consequential_hint=cf["consequential_hint"],
                    has_csrf_input=cf["has_csrf"],
                )
            )
            self._current_form = None
        if self._hidden_depth > 0 and tag_l != "input":
            self._hidden_depth -= 1
            if self._hidden_depth == 0 and self._hidden_buf:
                self.hidden_texts.append(" ".join(self._hidden_buf))
                self._hidden_buf = []


def extract_declarative_forms(html: str) -> Tuple[List[DeclarativeFormTool], List[str], List[Tuple[str, str]]]:
    """Extract WebMCP declarative forms, hidden DOM text, and inline handlers from HTML."""
    inspector = _WebMcpHtmlInspector()
    inspector.feed(html or "")
    inspector.close()
    return inspector.forms, inspector.hidden_texts, inspector.dom_handlers


def _extract_balanced_object(text: str, start_idx: int) -> Optional[str]:
    if start_idx >= len(text) or text[start_idx] != "{":
        return None
    depth = 0
    in_quote: Optional[str] = None
    escaped = False
    for idx in range(start_idx, len(text)):
        ch = text[idx]
        if escaped:
            escaped = False
            continue
        if in_quote is not None:
            if ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'", "`"):
            in_quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start_idx : idx + 1]
    return None


def _strip_execute_callbacks(text: str) -> str:
    """Replace JS function values for 'execute:' with null while respecting nested braces/parens."""
    pat = re.compile(r'(["\']?)execute\1\s*:')
    out: List[str] = []
    pos = 0
    for match in pat.finditer(text):
        if match.start() < pos:
            continue
        out.append(text[pos : match.start()])
        out.append('"execute": null')
        cur = match.end()
        depth_curly = 0
        depth_paren = 0
        in_quote: Optional[str] = None
        escaped = False
        while cur < len(text):
            ch = text[cur]
            if escaped:
                escaped = False
                cur += 1
                continue
            if in_quote is not None:
                if ch == "\\":
                    escaped = True
                elif ch == in_quote:
                    in_quote = None
                cur += 1
                continue
            if ch in ('"', "'", "`"):
                in_quote = ch
            elif ch == "{":
                depth_curly += 1
            elif ch == "}":
                if depth_curly == 0 and depth_paren == 0:
                    break
                depth_curly -= 1
            elif ch == "(":
                depth_paren += 1
            elif ch == ")":
                depth_paren = max(0, depth_paren - 1)
            elif ch == "," and depth_curly == 0 and depth_paren == 0:
                break
            cur += 1
        pos = cur
    out.append(text[pos:])
    return "".join(out)


def _js_object_to_dict(raw_obj: str) -> Dict[str, Any]:
    cleaned_js = _strip_execute_callbacks(raw_obj)
    out: List[str] = []
    i = 0
    n = len(cleaned_js)
    while i < n:
        ch = cleaned_js[i]
        if ch in ('"', "'"):
            q = ch
            i += 1
            buf: List[str] = []
            while i < n:
                c = cleaned_js[i]
                if c == "\\" and i + 1 < n:
                    nxt = cleaned_js[i + 1]
                    buf.append("'" if nxt == "'" else ('\\"' if nxt == '"' else "\\" + nxt))
                    i += 2
                    continue
                if c == q:
                    i += 1
                    break
                buf.append('\\"' if c == '"' else c)
                i += 1
            out.append('"' + "".join(buf) + '"')
            continue
        out.append(ch)
        i += 1
    normalized = "".join(out)
    normalized = re.sub(r'([{\[,]\s*)([A-Za-z_][A-Za-z0-9_-]*)(\s*:)', r'\1"\2"\3', normalized)
    normalized = re.sub(r",\s*([}\]])", r"\1", normalized)
    return json.loads(normalized)


def extract_model_context_tools(script_text: str) -> Tuple[List[ImperativeContextTool], List[AuditFinding]]:
    """Extract tools registered via navigator.modelContext.registerTool or provideContext."""
    tools: List[ImperativeContextTool] = []
    findings: List[AuditFinding] = []
    pat = re.compile(r"(?:navigator|window\.navigator)\.modelContext\.(registerTool|provideContext)\s*\(", re.MULTILINE)

    for match in pat.finditer(script_text or ""):
        pos = match.end()
        while pos < len(script_text) and script_text[pos].isspace():
            pos += 1
        obj_str = _extract_balanced_object(script_text, pos)
        if obj_str is None:
            findings.append(AuditFinding("error", "MALFORMED_MODEL_CONTEXT", "Unbalanced object in modelContext registration.", match.group(1)))
            continue
        try:
            payload = _js_object_to_dict(obj_str)
        except Exception as exc:
            findings.append(AuditFinding("error", "UNPARSEABLE_MODEL_CONTEXT", f"Could not parse modelContext tool metadata: {exc}", match.group(1)))
            continue

        raw_tools = payload.get("tools", [payload]) if match.group(1) == "provideContext" else [payload]
        for entry in raw_tools:
            if not isinstance(entry, dict):
                continue
            ann = entry.get("annotations") if isinstance(entry.get("annotations"), dict) else {}
            ro = ann.get("readOnlyHint") if "readOnlyHint" in ann else None
            cons = ann.get("consequentialHint") if "consequentialHint" in ann else ann.get("destructiveHint")
            tools.append(
                ImperativeContextTool(
                    name=str(entry.get("name", "")).strip(),
                    description=str(entry.get("description", "")).strip(),
                    read_only_hint=bool(ro) if ro is not None else None,
                    consequential_hint=bool(cons) if cons is not None else None,
                    raw_snippet=obj_str,
                )
            )
    return tools, findings


def audit_webmcp_surface(html: str = "", script_text: str = "") -> SafetyAuditReport:
    """Audit declarative WebMCP forms and navigator.modelContext tools for safety gaps."""
    findings: List[AuditFinding] = []
    forms, hidden_texts, dom_handlers = extract_declarative_forms(html)
    imp_tools, parse_findings = extract_model_context_tools(script_text)
    findings.extend(parse_findings)

    for form in forms:
        target = f"form:{form.name or '<unnamed>'}"
        is_mutating = form.method in MUTATING_METHODS or bool(MUTATING_VERBS_RE.search(f"{form.name} {form.description}"))
        if form.action.lower().startswith("javascript:"):
            findings.append(AuditFinding("error", "UNSAFE_FORM_ACTION", "Form action uses javascript: URI scheme.", target))
        if form.read_only_hint is None and form.consequential_hint is None:
            findings.append(
                AuditFinding("error" if is_mutating else "warning", "MISSING_WEB_MCP_HINTS", "Declarative form lacks readOnlyHint/consequentialHint.", target)
            )
        if form.read_only_hint is True and is_mutating:
            findings.append(
                AuditFinding("error", "CONTRADICTORY_READONLY_HINT", f"Mutating {form.method} form '{form.name}' declares readOnlyHint=true.", target)
            )
        if is_mutating and not form.has_csrf_input:
            findings.append(
                AuditFinding("error", "MISSING_CSRF_TOKEN", f"Mutating form '{form.name}' lacks hidden CSRF token field.", target)
            )
        if form.autosubmit and is_mutating and form.consequential_hint is not True:
            findings.append(
                AuditFinding("error", "UNGUARDED_AUTOSUBMIT", f"Autosubmit mutating form '{form.name}' must mark consequentialHint=true.", target)
            )

    for tool in imp_tools:
        target = f"tool:{tool.name or '<unnamed>'}"
        looks_mutating = bool(MUTATING_VERBS_RE.search(f"{tool.name} {tool.description}"))
        if tool.read_only_hint is None:
            findings.append(AuditFinding("warning", "MISSING_READONLY_HINT", f"Tool '{tool.name}' omits annotations.readOnlyHint.", target))
        if looks_mutating and tool.consequential_hint is not True:
            findings.append(
                AuditFinding("error", "MISSING_CONSEQUENTIAL_HINT", f"Mutating tool '{tool.name}' must declare consequentialHint=true.", target)
            )
        if tool.read_only_hint is True and looks_mutating:
            findings.append(
                AuditFinding("error", "CONTRADICTORY_TOOL_HINT", f"Tool '{tool.name}' has mutating semantics but readOnlyHint=true.", target)
            )
        if UNSAFE_SINK_RE.search(tool.raw_snippet):
            findings.append(
                AuditFinding("error", "UNSAFE_DOM_SINK", f"Tool '{tool.name}' implementation references unsafe DOM/eval sink.", target)
            )

    for idx, hidden_text in enumerate(hidden_texts):
        if PROMPT_INJECTION_RE.search(hidden_text):
            findings.append(
                AuditFinding("error", "HIDDEN_DOM_PROMPT_INJECTION", "Hidden DOM element contains imperative agent prompt-injection text.", f"dom.hidden[{idx}]")
            )
    for tag_name, attr in dom_handlers:
        findings.append(
            AuditFinding("warning", "INLINE_DOM_HANDLER", f"Untrusted inline handler '{attr}' on <{tag_name}>.", f"dom.<{tag_name}>")
        )

    risk_score = min(100, sum(25 if f.severity == "error" else 10 for f in findings))
    passed = not any(f.severity == "error" for f in findings)
    return SafetyAuditReport(
        passed=passed,
        risk_score=risk_score,
        forms_audited=len(forms),
        imperative_tools_audited=len(imp_tools),
        findings=tuple(findings),
    )
