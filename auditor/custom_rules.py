"""Custom rule-based static analyzer for Solidity smart contracts."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

from .models import Finding, Severity

_PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
_FUNCTION_HEADER_RE = re.compile(
    r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)?\s*\(([^)]*)\)\s*([^{;]*)\{"
)
_LOW_LEVEL_CALL_RE = re.compile(
    r"\.\s*(call|delegatecall|staticcall|send)\s*(?:\{[^}]*\})?\s*\("
)
_VALUE_TRANSFER_RE = re.compile(
    r"\.\s*(call\s*\{[^}]*value\s*:|call\.value\s*\(|send\s*\(|transfer\s*\()"
)
_TX_ORIGIN_AUTH_RE = re.compile(
    r"(?:\brequire\s*\([^;]*\btx\.origin\b|\bif\s*\([^)]*\btx\.origin\b|\btx\.origin\s*(?:==|!=)|(?:==|!=)\s*\btx\.origin\b)"
)
_TIMESTAMP_RE = re.compile(r"\b(?:block\.timestamp|now)\b")
_SELFDESTRUCT_RE = re.compile(r"\b(?:selfdestruct|suicide)\s*\(")
_UNCHECKED_BLOCK_RE = re.compile(r"\bunchecked\s*\{")

_SENSITIVE_FUNCTION_NAMES = {
    "withdraw",
    "withdrawall",
    "emergencywithdraw",
    "sweep",
    "mint",
    "burn",
    "pause",
    "unpause",
    "setowner",
    "transferownership",
    "renounceownership",
    "upgradeto",
    "upgradetoandcall",
    "setfee",
    "setfeerecipient",
    "kill",
    "destroy",
    "setadmin",
    "grantrole",
    "revokerole",
}

_ACCESS_MODIFIER_HINTS = (
    "onlyowner",
    "onlyadmin",
    "onlyrole",
    "onlygovernance",
    "onlyminter",
    "onlyauthorized",
    "authorized",
    "owneronly",
    "auth",
    "restricted",
)

_REENTRANCY_MODIFIER_HINTS = (
    "nonreentrant",
    "noreentrant",
    "reentrancyguard",
    "lock",
    "locked",
)

_STATE_UPDATE_RE = re.compile(
    r"^\s*(?:delete\s+[A-Za-z_][A-Za-z0-9_.\[\]]*|[A-Za-z_][A-Za-z0-9_]*(?:\s*\[[^\]]+\])+(?:\s*\.[A-Za-z_][A-Za-z0-9_]*)*\s*(?:\+=|-=|\*=|/=|=)|[A-Za-z_][A-Za-z0-9_]*\s*(?:\+=|-=|\*=|/=|=)(?!=))"
)
_LOCAL_DECL_PREFIX_RE = re.compile(
    r"^\s*(?:uint\d*|int\d*|bool|address|bytes\d*|string|mapping|struct|memory|calldata|var)\b"
)


@dataclass
class _FunctionBlock:
    name: str
    signature_tail: str
    start_line: int
    end_line: int
    body: str
    body_start_line: int


def strip_comments_and_strings(source: str) -> str:
    """Replace comments and string literals with spaces while preserving line numbers."""
    chars = list(source)
    n = len(chars)
    i = 0
    in_line_comment = False
    in_block_comment = False
    string_quote: Optional[str] = None

    while i < n:
        ch = chars[i]
        nxt = chars[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            else:
                chars[i] = " "
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                chars[i] = " "
                chars[i + 1] = " "
                in_block_comment = False
                i += 2
            else:
                if ch != "\n":
                    chars[i] = " "
                i += 1
            continue

        if string_quote is not None:
            if ch == "\\":
                if ch != "\n":
                    chars[i] = " "
                if i + 1 < n and chars[i + 1] != "\n":
                    chars[i + 1] = " "
                i += 2
                continue
            if ch == string_quote:
                chars[i] = " "
                string_quote = None
            elif ch != "\n":
                chars[i] = " "
            i += 1
            continue

        if ch == "/" and nxt == "/":
            chars[i] = " "
            chars[i + 1] = " "
            in_line_comment = True
            i += 2
        elif ch == "/" and nxt == "*":
            chars[i] = " "
            chars[i + 1] = " "
            in_block_comment = True
            i += 2
        elif ch in ('"', "'"):
            chars[i] = " "
            string_quote = ch
            i += 1
        else:
            i += 1

    return "".join(chars)


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _find_matching_brace(text: str, open_brace_idx: int) -> int:
    depth = 0
    for idx in range(open_brace_idx, len(text)):
        if text[idx] == "{":
            depth += 1
        elif text[idx] == "}":
            depth -= 1
            if depth == 0:
                return idx
    return len(text) - 1


def _extract_functions(sanitized: str) -> List[_FunctionBlock]:
    functions: List[_FunctionBlock] = []
    for match in _FUNCTION_HEADER_RE.finditer(sanitized):
        name = match.group(1) or "<fallback>"
        tail = match.group(3) or ""
        open_idx = match.end() - 1
        close_idx = _find_matching_brace(sanitized, open_idx)
        start_line = _line_number_at(sanitized, match.start())
        body_start_line = _line_number_at(sanitized, open_idx)
        end_line = _line_number_at(sanitized, close_idx)
        body = sanitized[open_idx + 1 : close_idx]
        functions.append(
            _FunctionBlock(
                name=name,
                signature_tail=tail,
                start_line=start_line,
                end_line=end_line,
                body=body,
                body_start_line=body_start_line,
            )
        )
    return functions


def _parse_pragma_minor(pragma_expr: str) -> Optional[Tuple[int, int, int]]:
    version_match = re.search(r"(\d+)\.(\d+)\.(\d+)", pragma_expr)
    if not version_match:
        return None
    return tuple(int(part) for part in version_match.groups())  # type: ignore[return-value]


def _check_pragma_and_overflow(sanitized: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    uses_safemath = bool(re.search(r"\busing\s+SafeMath\s+for\b", sanitized))

    for match in _PRAGMA_RE.finditer(sanitized):
        expr = " ".join(match.group(1).split())
        line = _line_number_at(sanitized, match.start())

        if any(op in expr for op in ("^", ">=", ">", "<", "~")) or "||" in expr:
            findings.append(
                Finding(
                    rule_id="CUSTOM-FLOATING-PRAGMA",
                    title="Floating Solidity compiler pragma",
                    severity=Severity.LOW,
                    source="custom",
                    file_path=file_path,
                    lines=[line],
                    description=f"Pragma '{expr}' allows compilation across multiple compiler versions.",
                    recommendation="Pin the Solidity pragma to a fixed compiler version (e.g., `pragma solidity 0.8.20;`).",
                    confidence="High",
                )
            )

        version = _parse_pragma_minor(expr)
        if version is not None and version < (0, 8, 0) and not uses_safemath:
            has_arith = bool(re.search(r"[+\-*]=|(?<![=!<>])[+\-*](?![=/*])", sanitized))
            if has_arith:
                findings.append(
                    Finding(
                        rule_id="CUSTOM-INTEGER-OVERFLOW",
                        title="Unchecked arithmetic in Solidity <0.8.0",
                        severity=Severity.HIGH,
                        source="custom",
                        file_path=file_path,
                        lines=[line],
                        description=(
                            f"Contract targets Solidity {expr} without `SafeMath`; arithmetic operations "
                            "can silently wrap on overflow or underflow."
                        ),
                        recommendation="Upgrade to Solidity >=0.8.0 or use OpenZeppelin SafeMath for arithmetic.",
                        confidence="High",
                    )
                )

    for match in _UNCHECKED_BLOCK_RE.finditer(sanitized):
        open_idx = match.end() - 1
        close_idx = _find_matching_brace(sanitized, open_idx)
        block_body = sanitized[open_idx + 1 : close_idx]
        if re.search(r"[+\-*]", block_body):
            line = _line_number_at(sanitized, match.start())
            findings.append(
                Finding(
                    rule_id="CUSTOM-UNCHECKED-ARITHMETIC",
                    title="Arithmetic inside unchecked block",
                    severity=Severity.MEDIUM,
                    source="custom",
                    file_path=file_path,
                    lines=[line],
                    description="`unchecked` disables Solidity 0.8+ overflow/underflow checks for the enclosed arithmetic.",
                    recommendation="Verify bounds explicitly before entering `unchecked`, or remove `unchecked` if not gas-critical.",
                    confidence="Medium",
                )
            )

    return findings


def _check_tx_origin(sanitized: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    for match in _TX_ORIGIN_AUTH_RE.finditer(sanitized):
        line = _line_number_at(sanitized, match.start())
        findings.append(
            Finding(
                rule_id="CUSTOM-TX-ORIGIN",
                title="Authorization relies on tx.origin",
                severity=Severity.HIGH,
                source="custom",
                file_path=file_path,
                lines=[line],
                description="`tx.origin` evaluates the original external transaction sender and is vulnerable to phishing via malicious intermediary contracts.",
                recommendation="Replace `tx.origin` authorization checks with `msg.sender`.",
                confidence="High",
            )
        )
    return findings


def _check_selfdestruct(sanitized: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    for match in _SELFDESTRUCT_RE.finditer(sanitized):
        line = _line_number_at(sanitized, match.start())
        findings.append(
            Finding(
                rule_id="CUSTOM-SELFDESTRUCT",
                title="Use of selfdestruct",
                severity=Severity.HIGH,
                source="custom",
                file_path=file_path,
                lines=[line],
                description="`selfdestruct` can permanently destroy contract code or force-send Ether, breaking invariants.",
                recommendation="Remove `selfdestruct` and prefer pausable/withdrawal patterns.",
                confidence="High",
            )
        )
    return findings


def _check_timestamp_dependence(sanitized: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    for idx, line_text in enumerate(sanitized.splitlines(), start=1):
        if _TIMESTAMP_RE.search(line_text) and re.search(r"\b(?:if|require)\b|%|[<>]=?|==", line_text):
            findings.append(
                Finding(
                    rule_id="CUSTOM-TIMESTAMP-DEPENDENCE",
                    title="Block timestamp used in decision logic",
                    severity=Severity.LOW,
                    source="custom",
                    file_path=file_path,
                    lines=[idx],
                    description="`block.timestamp` can be slightly influenced by block proposers and should not be used for randomness or tight deadlines.",
                    recommendation="Avoid using `block.timestamp` for randomness; tolerate minor drift in time-based logic.",
                    confidence="Medium",
                )
            )
    return findings


def _check_function_patterns(sanitized: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    for fn in _extract_functions(sanitized):
        tail_lower = fn.signature_tail.lower()
        body_lower = fn.body.lower()
        is_public_or_external = ("public" in tail_lower) or ("external" in tail_lower)
        is_view_or_pure = ("view" in tail_lower) or ("pure" in tail_lower)

        # 1. Missing access control on sensitive public/external functions
        if is_public_or_external and not is_view_or_pure:
            fn_lower = fn.name.lower()
            is_sensitive = fn_lower in _SENSITIVE_FUNCTION_NAMES or any(
                fn_lower.startswith(prefix)
                for prefix in ("set", "withdraw", "emergency", "upgrade", "admin")
            )
            has_modifier = any(hint in tail_lower for hint in _ACCESS_MODIFIER_HINTS)
            has_sender_check = bool(
                re.search(
                    r"\b(?:require\s*\([^;]*msg\.sender|if\s*\([^)]*msg\.sender|_checkowner\s*\(|hasrole\s*\()",
                    body_lower,
                )
            )
            has_caller_balance_scope = fn_lower == "withdraw" and bool(
                re.search(r"\[\s*msg\.sender\s*\]", body_lower)
            )
            if is_sensitive and not has_modifier and not has_sender_check and not has_caller_balance_scope:
                findings.append(
                    Finding(
                        rule_id="CUSTOM-ACCESS-CONTROL",
                        title=f"Missing access control on `{fn.name}`",
                        severity=Severity.HIGH,
                        source="custom",
                        file_path=file_path,
                        lines=[fn.start_line],
                        description=f"Privileged-sounding `{fn.name}` is public/external without an access-control modifier or `msg.sender` authorization check.",
                        recommendation="Restrict access with `onlyOwner` / role-based modifiers or validate `msg.sender` explicitly.",
                        confidence="Medium",
                    )
                )

        # 2. Unchecked low-level call/send return value
        for match in _LOW_LEVEL_CALL_RE.finditer(fn.body):
            call_line_rel = fn.body.count("\n", 0, match.start())
            call_line = fn.body_start_line + call_line_rel
            stmt_start = fn.body.rfind(";", 0, match.start())
            stmt_start = 0 if stmt_start == -1 else stmt_start + 1
            stmt_end = fn.body.find(";", match.end())
            stmt_end = len(fn.body) if stmt_end == -1 else stmt_end
            statement = fn.body[stmt_start:stmt_end]

            captures_bool = re.search(
                r"(?:\(\s*bool\s+([A-Za-z_][A-Za-z0-9_]*)|bool\s+([A-Za-z_][A-Za-z0-9_]*)\s*=|([A-Za-z_][A-Za-z0-9_]*)\s*=)",
                statement.split(".")[0],
            )
            inline_checked = bool(re.search(r"\b(?:require|assert|if)\s*\(", statement))

            if not inline_checked:
                var_name = None
                if captures_bool:
                    var_name = next((g for g in captures_bool.groups() if g), None)
                after_stmt = fn.body[stmt_end:]
                var_checked = bool(
                    var_name
                    and re.search(
                        rf"\b(?:require|assert|if)\s*\([^;]*\b{re.escape(var_name)}\b",
                        after_stmt,
                    )
                )
                if not var_checked:
                    findings.append(
                        Finding(
                            rule_id="CUSTOM-UNCHECKED-CALL",
                            title=f"Unchecked low-level `{match.group(1)}` return value",
                            severity=Severity.MEDIUM,
                            source="custom",
                            file_path=file_path,
                            lines=[call_line],
                            description=f"Return value of low-level `.{match.group(1)}(...)` in `{fn.name}` is not checked.",
                            recommendation="Capture the boolean return value (e.g., `(bool ok, ) = ...`) and check it with `require(ok)` or revert.",
                            confidence="High",
                        )
                    )

        # 3. Reentrancy (Checks-Effects-Interactions violation)
        has_reentrancy_guard = any(hint in tail_lower for hint in _REENTRANCY_MODIFIER_HINTS)
        if not has_reentrancy_guard:
            ext_match = _VALUE_TRANSFER_RE.search(fn.body)
            if ext_match:
                ext_line = fn.body_start_line + fn.body.count("\n", 0, ext_match.start())
                after_ext = fn.body[ext_match.end() :]
                for idx, line_text in enumerate(after_ext.splitlines()):
                    stripped = line_text.strip()
                    if not stripped or _LOCAL_DECL_PREFIX_RE.match(stripped):
                        continue
                    if _STATE_UPDATE_RE.match(stripped):
                        state_line = ext_line + idx
                        findings.append(
                            Finding(
                                rule_id="CUSTOM-REENTRANCY-CEI",
                                title=f"Potential reentrancy in `{fn.name}` (state update after external call)",
                                severity=Severity.HIGH,
                                source="custom",
                                file_path=file_path,
                                lines=[ext_line, state_line] if state_line != ext_line else [ext_line],
                                description=(
                                    f"External value transfer on line {ext_line} precedes state modification on line {state_line} "
                                    f"in `{fn.name}` without a reentrancy guard."
                                ),
                                recommendation="Follow the Checks-Effects-Interactions pattern (update state before external calls) and add a `nonReentrant` guard.",
                                confidence="High",
                            )
                        )
                        break

    return findings


def analyze_solidity_source(source: str, file_path: str) -> List[Finding]:
    """Run all custom static analysis rules against a Solidity source string."""
    sanitized = strip_comments_and_strings(source)
    findings: List[Finding] = []
    findings.extend(_check_pragma_and_overflow(sanitized, file_path))
    findings.extend(_check_tx_origin(sanitized, file_path))
    findings.extend(_check_selfdestruct(sanitized, file_path))
    findings.extend(_check_timestamp_dependence(sanitized, file_path))
    findings.extend(_check_function_patterns(sanitized, file_path))
    return findings


def analyze_paths(sol_files: Iterable[Path], base_dir: Optional[Path] = None) -> List[Finding]:
    """Analyze a collection of Solidity file paths with the custom rule engine."""
    findings: List[Finding] = []
    for path in sorted(sol_files):
        display_path = str(path.relative_to(base_dir)) if base_dir and path.is_relative_to(base_dir) else str(path)
        source = path.read_text(encoding="utf-8")
        findings.extend(analyze_solidity_source(source, display_path))
    return findings
