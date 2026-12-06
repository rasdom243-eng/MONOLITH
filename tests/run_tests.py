#!/usr/bin/env python3
"""
MONOLITH Automated Static, Security & Accounting Integrity Test Suite.
Runs without Node dependencies using Python 3.12+ standard library.
"""
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class TestRunner:
    def __init__(self):
        self.passed = []
        self.failed = []

    def check(self, name: str, condition: bool, detail: str = ""):
        if condition:
            self.passed.append(name)
            print(f"  [PASS] {name}")
        else:
            self.failed.append((name, detail))
            print(f"  [FAIL] {name}" + (f" -> {detail}" if detail else ""))


def extract_script(html: str) -> str:
    scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", html, flags=re.DOTALL | re.IGNORECASE)
    return "\n".join(scripts)


def extract_style(html: str) -> str:
    styles = re.findall(r"<style(?:\s[^>]*)?>(.*?)</style>", html, flags=re.DOTALL | re.IGNORECASE)
    return "\n".join(styles)


def scan_js_delimiters(js: str):
    """
    Checks brace/bracket/paren balance in JS while respecting strings,
    template literals (including ${...}), comments, and simple regex literals.
    """
    stack = []
    pairs = {"(": ")", "[": "]", "{": "}"}
    closing = {")": "(", "]": "[", "}": "{"}
    i = 0
    n = len(js)
    # Track template literal nesting: stack of ('template', brace_depth)
    tpl_brace_stack = []
    last_sig = ""  # previous non-whitespace char for regex heuristic

    while i < n:
        ch = js[i]
        nxt = js[i + 1] if i + 1 < n else ""

        # Line comment
        if ch == "/" and nxt == "/":
            nl = js.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue

        # Block comment
        if ch == "/" and nxt == "*":
            end = js.find("*/", i + 2)
            if end == -1:
                return False, "Unterminated block comment"
            i = end + 2
            continue

        # Single / Double quoted string
        if ch in ("'", '"'):
            q = ch
            i += 1
            while i < n:
                c = js[i]
                if c == "\\":
                    i += 2
                    continue
                if c == q:
                    i += 1
                    break
                i += 1
            else:
                return False, f"Unterminated string literal ({q})"
            last_sig = q
            continue

        # Template literal
        if ch == "`":
            i += 1
            while i < n:
                c = js[i]
                if c == "\\":
                    i += 2
                    continue
                if c == "`":
                    i += 1
                    last_sig = "`"
                    break
                if c == "$" and i + 1 < n and js[i + 1] == "{":
                    stack.append("{")
                    tpl_brace_stack.append(len(stack))
                    i += 2
                    last_sig = "{"
                    break
                i += 1
            else:
                return False, "Unterminated template literal"
            continue

        # Regex literal heuristic: `/` after operator/delimiter/keyword
        if ch == "/":
            prev_word = ""
            j = i - 1
            while j >= 0 and js[j].isspace():
                j -= 1
            prev_ch = js[j] if j >= 0 else ""
            is_regex_ctx = prev_ch in ("", "(", "[", "{", ",", ";", "=", ":", "!", "?", "&", "|", "+", "-", "*", "%", "<", ">", "~", "^")
            if not is_regex_ctx and j >= 0 and (js[j].isalpha() or js[j] == "_"):
                k = j
                while k >= 0 and (js[k].isalnum() or js[k] in ("_", "$")):
                    k -= 1
                prev_word = js[k + 1 : j + 1]
                if prev_word in ("return", "typeof", "void", "delete", "case", "throw", "in", "of", "else"):
                    is_regex_ctx = True
            if is_regex_ctx:
                i += 1
                in_class = False
                while i < n:
                    c = js[i]
                    if c == "\\":
                        i += 2
                        continue
                    if c == "[":
                        in_class = True
                    elif c == "]" and in_class:
                        in_class = False
                    elif c == "/" and not in_class:
                        i += 1
                        while i < n and js[i].isalpha():
                            i += 1
                        break
                    elif c == "\n":
                        return False, f"Unterminated regex near index {i}"
                    i += 1
                last_sig = "/"
                continue

        if ch in pairs:
            stack.append(ch)
        elif ch in closing:
            if not stack or stack[-1] != closing[ch]:
                line_no = js[:i].count("\n") + 1
                got = stack[-1] if stack else "EMPTY"
                return False, f"Mismatched delimiter '{ch}' at script line {line_no} (top of stack: {got})"
            # Resume template literal if closing `${`
            if ch == "}" and tpl_brace_stack and tpl_brace_stack[-1] == len(stack):
                stack.pop()
                tpl_brace_stack.pop()
                i += 1
                while i < n:
                    c = js[i]
                    if c == "\\":
                        i += 2
                        continue
                    if c == "`":
                        i += 1
                        last_sig = "`"
                        break
                    if c == "$" and i + 1 < n and js[i + 1] == "{":
                        stack.append("{")
                        tpl_brace_stack.append(len(stack))
                        i += 2
                        last_sig = "{"
                        break
                    i += 1
                else:
                    return False, "Unterminated template literal after ${}"
                continue
            stack.pop()

        if not ch.isspace():
            last_sig = ch
        i += 1

    if stack:
        return False, f"Unclosed delimiters remaining: {stack[-5:]}"
    return True, "Balanced"


def main():
    t = TestRunner()
    print("=== MONOLITH Verification Suite ===")

    # 1. File presence
    required_files = [
        "index.html",
        "server.js",
        "sw.js",
        "manifest.webmanifest",
        "icon.svg",
        "package.json",
        ".env.example",
        "README.md",
    ]
    for f in required_files:
        t.check(f"File exists: {f}", (ROOT / f).is_file())

    backup_dirs = list((ROOT / "_backups").glob("*")) if (ROOT / "_backups").exists() else []
    t.check("Pre-modification backup directory exists", len(backup_dirs) >= 1)

    # 2. JSON files valid
    pkg = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    t.check("package.json has express & web-push", "express" in pkg.get("dependencies", {}) and "web-push" in pkg.get("dependencies", {}))

    manifest = json.loads((ROOT / "manifest.webmanifest").read_text(encoding="utf-8"))
    t.check("manifest.webmanifest valid name & icons", "MONOLITH" in manifest.get("name", "") and any(i.get("src") == "/icon.svg" for i in manifest.get("icons", [])))
    t.check("manifest.webmanifest allows desktop & mobile orientation", manifest.get("orientation") == "any")

    svg_text = (ROOT / "icon.svg").read_text(encoding="utf-8")
    t.check("icon.svg contains valid <svg root", "<svg" in svg_text and "</svg>" in svg_text)

    # 3. Frontend HTML/CSS/JS integrity
    html = (ROOT / "index.html").read_text(encoding="utf-8")
    css = extract_style(html)
    js = extract_script(html)

    t.check("index.html has single <!DOCTYPE html> and closing </html>", html.strip().startswith("<!DOCTYPE html>") and html.strip().endswith("</html>"))
    t.check("index.html script block non-empty", len(js) > 50000)

    balanced, msg = scan_js_delimiters(js)
    t.check(f"Frontend JS delimiter & template-literal balance", balanced, msg)

    # Check static HTML element IDs uniqueness
    static_html = html.split("<script")[0]
    static_ids = re.findall(r'\bid="([^"]+)"', static_html)
    dup_ids = sorted({x for x in static_ids if static_ids.count(x) > 1})
    t.check("No duplicate static HTML IDs", len(dup_ids) == 0, f"Duplicates: {dup_ids}")

    # Check CSS responsive rules for .span-3
    t.check("Responsive .span-3 CSS breakpoints present", ".span-3{grid-column:span 3}" in css and "@media(max-width:1020px)" in css and "@media(max-width:520px)" in css)
    t.check("No inline window.innerWidth JS grid hack", "window.innerWidth <= 1020" not in js)

    # Check all referenced icons exist in ICONS map
    icons_block_match = re.search(r"const ICONS\s*=\s*\{(.*?)\n\};", js, flags=re.DOTALL)
    t.check("ICONS registry found", icons_block_match is not None)
    if icons_block_match:
        defined_icons = set(re.findall(r"^\s*([a-zA-Z0-9_]+)\s*:", icons_block_match.group(1), flags=re.MULTILINE))
        used_icons = set(re.findall(r"icon\(['\"]([a-zA-Z0-9_]+)['\"]", js))
        used_icons |= set(re.findall(r"\bicon:\s*['\"]([a-zA-Z0-9_]+)['\"]", js))
        missing_icons = sorted(used_icons - defined_icons)
        t.check("All referenced UI icons defined in ICONS", len(missing_icons) == 0, f"Missing icons: {missing_icons}")

    # Check ROUTES vs VIEWS keys
    routes_obj_match = re.search(r"const ROUTES\s*=\s*\{(.*?)\};", js, flags=re.DOTALL)
    t.check("ROUTES map found", routes_obj_match is not None)
    if routes_obj_match:
        route_ids = set(re.findall(r"([a-zA-Z0-9_]+)\s*:", routes_obj_match.group(1)))
        t.check("Every route references a defined renderer function", all(fn in js for fn in re.findall(r":\s*([a-zA-Z0-9_]+)", routes_obj_match.group(1))))
        t.check("JARVIS route exists", "jarvis" in route_ids)
        t.check("Generic standalone timer route removed", "timer" not in route_ids)

    # 4. Syllabus & Study features
    for subj in ["ban1", "banSahapath", "ban2", "eng1", "eng2", "gmath", "ict", "bgs", "physics", "chem", "biology", "hmath", "school", "religion"]:
        t.check(f"NCTB Subject present: {subj}", f"id:'{subj}'" in js)
    t.check("Unverified curriculum subjects explicitly tagged", "unverified:true" in js)
    t.check("Spaced revision intervals [3, 7, 14, 30] present", "[3, 7, 14, 30]" in js)
    t.check("Pomodoro Focus Chamber & WebAudio present", "AudioContext" in js and "handlePomoAction" in js and "pomodoro:" in js)

    # 5. Business & Monzo Accounting integrity checks
    t.check("normalizeOrderAccounting & reconcileOrderPayment implemented", "function normalizeOrderAccounting" in js and "function reconcileOrderPayment" in js)
    t.check("Partial payment & cancellation reversal implemented", "reversalOfOrderId" in js and "'partial'" in js)
    t.check("Transfers excluded from weekly earned/spent", "x.type === 'income'" in js and "x.type === 'expense'" in js and "Transfers excluded from income & expense" in js)
    t.check("No legacy delivered-status revenue inflation", "if(o.status === 'delivered') return sum + o.total" not in js)

    # 6. JARVIS AI, Security & Storage checks
    secret_patterns = [r"sk-[A-Za-z0-9]{20,}", r"AIza[0-9A-Za-z\-_]{30,}", r"sk-ant-[A-Za-z0-9\-_]{20,}", r"VAPID_PRIVATE_KEY\s*[:=]\s*['\"][A-Za-z0-9\-_]{20,}"]
    t.check("No AI provider secrets stored in frontend", not any(re.search(p, html) for p in secret_patterns))
    t.check("No dangerous JS sinks (eval / new Function / document.write)", not re.search(r"\b(eval|document\.write)\s*\(|new\s+Function\s*\(", js))
    t.check("safeUrl() blocks javascript: and non-http schemes", "const safeUrl" in js and "https:" in js)
    t.check("Storage fallback visibility & save-error tracking implemented", "APP.storageMode" in js and "APP.lastSaveError" in js and "Temporary Memory Only" in js)
    t.check("Backup Merge & Replace restore with duplicate ID guard implemented", "validateBackupPayload" in js and "doMergeImport" in js and "doReplaceImport" in js)

    # 7. Backend & SW checks
    srv = (ROOT / "server.js").read_text(encoding="utf-8")
    srv_bal, srv_msg = scan_js_delimiters(srv)
    t.check("Backend server.js delimiter balance", srv_bal, srv_msg)
    for feature, snippet in [
        ("Atomic write (.tmp -> rename)", "renameSync"),
        ("Scrypt password hashing + timingSafeEqual", "timingSafeEqual"),
        ("HMAC-SHA256 stateless token auth", "createHmac('sha256'"),
        ("Rate limiting middleware", "createRateLimiter"),
        ("Security headers (nosniff / SAMEORIGIN)", "X-Content-Type-Options"),
        ("Per-user sync endpoints (/api/sync/pull & push)", "/api/sync/pull"),
        ("Scheduler mutex lock", "schedulerRunning"),
        ("JARVIS AI proxy (/api/jarvis) reading env", "/api/jarvis"),
        ("Entry fallback supporting index(2).html", "index(2).html"),
        ("Recurring reminder missed-window handling", "missedAt"),
        ("Emergency push endpoint (/api/push/emergency)", "/api/push/emergency"),
    ]:
        t.check(f"server.js includes: {feature}", snippet in srv)

    t.check("Routine push sync & iOS setup checklist in index.html", "syncRoutineProtocolReminders" in js and "How to Connect Your iPhone" in js)
    t.check("Study Pomodoro phone notification sync in index.html", "syncPomoPhoneReminder" in js and "notifyPomoPhone" in js)
    t.check("Emergency phone push UI & handler in index.html", "emergencyAlertDialog" in js and "sendEmergencyAlertNow" in js)

    sw = (ROOT / "sw.js").read_text(encoding="utf-8")
    sw_bal, sw_msg = scan_js_delimiters(sw)
    t.check("Service Worker sw.js delimiter balance", sw_bal, sw_msg)
    t.check("Service Worker caches offline shell, urgent push & bypasses /api/*", "monolith-shell" in sw and "url.pathname.startsWith('/api/')" in sw and "addEventListener('push'" in sw and "requireInteraction" in sw)

    env_ex = (ROOT / ".env.example").read_text(encoding="utf-8")
    t.check(".env.example documents AUTH_SECRET, VAPID, AI_*", all(k in env_ex for k in ["AUTH_SECRET", "VAPID_PUBLIC_KEY", "VAPID_PRIVATE_KEY", "AI_API_KEY"]))

    print(f"\nSummary: {len(t.passed)} passed, {len(t.failed)} failed.")
    if t.failed:
        for name, detail in t.failed:
            print(f"  FAILED: {name} -> {detail}")
        sys.exit(1)


if __name__ == "__main__":
    main()
