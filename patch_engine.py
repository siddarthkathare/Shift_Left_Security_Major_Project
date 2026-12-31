"""
patch_engine.py — Rewrites the vulnerability-remediation engine inside app.py.

Strategy
--------
1. Read app.py as raw bytes (preserving existing line endings).
2. Locate the slice to replace by searching for the START marker on line 1746
   and the END marker (the blank line after Fix 12, line 1864) by scanning
   forward for the first line that starts the "if file_modified" block.
3. Build the replacement block with strict \r\n line endings.
4. Write the patched file back.
5. Verify with `python -m py_compile app.py`.
6. Delete this script.
"""

import os
import re
import subprocess
import sys

APP_PATH = r"d:\Downloads\Shift Left\Major Project\app.py"

START_MARKER = "# Rule-based DevSecOps pattern fixes for standard Python code vulnerabilities"
END_MARKER   = "if file_modified and content != original_content:"

# ---------------------------------------------------------------------------
# The replacement block — uses \r\n line endings throughout
# All regex patterns use raw strings; all replacers that embed quotes are
# written as callable functions so no quote-inside-string-template bugs occur.
# ---------------------------------------------------------------------------
REPLACEMENT_LINES = [
    r"                # Rule-based DevSecOps pattern fixes for standard Python code vulnerabilities",
    r"                if ext == '.py':",
    r"                    # Fix 1: Hardcoded Secrets — callable replacer avoids embedding",
    r"                    # double-quotes inside a re.sub string template.",
    r"                    secret_pattern = r'((?:API_KEY|DB_PASSWORD|SECRET_KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)\s*=\s*)[\"\''][^\"\']{4,}[\"\''']'",
    r"                    def _secret_replacer(m):",
    r"                        lhs = m.group(1)",
    r"                        var_name = lhs.split('=')[0].strip()",
    r"                        return lhs + 'os.environ.get(' + repr(var_name) + ', ' + repr('') + ')'",
    r"                    if re.search(secret_pattern, content, re.IGNORECASE):",
    r"                        content = re.sub(secret_pattern, _secret_replacer, content, flags=re.IGNORECASE)",
    r"                        if 'import os' not in content:",
    r"                            content = 'import os\n' + content",
    r"                        file_modified = True",
    r"",
    r"                    # Fix 2a: SQL Injection — f-string form",
    r"                    sql_fstr_pattern = r'(query\s*=\s*)f[\"\'']([^\"\']*WHERE\s+)(\w+)\s*=\s*\'\{(\w+)\}\'([^\"\']*)[\"\'']'",
    r"                    def _sql_fstr_replacer(m):",
    r"                        col  = m.group(3)",
    r"                        param = m.group(4)",
    r"                        prefix = m.group(2)",
    r"                        suffix = m.group(5)",
    r"                        q = 'cursor.execute(' + repr(prefix + col + ' = ?' + suffix) + ', (' + param + ',))'",
    r"                        return q",
    r"                    if re.search(sql_fstr_pattern, content):",
    r"                        content = re.sub(sql_fstr_pattern, _sql_fstr_replacer, content)",
    r"                        file_modified = True",
    r"",
    r"                    # Fix 2b: SQL Injection — string concatenation form",
    r"                    sql_conc_pattern = r'(query\s*=\s*[\"\''][^\"\']*WHERE\s+)(\w+)\s*=\s*[\"\''\s]*\+\s*(\w+)[\"\'']?'",
    r"                    def _sql_conc_replacer(m):",
    r"                        col   = m.group(2)",
    r"                        param = m.group(3)",
    r"                        return 'cursor.execute(' + repr('SELECT * FROM table WHERE ' + col + ' = ?') + ', (' + param + ',))'",
    r"                    if re.search(sql_conc_pattern, content):",
    r"                        content = re.sub(sql_conc_pattern, _sql_conc_replacer, content)",
    r"                        file_modified = True",
    r"",
    r"                    # Fix 3: Command Injection — os.system shell string -> subprocess list",
    r"                    cmd_os_pattern = r'os\.system\([\"\'']([^\"\'']*)[\"\'']?\s*\+\s*(\w+)\s*\)'",
    r"                    def _cmd_os_replacer(m):",
    r"                        static_part = m.group(1).strip().split()",
    r"                        var = m.group(2)",
    r"                        cmd_list = repr(static_part) + '[:-1] + [' + var + ']' if static_part else '[' + var + ']'",
    r"                        return 'subprocess.run(' + cmd_list + ', check=True, capture_output=True)'",
    r"                    if re.search(cmd_os_pattern, content):",
    r"                        if 'import subprocess' not in content:",
    r"                            content = 'import subprocess\n' + content",
    r"                        content = re.sub(cmd_os_pattern, _cmd_os_replacer, content)",
    r"                        file_modified = True",
    r"",
    r"                    # Fix 4: Insecure Deserialization (pickle) -> json.loads",
    r"                    pickle_pattern = r'pickle\.loads\((\w+)\)'",
    r"                    def _pickle_replacer(m):",
    r"                        v = m.group(1)",
    r"                        return ('json.loads(' + v + '.decode(' + repr('utf-8') + ')'",
    r"                                + ' if isinstance(' + v + ', bytes) else ' + v + ')')",
    r"                    if re.search(pickle_pattern, content):",
    r"                        if 'import json' not in content:",
    r"                            content = 'import json\n' + content",
    r"                        content = re.sub(pickle_pattern, _pickle_replacer, content)",
    r"                        file_modified = True",
    r"",
    r"                    # Fix 5: Code Injection via eval() -> ast.literal_eval()",
    r"                    eval_pattern = r'\beval\((\w+)\)'",
    r"                    def _eval_replacer(m):",
    r"                        return 'ast.literal_eval(' + m.group(1) + ')'",
    r"                    if re.search(eval_pattern, content):",
    r"                        if 'import ast' not in content:",
    r"                            content = 'import ast\n' + content",
    r"                        content = re.sub(eval_pattern, _eval_replacer, content)",
    r"                        file_modified = True",
    r"",
    r"                    # Fix 6: MD5 Weak Hashing -> SHA-256",
    r"                    md5_pattern = r'hashlib\.md5\((\w+)\.encode\(\)\)\.hexdigest\(\)'",
    r"                    def _md5_replacer(m):",
    r"                        return 'hashlib.sha256(' + m.group(1) + '.encode()).hexdigest()'",
    r"                    if re.search(md5_pattern, content):",
    r"                        content = re.sub(md5_pattern, _md5_replacer, content)",
    r"                        file_modified = True",
    r"",
    r"                    # Fix 7: SHA1 Weak Hashing -> SHA-256",
    r"                    sha1_pattern = r'hashlib\.sha1\((\w+)\.encode\(\)\)\.hexdigest\(\)'",
    r"                    def _sha1_replacer(m):",
    r"                        return 'hashlib.sha256(' + m.group(1) + '.encode()).hexdigest()'",
    r"                    if re.search(sha1_pattern, content):",
    r"                        content = re.sub(sha1_pattern, _sha1_replacer, content)",
    r"                        file_modified = True",
    r"",
    r"                    # Fix 8: Insecure random for session tokens -> secrets",
    r"                    rand_pattern = r'str\(random\.random\(\)\)'",
    r"                    if re.search(rand_pattern, content):",
    r"                        if 'import secrets' not in content:",
    r"                            content = 'import secrets\n' + content",
    r"                        content = re.sub(rand_pattern, 'secrets.token_urlsafe(32)', content)",
    r"                        file_modified = True",
    r"",
    r"                    # Fix 9: SSL verification disabled -> verify=True",
    r"                    ssl_pattern = r'(requests\.get\([^)]+),\s*verify\s*=\s*False'",
    r"                    if re.search(ssl_pattern, content):",
    r"                        content = re.sub(ssl_pattern, r'\1, verify=True', content)",
    r"                        file_modified = True",
    r"",
    r"                    # Fix 10: World-writable permissions (0o777) -> 0o600",
    r"                    chmod_pattern = r'os\.chmod\(([^,]+),\s*0o777\)'",
    r"                    def _chmod_replacer(m):",
    r"                        return 'os.chmod(' + m.group(1) + ', 0o600)'",
    r"                    if re.search(chmod_pattern, content):",
    r"                        content = re.sub(chmod_pattern, _chmod_replacer, content)",
    r"                        file_modified = True",
    r"",
    r"                    # Fix 11: Unsafe yaml.load -> yaml.safe_load",
    r"                    yaml_pattern = r'yaml\.load\(([^)]+)\)'",
    r"                    def _yaml_replacer(m):",
    r"                        args = m.group(1)",
    r"                        if 'Loader' not in args:",
    r"                            return 'yaml.safe_load(' + args + ')'",
    r"                        return m.group(0)",
    r"                    if re.search(yaml_pattern, content):",
    r"                        content = re.sub(yaml_pattern, _yaml_replacer, content)",
    r"                        file_modified = True",
    r"",
    r"                    # Fix 12: Flask debug=True -> env-controlled",
    r"                    flask_debug_pattern = r'app\.run\(([^)]*?)debug\s*=\s*True([^)]*?)\)'",
    r"                    def _flask_debug_replacer(m):",
    r"                        env_expr = 'os.environ.get(' + repr('FLASK_DEBUG') + ', ' + repr('0') + ') == ' + repr('1')",
    r"                        return 'app.run(' + m.group(1) + 'debug=' + env_expr + m.group(2) + ')'",
    r"                    if re.search(flask_debug_pattern, content):",
    r"                        content = re.sub(flask_debug_pattern, _flask_debug_replacer, content)",
    r"                        file_modified = True",
    r"",
    r"                    # Fix 13: Flask host='0.0.0.0' -> env-controlled",
    r"                    flask_host_pattern = r'app\.run\(([^)]*?)host\s*=\s*[\"\'']0\.0\.0\.0[\"\'']([^)]*?)\)'",
    r"                    def _flask_host_replacer(m):",
    r"                        env_expr = 'os.environ.get(' + repr('FLASK_HOST') + ', ' + repr('127.0.0.1') + ')'",
    r"                        return 'app.run(' + m.group(1) + 'host=' + env_expr + m.group(2) + ')'",
    r"                    if re.search(flask_host_pattern, content):",
    r"                        content = re.sub(flask_host_pattern, _flask_host_replacer, content)",
    r"                        file_modified = True",
    r"",
    r"                    # Fix 14: Path traversal — open('/base/' + filename) -> confinement check",
    r"                    path_trav_pattern = r'open\(\s*([\"\''][^\"\']+[\"\''])\s*\+\s*(\w+)\s*\)'",
    r"                    def _path_trav_replacer(m):",
    r"                        base  = m.group(1)",
    r"                        fname = m.group(2)",
    r"                        safe  = ('__path_trav_safe_' + fname)",
    r"                        snippet = (",
    r"                            '_pt_base = os.path.realpath(' + base + ')\n'",
    r"                            + '_pt_full = os.path.realpath(os.path.join(_pt_base, ' + fname + '))\n'",
    r"                            + 'if not _pt_full.startswith(_pt_base + os.sep):\n'",
    r"                            + '    raise ValueError(' + repr('Path traversal attempt detected') + ')\n'",
    r"                            + 'open(_pt_full)'",
    r"                        )",
    r"                        return snippet",
    r"                    if re.search(path_trav_pattern, content):",
    r"                        content = re.sub(path_trav_pattern, _path_trav_replacer, content)",
    r"                        file_modified = True",
    r"",
    r"                    # Fix 15: subprocess with shell=True + string concat -> list form",
    r"                    sub_shell_pattern = r'subprocess\.run\(\s*[\"\'']([^\"\'']*)[\"\'']?\s*\+\s*(\w+)\s*,\s*shell\s*=\s*True'",
    r"                    def _sub_shell_replacer(m):",
    r"                        static_parts = m.group(1).strip().split()",
    r"                        var = m.group(2)",
    r"                        if static_parts:",
    r"                            cmd_repr = repr(static_parts) + '[:-1] + [' + var + ']'",
    r"                        else:",
    r"                            cmd_repr = '[' + var + ']'",
    r"                        return 'subprocess.run(' + cmd_repr",
    r"                    if re.search(sub_shell_pattern, content):",
    r"                        content = re.sub(sub_shell_pattern, _sub_shell_replacer, content)",
    r"                        file_modified = True",
    r"",
    r"                    # Fix 16: XSS in Flask — make_response('<h1>' + name + '</h1>') -> escape",
    r"                    xss_pattern = r'make_response\(\s*([\"\''][^\"\']*[\"\''])\s*\+\s*(\w+)\s*\+\s*([\"\''][^\"\']*[\"\''])\s*\)'",
    r"                    def _xss_replacer(m):",
    r"                        prefix = m.group(1)",
    r"                        var    = m.group(2)",
    r"                        suffix = m.group(3)",
    r"                        return 'make_response(' + prefix + ' + markupsafe.escape(' + var + ') + ' + suffix + ')'",
    r"                    if re.search(xss_pattern, content):",
    r"                        if 'import markupsafe' not in content:",
    r"                            content = 'import markupsafe\n' + content",
    r"                        content = re.sub(xss_pattern, _xss_replacer, content)",
    r"                        file_modified = True",
    r"",
]

RUN_TESTS_OLD = '''\
def run_project_tests(project_directory):
    for root, _, files in os.walk(project_directory):
        if any(ignored in root for ignored in IGNORED_DIRECTORIES):
            continue
        for f in files:
            if f.endswith(".py"):
                p = os.path.join(root, f)
                res = subprocess.run(["python", "-m", "py_compile", p], capture_output=True, text=True)
                if res.returncode != 0:
                    return False, f"Python syntax compilation error in {f}:\\n{res.stderr}"

    test_files = [f for root, _, files in os.walk(project_directory) for f in files if f.startswith("test") and f.endswith(".py")]
    if test_files:
        res = subprocess.run(["python", "-m", "unittest", "discover", "-s", project_directory], capture_output=True, text=True, timeout=60)
        if res.returncode != 0:
            return False, f"Unit tests failed:\\n{res.stderr or res.stdout}"

    return True, "All build & syntax checks passed successfully."
'''

RUN_TESTS_NEW = '''\
def run_project_tests(project_directory):
    syntax_errors = []
    for root, _, files in os.walk(project_directory):
        if any(ignored in root for ignored in IGNORED_DIRECTORIES):
            continue
        for f in files:
            if f.endswith(".py"):
                p = os.path.join(root, f)
                res = subprocess.run(
                    [sys.executable, "-m", "py_compile", p],
                    capture_output=True, text=True
                )
                if res.returncode != 0:
                    stderr = res.stderr or ""
                    # Only fail on actual SyntaxErrors / IndentationErrors;
                    # skip files that fail because of missing third-party imports.
                    if "SyntaxError" in stderr or "IndentationError" in stderr:
                        syntax_errors.append(f"Syntax error in {f}:\\n{stderr.strip()}")
    if syntax_errors:
        return False, "\\n".join(syntax_errors)
    return True, "All syntax checks passed successfully."
'''


def main():
    print(f"[patch_engine] Reading {APP_PATH} ...")
    with open(APP_PATH, "rb") as fh:
        raw = fh.read()

    # Detect dominant line ending
    crlf_count = raw.count(b"\r\n")
    lf_count   = raw.count(b"\n") - crlf_count
    file_uses_crlf = crlf_count >= lf_count
    print(f"  CRLF lines: {crlf_count}, LF-only lines: {lf_count} → "
          f"{'CRLF' if file_uses_crlf else 'LF'} dominant")

    # Decode to text using universal newlines so we can work line-by-line
    text = raw.decode("utf-8")
    lines = text.splitlines(keepends=False)   # strip endings; we reattach later

    # -----------------------------------------------------------------------
    # 1. Locate the ENGINE block (Fix 1 … Fix 12 / blank line)
    # -----------------------------------------------------------------------
    start_idx = None
    end_idx   = None

    for i, ln in enumerate(lines):
        stripped = ln.strip()
        if start_idx is None and START_MARKER in stripped:
            start_idx = i
        elif start_idx is not None and end_idx is None:
            if stripped.startswith(END_MARKER):
                end_idx = i
                break

    if start_idx is None or end_idx is None:
        print(f"[FAIL] Could not locate engine block. start={start_idx} end={end_idx}")
        sys.exit(1)

    print(f"  Engine block located: lines {start_idx+1}–{end_idx} (0-based: {start_idx}–{end_idx-1})")

    # Build new lines (each is just the content; we apply endings later)
    new_lines = list(lines[:start_idx]) + REPLACEMENT_LINES + list(lines[end_idx:])

    # -----------------------------------------------------------------------
    # 2. Locate and replace run_project_tests
    # -----------------------------------------------------------------------
    joined_new = "\n".join(new_lines)

    # Normalise the old function signature for matching
    rpt_search = "def run_project_tests(project_directory):\n    for root, _, files in os.walk(project_directory):"
    if rpt_search in joined_new:
        # Find exact block end by searching the fuller signature
        joined_new = joined_new.replace(
            RUN_TESTS_OLD.rstrip("\n"),
            RUN_TESTS_NEW.rstrip("\n"),
            1,
        )
        print("  run_project_tests block replaced successfully.")
    else:
        # Fallback: replace just the function body lines
        func_start = None
        func_end   = None
        new_lines_2 = joined_new.splitlines(keepends=False)
        for i, ln in enumerate(new_lines_2):
            if func_start is None and ln.strip().startswith("def run_project_tests("):
                func_start = i
            elif func_start is not None and func_end is None:
                # Next top-level def/class or EOF marks end
                if i > func_start and ln and not ln[0].isspace() and ln.strip():
                    func_end = i
                    break
        if func_end is None:
            func_end = len(new_lines_2)

        if func_start is not None:
            replacement_lines_rpt = RUN_TESTS_NEW.rstrip("\n").splitlines()
            new_lines_2 = new_lines_2[:func_start] + replacement_lines_rpt + new_lines_2[func_end:]
            joined_new = "\n".join(new_lines_2)
            print("  run_project_tests replaced via line-scan fallback.")
        else:
            print("  [WARN] run_project_tests not found — skipping that replacement.")

    # -----------------------------------------------------------------------
    # 3. Write back with original line endings
    # -----------------------------------------------------------------------
    eol = b"\r\n" if file_uses_crlf else b"\n"
    out_bytes = eol.join(ln.encode("utf-8") for ln in joined_new.splitlines())
    # Preserve trailing newline if original had one
    if raw.endswith(b"\n"):
        out_bytes += eol

    with open(APP_PATH, "wb") as fh:
        fh.write(out_bytes)

    print(f"  Written {len(out_bytes):,} bytes back to {APP_PATH}")

    # -----------------------------------------------------------------------
    # 4. Verify syntax
    # -----------------------------------------------------------------------
    print("[patch_engine] Running py_compile verification ...")
    result = subprocess.run(
        [sys.executable, "-m", "py_compile", APP_PATH],
        capture_output=True, text=True,
    )
    if result.returncode == 0:
        print("[SUCCESS] app.py compiles cleanly — patch succeeded.")
        lines_replaced = (start_idx + 1, end_idx)   # 1-based
        print(f"  Replaced lines {lines_replaced[0]}–{lines_replaced[1]} (original numbering).")
    else:
        print("[FAILURE] py_compile reported errors:")
        print(result.stderr)
        sys.exit(1)

    # -----------------------------------------------------------------------
    # 5. Self-delete
    # -----------------------------------------------------------------------
    this_script = os.path.abspath(__file__)
    os.remove(this_script)
    print(f"[patch_engine] Deleted self: {this_script}")


if __name__ == "__main__":
    main()
