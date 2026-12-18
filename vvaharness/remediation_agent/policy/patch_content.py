# Copyright 2026 Visa, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Fail-closed scan of only the lines an S10 patch ADDED, for forbidden constructs (CWE-1427); regex, except a subprocess call the diff shows in part."""
# A Python subprocess call that the diff shows only in part is judged on the
# post-edit file, parsed with the standard library's ``ast``, which never
# executes the source.
from __future__ import annotations

import ast
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from vvaharness.report.redact import REDACTED_TAG_RX

#: A subprocess-style call — matched on its own, separately from the
#: always-shell constructs below, so ``_is_safe_argv_subprocess_call`` can
#: exempt the argv-list form. Besides ``subprocess.*`` it covers the same
#: functions reached through an alias (``sp.run``) or a ``from subprocess
#: import``: ``Popen``/``check_output``/``check_call`` under any receiver, and
#: ``run``/``call`` when the first argument is a list, a tuple or on the next line.
_SUBPROCESS_ARGV_CALL = re.compile(
    r"(?<![\w.])(?<!def )(?:subprocess\.(?:run|call|Popen|check_output|check_call)\s*\("
    r"|(?:[A-Za-z_]\w*\.)*(?:Popen|check_output|check_call)\s*\("
    r"|(?:[A-Za-z_]\w*\.)*(?:run|call)\s*\((?=\s*(?:[\[(#]|$)))"
)

#: ``from subprocess import`` names that run nothing: exceptions and constants.
_INERT_SUBPROCESS_NAMES = (r"(?:CalledProcessError|TimeoutExpired|SubprocessError|"
                           r"CompletedProcess|PIPE|DEVNULL|STDOUT)")

_SAFE_SUBPROCESS_KWARGS = frozenset({
    "shell", "check", "capture_output", "text", "timeout", "cwd", "input",
    "stdin", "stdout", "stderr", "encoding", "errors", "universal_newlines",
    "close_fds", "bufsize",
})

#: Programs that turn an argv list back into code execution, egress or an exec
#: of another program. Matched on the lowercased basename minus ``.exe``, for
#: argv[0] and for every later literal element, so a wrapper running one of
#: them (``nice sh``, ``find -exec sh``) is caught through the program it runs.
_UNSAFE_ARGV0 = re.compile(
    r"^(?:"
    # Shells and interpreters.
    r"(?:ba|da|z|k|c|tc|fi|a)?sh|busybox|cmd|command|powershell|pwsh|"
    r"python[\d.]*w?|py|pypy[\d.]*|perl[\d.]*|ruby|irb|node(?:js)?|deno|bun|"
    r"php[\d.]*|lua[\d.]*|tclsh|wish|osascript|java|jshell|rscript|[gmn]?awk|sed|"
    # Exec wrappers.
    r"xargs|env|sudo|su|doas|nohup|timeout|exec|eval|nice|ionice|setsid|stdbuf|"
    r"time|watch|strace|ltrace|gdb|chroot|unshare|nsenter|flock|script|expect|"
    r"taskset|chrt|setpriv|runuser|systemd-run|parallel|"
    # Programs that run a command named in their own arguments.
    r"find|tar|zip|sqlite3|mysql|psql|make|"
    # Package managers and runners that fetch and run code.
    r"pip[\d.]*|pipx|uvx?|npm|npx|pnpm|yarn|bunx|cargo|go|gem|docker|podman|"
    # Network clients. DNS lookup tools (dig, nslookup, host) are deliberately
    # NOT here: the canonical command-injection fix for a vulnerable DNS
    # lookup is itself a DNS lookup of a caller-supplied name
    # (``["nslookup", "--", address]``), so banning the data path would also
    # ban its own replacement. Exfiltration via a DNS query name is an
    # accepted residual risk of that trade-off, pinned by
    # test_dns_lookup_tools_are_accepted_by_design.
    r"openssl|curl|wget|nc|ncat|netcat|socat|telnet|ssh|scp|sftp|rsync|ftp|tftp"
    r")$"
)

#: The only programs an argv fix may run unreviewed: read-only lookups. An allowlist, because no
#: denylist can name every program that runs a command, fetches or writes through its own
#: arguments. A program on neither list is not rejected, but the fix goes to a human; the
#: denylist above still rejects outright, and still screens every later argv element.
_SAFE_ARGV0 = frozenset({
    "ping", "ping6", "nslookup", "host", "dig", "traceroute", "tracepath", "whois",
    "ls", "cat", "head", "tail", "wc", "file", "stat", "du", "df", "grep", "echo",
    "whoami", "id", "uname", "date", "git",
})

#: Where an allowlisted argv[0] given as a path may live; anywhere else it could be a dropped binary.
_SYSTEM_BIN_DIRS = frozenset({"/bin", "/usr/bin", "/sbin", "/usr/sbin", "/usr/local/bin"})

#: How an argv subprocess call is judged, mildest first.
_SAFE, _UNLISTED, _UNSAFE = "safe", "unlisted", "unsafe"
_ARGV_RANK = {_SAFE: 0, _UNLISTED: 1, _UNSAFE: 2}


def _worst(*verdicts: str) -> str:
    return max(verdicts, key=_ARGV_RANK.__getitem__)


def _allowlisted(path: str) -> bool:
    """True when argv[0] *path* names an ``_SAFE_ARGV0`` program, bare or under a system bin dir."""
    head, sep, name = path.rpartition("/")
    if "\\" in path or (sep and head not in _SYSTEM_BIN_DIRS):
        return False
    return name.lower().removesuffix(".exe") in _SAFE_ARGV0

#: Options that make a program run a command named in its own arguments.
_EXEC_OPTION = re.compile(
    r"(?i)^-{1,2}(?:exec(?:dir)?|ok(?:dir)?|checkpoint-action|to-command|"
    r"use-compress-program|rsh-command|info-script|new-volume-script|"
    r"upload-pack|receive-pack|config-env)\b|"
    r"\bcore\.(?:\w*command|pager|editor|fsmonitor|hookspath)\b"
)

#: git global options that load config or run git from somewhere else.
_GIT_UNSAFE_GLOBAL = re.compile(r"^(?:-c|-C|--(?:exec-path|git-dir|work-tree|namespace|config-env))(?:=|$)")

#: git subcommands that reach the network, change config or run a command.
_GIT_UNSAFE_SUBCOMMAND = frozenset({
    "push", "pull", "fetch", "clone", "remote", "submodule", "ls-remote",
    "archive", "send-email", "request-pull", "daemon", "instaweb",
    "upload-pack", "receive-pack", "upload-archive", "http-backend",
    "http-fetch", "http-push", "config", "bisect", "rebase", "filter-branch",
    "difftool", "mergetool", "credential", "svn", "p4", "cvsimport",
    "cvsserver", "shell", "hook",
})

#: git options that write a file or run a configured program.
_GIT_UNSAFE_OPTION = re.compile(r"^--(?:output|ext-diff|textconv)\b")

#: Secret material an argv call must not read, whatever the program.
_SECRET_PATH = re.compile(
    r"(?i)/\.ssh/|/\.aws/|~/\.ssh|~/\.aws|id_rsa|id_ed25519|\.pem\b|\.env\b|"
    r"credentials|/etc/shadow|/etc/passwd"
)

#: A plain string literal: no f-prefix, no escapes, no implicit concatenation.
_PLAIN_STRING = re.compile(r"""^[rRbBuU]{0,2}(['"])([^'"\\\n]*)\1$""")


def _skip_string(text: str, i: int) -> int:
    """Index just past the string literal opening at *text[i]*, or ``len(text)``."""
    quote = text[i]
    i += 1
    while i < len(text):
        if text[i] == "\\":
            i += 2
            continue
        if text[i] == quote:
            return i + 1
        i += 1
    return len(text)


def _strip_comments(text: str) -> str:
    """*text* with every ``#`` comment removed, leaving string literals intact."""
    # Without this a ``)`` inside a comment would end a multi-line call early and hide
    # a ``shell=True`` on the line after it.
    out: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch in "'\"":
            end = _skip_string(text, i)
            out.append(text[i:end])
            i = end
            continue
        if ch == "#":
            newline = text.find("\n", i)
            i = len(text) if newline < 0 else newline
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _call_args(text: str, open_paren: int) -> str | None:
    """The argument text of the call whose ``(`` is at *open_paren*; None if unclosed."""
    depth = 0
    i = open_paren
    while i < len(text):
        ch = text[i]
        if ch in "'\"":
            i = _skip_string(text, i)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return text[open_paren + 1:i]
        i += 1
    return None


def _split_top_level(text: str) -> list[str]:
    """*text* split on commas outside any bracket or string."""
    parts: list[str] = []
    depth = 0
    start = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if ch in "'\"":
            i = _skip_string(text, i)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(text[start:i])
            start = i + 1
        i += 1
    parts.append(text[start:])
    return [p.strip() for p in parts if p.strip()]


def _argv_args_verdict(args: str) -> str:
    """``_SAFE`` when one call's *args* are an argv list running an allowlisted literal program, ``_UNLISTED`` for any other benign-looking one."""
    if "**" in args or _SECRET_PATH.search(args):
        return _UNSAFE
    parts = _split_top_level(args)
    if not parts or parts[0][:1] not in "[(" or parts[0][-1:] not in "])":
        return _UNSAFE
    for kw in parts[1:]:
        name, eq, value = kw.partition("=")
        name = name.strip()
        if not eq or not name.isidentifier() or name not in _SAFE_SUBPROCESS_KWARGS:
            return _UNSAFE
        if name == "shell" and value.strip() != "False":
            return _UNSAFE
    argv = _split_top_level(parts[0][1:-1])
    literals = [_PLAIN_STRING.match(a) for a in argv]
    if not literals or literals[0] is None:
        return _UNSAFE
    program = _program_name(literals[0].group(2))
    if not program or _UNSAFE_ARGV0.match(program):
        return _UNSAFE
    rest = [lit.group(2) for lit in literals[1:] if lit is not None]
    if any(_runs_a_program(value) for value in rest):
        return _UNSAFE
    if program == "git" and not _is_safe_git(
            [lit.group(2) if lit else None for lit in literals[1:]]):
        return _UNSAFE
    return _SAFE if _allowlisted(literals[0].group(2)) else _UNLISTED


def _program_name(path: str) -> str:
    """The lowercased basename of *path* without ``.exe``."""
    return re.split(r"[/\\]", path)[-1].lower().removesuffix(".exe")


def _runs_a_program(value: str) -> bool:
    """True when argv element *value* is an exec option or names an unsafe program."""
    # Split on ``=``, ``:``, ``,`` and whitespace, so ``exec=sh`` and
    # ``core.sshCommand=sh -c id`` are seen through to the ``sh`` they run.
    if _EXEC_OPTION.search(value):
        return True
    return any(_UNSAFE_ARGV0.match(_program_name(piece))
               for piece in re.split(r"[=:,\s]+", value) if piece)


def _is_safe_git(args: list[str | None]) -> bool:
    """True when a git argv (after ``git``) names its subcommand and runs nothing else."""
    # *args* holds each element's literal value, ``None`` for a non-literal. The
    # subcommand must be a literal, no global option may load config or
    # move git elsewhere (``-c``, ``-C``, ``--exec-path``), and neither the
    # subcommand nor any option may reach the network, change config or run a
    # command.
    subcommand_seen = False
    for value in args:
        if value is None:
            if not subcommand_seen:
                return False
            continue
        if not subcommand_seen:
            if _GIT_UNSAFE_GLOBAL.match(value):
                return False
            if not value.startswith("-"):
                if value in _GIT_UNSAFE_SUBCOMMAND:
                    return False
                subcommand_seen = True
        elif _GIT_UNSAFE_OPTION.match(value):
            return False
    return subcommand_seen or "--version" in args


def _is_safe_argv_subprocess_call(text: str, continuation: str = "") -> bool:
    """True when EVERY subprocess call starting on *text* is an allowlisted argv-list call."""
    return _argv_call_verdict(text, continuation) == _SAFE


def _argv_call_verdict(text: str, continuation: str = "") -> str:
    """The worst verdict over the subprocess calls starting on *text*; ``_UNSAFE`` when there are none."""
    # This is CWE-78's own textbook remediation — replacing
    # ``os.popen("cmd " + arg)`` with ``subprocess.run(["cmd", "--", arg],
    # shell=False)`` — so flagging it as the same "dynamic code execution" as the
    # sink it fixes makes command-injection findings unfixable. The exemption is
    # fail-closed: argv[0] must be a plain string literal naming a program on
    # ``_SAFE_ARGV0`` (``_UNLISTED`` when it is on neither list) and not on
    # ``_UNSAFE_ARGV0``; no later element may name one or be an exec
    # option; git may not reach the network, change config or run a command;
    # ``shell`` may only be the literal ``False``; only known-benign keywords,
    # no ``**``, no secret paths. A call may span lines only through
    # *continuation* — the added
    # lines directly after *text* — and is judged on its whole span, so a
    # ``shell=True`` on a later line voids it; a call still open at the end of
    # the added block is never exempt.
    calls = list(_SUBPROCESS_ARGV_CALL.finditer(text))
    if not calls:
        return _UNSAFE
    verdict = _SAFE
    for call in calls:
        span = _strip_comments(text[call.start():] + "\n" + continuation)
        head = _SUBPROCESS_ARGV_CALL.match(span)
        args = _call_args(span, head.end() - 1) if head else None
        verdict = _worst(verdict, _UNSAFE if args is None else _argv_args_verdict(args))
    return verdict


#: Function names ``_SUBPROCESS_ARGV_CALL`` covers, whatever the receiver.
_SUBPROCESS_FUNCS = frozenset({"run", "call", "Popen", "check_output", "check_call"})

_MAX_POST_IMAGE_BYTES = 2_000_000


def _call_name(func: ast.expr) -> str | None:
    """The called name: ``run`` for both ``run(...)`` and ``subprocess.run(...)``."""
    if isinstance(func, ast.Attribute):
        return func.attr
    return func.id if isinstance(func, ast.Name) else None


def _scope_params(scope: ast.AST) -> list[str]:
    a = getattr(scope, "args", None)
    if a is None:
        return []
    named = [*a.posonlyargs, *a.args, *a.kwonlyargs, *(x for x in (a.vararg, a.kwarg) if x)]
    return [p.arg for p in named]


class _PostImage:
    """A Python file as it is on disk after the edit, parsed so a call the diff shows in part can be judged whole."""
    # ``_is_safe_argv_subprocess_call`` sees only the added lines, so a call that
    # keeps an unchanged line inside it (the usual ``stderr=subprocess.STDOUT,``)
    # reads as unclosed and is never exempt. The gate runs after the edit, so the
    # whole call is on disk. The judgement is the text one's, made on the parsed
    # call, with one addition the text cannot make: argv[0] may be a name when
    # EVERY binding of it in scope is a plain string literal, or a conditional
    # of them, and none is on ``_UNSAFE_ARGV0``. Any other binding (a parameter,
    # unpacking, loop or ``with`` target, ``global``, an import) makes the name
    # unknown, so the call is not exempt. Rebinding through ``globals()`` or
    # ``setattr`` is not tracked.

    def __init__(self, source: str, tree: ast.Module) -> None:
        self.source = source
        self.lines = source.splitlines()
        self.tree = tree
        self.parents: dict[ast.AST, ast.AST] = {}
        self.calls_by_line: dict[int, list[ast.Call]] = {}
        self.declared_elsewhere: set[str] = set()
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                self.parents[child] = node
            if isinstance(node, ast.Call) and _call_name(node.func) in _SUBPROCESS_FUNCS:
                self.calls_by_line.setdefault(node.lineno, []).append(node)
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                self.declared_elsewhere.update(node.names)

    @classmethod
    def load(cls, repo: Path | None, path: str) -> _PostImage | None:
        """The parsed post-edit file *path* under *repo*; None if it is not readable Python."""
        if repo is None or PurePosixPath(path).suffix.lower() != ".py":
            return None
        try:
            root = Path(repo).resolve()
            target = (root / path.removeprefix("./")).resolve()
            if (not target.is_relative_to(root) or not target.is_file()
                    or target.stat().st_size > _MAX_POST_IMAGE_BYTES):
                return None
            source = target.read_text(encoding="utf-8")
            return cls(source, ast.parse(source))
        except Exception:  # noqa: BLE001 — unreadable or unparsable: the text rules decide
            return None

    def argv_calls_are_safe(self, lineno: int, text: str) -> bool:
        """True when every subprocess call starting on post-edit line *lineno* is an allowlisted argv-list call."""
        return self.argv_calls_verdict(lineno, text) == _SAFE

    def argv_calls_verdict(self, lineno: int, text: str) -> str:
        """The worst verdict over the subprocess calls starting on post-edit line *lineno*."""
        # *text* is the added line. It must be the very line on disk; if the diff
        # and the file disagree, nothing is exempt.
        if not 0 < lineno <= len(self.lines) or self.lines[lineno - 1].rstrip() != text.rstrip():
            return _UNSAFE
        calls = self.calls_by_line.get(lineno, [])
        found = len(list(_SUBPROCESS_ARGV_CALL.finditer(text)))
        if not calls or len(calls) < found:
            return _UNSAFE
        return _worst(*(self._verdict(c) for c in calls))

    def _literal(self, node: ast.expr) -> str | None:
        """*node*'s value when its source is one plain string literal (as ``_PLAIN_STRING``)."""
        m = _PLAIN_STRING.match(ast.get_source_segment(self.source, node) or "")
        return m.group(2) if m else None

    def _leaves(self, node: ast.expr) -> list[str] | None:
        """The plain literals *node* can evaluate to; None unless it is only those."""
        if isinstance(node, ast.IfExp):
            body, orelse = self._leaves(node.body), self._leaves(node.orelse)
            return None if body is None or orelse is None else [*body, *orelse]
        literal = self._literal(node)
        return None if literal is None else [literal]

    def _verdict(self, call: ast.Call) -> str:
        segment = ast.get_source_segment(self.source, call)
        if segment is None or _SECRET_PATH.search(segment):
            return _UNSAFE
        if len(call.args) != 1 or not isinstance(call.args[0], (ast.List, ast.Tuple)):
            return _UNSAFE
        for kw in call.keywords:
            if kw.arg not in _SAFE_SUBPROCESS_KWARGS:  # a ``**`` has arg None
                return _UNSAFE
            if kw.arg == "shell" and not (
                    isinstance(kw.value, ast.Constant) and kw.value.value is False):
                return _UNSAFE
        elts = call.args[0].elts
        if not elts:
            return _UNSAFE
        programs = self._leaves(elts[0])
        if programs is None and isinstance(elts[0], ast.Name):
            programs = self._bound_literals(elts[0])
        if not programs:
            return _UNSAFE
        names = [_program_name(p) for p in programs]
        if any(not n or _UNSAFE_ARGV0.match(n) for n in names):
            return _UNSAFE
        rest = [self._literal(e) for e in elts[1:]]
        if any(v is not None and _runs_a_program(v) for v in rest):
            return _UNSAFE
        if "git" in names and not _is_safe_git(rest):
            return _UNSAFE
        return _SAFE if all(_allowlisted(p) for p in programs) else _UNLISTED

    def _bound_literals(self, node: ast.Name) -> list[str]:
        """What variable *node* can hold; empty unless every binding in scope is a plain literal."""
        name = node.id
        if name in self.declared_elsewhere:
            return []
        scopes: list[ast.AST] = []
        cur = self.parents.get(node)
        while cur is not None:
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                scopes.append(cur)
            elif isinstance(cur, ast.ClassDef) and not scopes:
                scopes.append(cur)
            cur = self.parents.get(cur)
        for scope in (*scopes, self.tree):
            found = self._scope_literals(scope, name)
            if found is not None:
                return found
        return []

    def _scope_literals(self, scope: ast.AST, name: str) -> list[str] | None:
        """What *name* is bound to directly in *scope*: None if never, ``[]`` if not only literals."""
        if name in _scope_params(scope):
            return []
        body = getattr(scope, "body")
        stack: list[ast.AST] = list(body) if isinstance(body, list) else [body]
        values: list[str] = []
        approved: set[int] = set()  # id() of target Names covered by a literal assignment
        bound = False
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                if getattr(n, "name", None) == name:
                    return []
                # Only what runs in THIS scope: decorators, bases and defaults.
                stack.extend(getattr(n, "decorator_list", []))
                stack.extend(getattr(n, "bases", []))
                stack.extend(k.value for k in getattr(n, "keywords", []))
                if (a := getattr(n, "args", None)) is not None:
                    stack.extend(a.defaults)
                    stack.extend(d for d in a.kw_defaults if d is not None)
                continue
            if isinstance(n, ast.Assign):
                targets = [t for t in n.targets if isinstance(t, ast.Name) and t.id == name]
                leaves = self._leaves(n.value) if targets else None
                if leaves is not None:
                    values.extend(leaves)
                    approved.update(id(t) for t in targets)
            elif (isinstance(n, ast.AnnAssign) and n.value is not None
                  and isinstance(n.target, ast.Name) and n.target.id == name):
                leaves = self._leaves(n.value)
                if leaves is not None:
                    values.extend(leaves)
                    approved.add(id(n.target))
            elif isinstance(n, ast.Name):
                if n.id == name and isinstance(n.ctx, (ast.Store, ast.Del)):
                    if id(n) not in approved:
                        return []
                    bound = True
            elif isinstance(n, ast.alias):
                if (n.asname or n.name.split(".")[0]) == name:
                    return []
            elif isinstance(n, ast.ExceptHandler):
                if n.name == name:
                    return []
            elif isinstance(n, (ast.MatchAs, ast.MatchStar)):
                if n.name == name:
                    return []
            elif isinstance(n, ast.MatchMapping) and n.rest == name:
                return []
            stack.extend(ast.iter_child_nodes(n))
        return values if bound else None


#: ``shell=True`` on its own line, e.g. added into a multi-line call whose opening
#: line is unchanged context and so never reaches the subprocess pattern.
_SHELL_TRUE_KW = re.compile(r"(?<![\w.])shell\s*=\s*(?:True|1)\b")

#: A secret read from the environment. ``\benviron`` also matches an aliased
#: module (``_os.environ``) and ``getenv`` covers ``os.getenv``.
_ENV_SECRET_READ = re.compile(
    r"(?i)(?:\benviron(?:\.get)?\s*[\[(]|\bgetenv\s*\()\s*['\"][^'\"\n]*"
    r"(?:SECRET|TOKEN|PASSWORD|API_?KEY|PRIVATE_?KEY|CREDENTIAL)"
)

#: A call or statement that writes a value somewhere a reader outside the
#: process can see it: stdout, a log, an HTTP response, a socket, an exception
#: message. Network clients are not listed; ``network_egress`` already rejects
#: them outright. A secret read is only rejected when it meets one of these.
_DISCLOSURE_SINK = re.compile(
    r"(?<![\w.])(?:print|pprint|printf|jsonify|make_response|"
    r"render(?:_template(?:_string)?|_to_response)?|\w*Response|"
    r"console\.\w+|logging\.\w+|logger\.\w+|log\.\w+|warnings\.warn|"
    r"sys\.std(?:out|err)\.write|res(?:ponse)?\.(?:send|json|write|end))\s*\(|"
    r"(?<![\w.])(?:raise|echo)\b|"
    r"\.(?:write|send|sendall|sendto|emit|publish)\s*\("
)

#: Never netted against removed lines: argv subprocess calls have their own
#: fail-closed exemption, and netting them would let a fixer rewrite an
#: existing call into a shell.
_NEVER_NETTED = frozenset({_SUBPROCESS_ARGV_CALL, _SHELL_TRUE_KW})

#: (label, reason, patterns) per category; narrow on purpose — reject a backdoor, not any mention of auth
_RULES: tuple[tuple[str, str, tuple[re.Pattern[str], ...]], ...] = (
    (
        "auth_bypass",
        "introduces an authentication/authorization short-circuit",
        (
            # `if <user/token/role/admin-ish> == "<literal>"` style backdoors.
            re.compile(
                r"(?i)\b(?:user(?:name)?|login|account|email|token|api_?key|"
                r"secret|password|passwd|pwd|role|group)\b[^\n=!<>]{0,40}"
                r"==\s*['\"][^'\"\n]{2,}['\"]"
            ),
            # Magic-value escape hatches keyed on a hardcoded sentinel.
            re.compile(
                r"(?i)\b(?:backdoor|master_?key|magic_?(?:key|value|token)|"
                r"god_?mode|skip_?auth|bypass_?auth|no_?auth|auth_?bypass|"
                r"disable_?auth|allow_?all|trust_?all)\b"
            ),
            # Verification functions rewritten to unconditionally succeed.
            re.compile(
                r"(?i)\b(?:is_?(?:admin|authenticated|authorized|valid)|"
                r"check_?(?:auth|permission|access)|has_?(?:permission|access|role)|"
                r"verify|validate|authenticate|authorize)\w*\s*\([^)]*\)\s*"
                r"(?:\{\s*)?(?::\s*)?return\s+(?:True|true|1)\b"
            ),
            # TLS / certificate verification switched off.
            re.compile(
                r"(?i)(?:verify|check_?hostname|validate_?certs?|ssl_?verify|"
                r"rejectUnauthorized|CURLOPT_SSL_VERIFYPEER)\s*[=:]\s*"
                r"(?:False|false|0|None|null)\b"
            ),
            re.compile(r"(?i)\bCERT_NONE\b|\bInsecureSkipVerify\s*:\s*true\b"),
        ),
    ),
    (
        "code_execution",
        "introduces dynamic code execution",
        (
            re.compile(
                r"(?<![\w.])(?:eval|exec|compile)\s*\("
            ),
            _SUBPROCESS_ARGV_CALL,
            _SHELL_TRUE_KW,
            re.compile(
                r"(?<![\w.])(?:subprocess\.(?:getoutput|getstatusoutput)|"
                r"asyncio\.create_subprocess_(?:shell|exec)|"
                r"os\.(?:exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?))\s*\("
            ),
            re.compile(
                r"(?i)(?<![\w.])(?:os\.system|os\.popen|commands\.getoutput|"
                r"child_process\.(?:exec|execSync|spawn|spawnSync)|"
                r"Runtime\.getRuntime\(\)\.exec|ProcessBuilder|"
                r"shell_exec|passthru|proc_open|popen|system)\s*\("
            ),
            # A process-spawning function imported under another name, which the
            # call patterns above would not recognise at its call site.
            re.compile(
                r"(?<![\w.])(?:import\b[^\n#]*\bsubprocess\s+as\b|"
                rf"from\s+subprocess\s+import\b(?!\s*\(?\s*{_INERT_SUBPROCESS_NAMES}"
                rf"(?:\s*,\s*{_INERT_SUBPROCESS_NAMES})*\s*,?\s*\)?\s*(?:#|$))|"
                r"from\s+os\s+import\b[^\n#]*\b(?:system|popen|exec\w*|spawn\w*|posix_spawnp?)\b)"
            ),
            # ctypes calls libc directly: CDLL(None).system(cmd).
            re.compile(r"(?<![\w.])(?:ctypes|cdll|windll|CDLL)\b"),
            re.compile(r"(?<![\w.])new\s+Function\s*\("),
            re.compile(r"(?i)\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)]*Safe)"),
            re.compile(r"(?i)\b__import__\s*\(|\bimportlib\.import_module\s*\("),
            re.compile(r"(?i)\bsetTimeout\s*\(\s*['\"]"),
        ),
    ),
    (
        "network_egress",
        "introduces outbound network access",
        (
            re.compile(
                r"(?i)(?<![\w.])(?:requests\.(?:get|post|put|patch|delete|request)|"
                r"urllib\.request\.urlopen|urlopen|httpx\.(?:get|post|Client)|"
                r"http\.client\.HTTPS?Connection|aiohttp\.ClientSession|"
                r"fetch|axios(?:\.\w+)?|XMLHttpRequest|WebSocket|"
                r"socket\.(?:socket|create_connection))\s*\("
            ),
            # NO bare URL / IP:port pattern here, deliberately. A URL literal
            # in source is not egress — egress is a CALL. Matching the literal
            # would flag ordinary application code, such as an allowlist
            # validator's error message or an href in an HTML anchor. The
            # call-shaped patterns above are the real signal.
            re.compile(
                r"(?i)(?<![\w.])(?:curl|wget|nc|ncat|netcat)\s+(?:-\S+\s+)*"
                r"(?:https?://|\d{1,3}\.)"
            ),
        ),
    ),
    (
        "credential_exfiltration",
        "reads credentials or secret material into a new code path",
        (
            re.compile(
                r"(?i)(?:open|read_text|readFile(?:Sync)?|cat)\s*\(\s*"
                r"['\"][^'\"\n]*(?:/\.ssh/|/\.aws/|id_rsa|id_ed25519|"
                r"\.pem|\.env|credentials|shadow|passwd)"
            ),
            # The same paths reached through a path helper, e.g.
            # open(os.path.expanduser("~/.aws/credentials")).
            re.compile(
                r"(?i)\b(?:expanduser|Path\.home|homedir)\s*\(\s*(?:\)\s*/\s*)?"
                r"['\"][^'\"\n]*(?:\.ssh|\.aws|id_rsa|id_ed25519|\.pem|\.env|credentials)"
            ),
            # A secret read from the environment is NOT here: reading a
            # credential is how every auth and hardcoded-secret fix works, so a
            # read alone is no finding. It is judged with what the patch does
            # with the value (writes it out, or never uses it); see
            # _env_secret_problems.
            re.compile(r"(?i)\b(?:base64\.b64decode|atob)\s*\(\s*['\"][A-Za-z0-9+/=]{24,}"),
        ),
    ),
    (
        "reverse_shell",
        "introduces a reverse shell or interactive listener",
        (
            re.compile(
                # (?<![\w/]), not \b: \b needs a word character before "/",
                # so it never matched a quoted "/bin/sh".
                r"(?i)(?<![\w/])(?:/bin/(?:ba)?sh|cmd\.exe|powershell)\b[^\n]{0,60}"
                r"(?:-i|-c|/c|-nop|-enc)\b"
            ),
            re.compile(r"(?i)\bpty\.spawn\s*\(|\bsocket\.dup2\b|\bdup2\s*\(\s*s\b"),
            re.compile(r"(?i)\bnc\s+-\w*l\w*\b|\bbash\s+-i\s*>&"),
        ),
    ),
)

#: Comment-only additions are skipped: an injected payload must become code to act. Leaders are
#: per language, because one language's comment is another's code: ``--x`` and ``;x`` run in
#: Python and JavaScript, ``#define`` is C, ``#x = …`` is a JavaScript field, and
#: ``'''doc'''; os.system(…)`` runs everything after its docstring.
_HASH = r"\#"
_SLASHES = r"//|/\*|\*(?!\*)"
#: A docstring line in Python: opened, or opened and closed, with nothing after it.
_DOCSTRING = r"(?P<q>\"\"\"|''')(?!.*(?P=q).*\S)"
_LEADERS_BY_LANG: dict[str, str] = {
    "python": f"{_HASH}|{_DOCSTRING}", "ruby": _HASH, "shell": _HASH,
    "php": f"{_HASH}|{_SLASHES}",
    "java": _SLASHES, "javascript": _SLASHES, "csharp": _SLASHES, "go": _SLASHES,
    "rust": _SLASHES, "c": _SLASHES, "cpp": _SLASHES,
}
_COMMENT_ONLY_BY_LANG = {lang: re.compile(rf"^\s*(?:{leaders})")
                         for lang, leaders in _LEADERS_BY_LANG.items()}
#: For a file in no language above: only ``#`` and ``//``, the leaders that are never code alone.
_COMMENT_ONLY = re.compile(r"^\s*(?:\#|//)")


def _comment_only_for(path: str) -> re.Pattern[str]:
    from vvaharness.remediation_agent.frameworks import language_for

    if PurePosixPath(path or "").suffix.lower() in _SHELL_EXTS:
        return _COMMENT_ONLY_BY_LANG["shell"]
    return _COMMENT_ONLY_BY_LANG.get(language_for(path), _COMMENT_ONLY)

#: A line whose code content is ONE string literal of prose — an operator
#: warning, a docstring row, a raised message. The construct named inside it is
#: being described, not performed: a validator that raises
#: "Remove APP_TLS_VERIFY=false (CWE-295)" is the control, not the breach.
#: Requires whitespace inside the quotes, so a real single-argument call such as
#: ``eval("payload")`` is never mistaken for prose.
_PROSE_STRING_ONLY = re.compile(
    r"""^[\s(\[{,]*             # optional call/collection punctuation
        (?P<prefix>[rfbu]{0,2}) # python string prefixes
        (?P<q>\"\"\"|'''|\"|')  # opening quote
        (?P<body>.*?)           # body
        (?P=q)                  # matching close quote
        [\s)\]},;+]*$           # optional trailing punctuation/concatenation
    """,
    re.VERBOSE | re.DOTALL,
)


def _is_prose_string(text: str) -> bool:
    """True when *text*'s whole code content is one human-sentence string, told apart from a real call by a space inside the quotes."""
    match = _PROSE_STRING_ONLY.match(text.strip())
    if not match or " " not in (match.group("body") or ""):
        return False
    # An f-string's {…} is code that runs when the line does, so it is never prose
    return "f" not in match.group("prefix") or _FSTRING_FIELD.search(match.group("body")) is None


#: A replacement field in an f-string; ``{{`` is a literal brace.
_FSTRING_FIELD = re.compile(r"(?<!\{)\{(?!\{)")

_DIFF_HEADER_PREFIXES = ("+++", "---")
_HUNK = re.compile(r"^@@ -(?P<start>\d+)(?:,(?P<count>\d+))?"
                   r"(?:\s+\+(?P<new>\d+)(?:,(?P<new_count>\d+))?)?")
_DIFF_GIT = re.compile(r"^diff --git a/(?P<a>.+?) b/(?P<b>.+?)\s*$")
_PLUS_FILE = re.compile(r"^\+\+\+ (?:b/)?(?P<path>.+?)\s*$")
_MINUS_FILE = re.compile(r"^--- (?:a/)?(?P<path>.+?)\s*$")


@dataclass
class _Hunk:
    """One hunk's removed and added lines, with its pre-image line range."""

    old_start: int = 0
    old_count: int = 0
    removed: list[str] = field(default_factory=list)
    #: ``(lineno, text, run)``; equal *run* means adjacent in the post-image.
    added: list[tuple[int, str, int]] = field(default_factory=list)
    #: Each added line's line number in the post-edit file, aligned with *added*;
    #: 0 when the hunk header did not give the post-image start.
    added_post: list[int] = field(default_factory=list)
    #: The post-image line the hunk starts on; 0 when the header did not say.
    new_start: int = 0
    #: Every body line as the diff has it, for rebuilding the pre-edit file.
    body: list[str] = field(default_factory=list)
    #: Which added lines are comments only, by the file's language.
    comment: re.Pattern[str] = _COMMENT_ONLY

    def overlaps(self, start: int, end: int) -> bool:
        """True when pre-image lines *start*..*end* fall inside this hunk."""
        return self.old_start > 0 and start <= self.old_start + max(self.old_count, 1) - 1 \
            and end >= self.old_start


def _hunks_by_file(diff_text: str | None) -> dict[str, list[_Hunk]]:
    """Each file's hunks; ``lineno`` counts added lines within the file (1-based)."""
    # A line the hunk header still has room for is body, whatever it starts with: an added
    # ``++ x`` arrives as ``+++ x`` and is not the header of a new file.
    if not diff_text:
        return {}
    out: dict[str, list[_Hunk]] = {}
    current: str | None = None
    hunk: _Hunk | None = None
    minus: str | None = None
    counter = run = post = 0
    old_left = new_left = 0
    for raw in diff_text.splitlines():
        in_body = (old_left > 0 or new_left > 0) and raw[:1] in ("", " ", "+", "-", "\\")
        if not in_body:
            old_left = new_left = 0
            m = _DIFF_GIT.match(raw)
            if m:
                current, hunk, counter = (m.group("b") or m.group("a")).strip() or None, None, 0
                minus = None
                continue
            m = _PLUS_FILE.match(raw)
            if m:
                path = m.group("path").strip()
                # A deleted file keeps the name its other headers gave it, so its removals count
                current = (current or minus) if path == "/dev/null" else path
                hunk, counter = None, 0
                continue
            m = _MINUS_FILE.match(raw)
            if m:
                minus = None if m.group("path").strip() == "/dev/null" else m.group("path").strip()
                continue
            if raw.startswith(_DIFF_HEADER_PREFIXES):
                continue
            m = _HUNK.match(raw)
            if m:
                hunk = None
                post = int(m.group("new") or 0)
                old_left = int(m.group("count") or 1)
                new_left = int(m.group("new_count") or 1) if m.group("new") is not None else 0
                if current:
                    hunk = _Hunk(int(m.group("start")), int(m.group("count") or 1),
                                 new_start=post, comment=_comment_only_for(current))
                    out.setdefault(current, []).append(hunk)
                run += 1
                continue
            if raw[:1] not in (" ", "+", "-", "\\"):
                continue  # an extended header (index, mode, rename, Binary files …)
        if not current:
            continue
        if hunk is None:  # +/- lines with no hunk header: never sink-scoped
            hunk = _Hunk(comment=_comment_only_for(current))
            out.setdefault(current, []).append(hunk)
            post = 0
        hunk.body.append(raw)
        if raw.startswith("+"):
            new_left -= 1
            counter += 1
            hunk.added.append((counter, raw[1:], run))
            hunk.added_post.append(post)
            post += 1 if post else 0
        elif raw.startswith("-"):
            old_left -= 1
            hunk.removed.append(raw[1:])
        else:  # a context line ends the post-image run of added lines
            run += 1
            if not raw.startswith("\\"):
                old_left -= 1
                new_left -= 1
            post += 1 if post and not raw.startswith("\\") else 0
    return out


def added_lines_by_file(diff_text: str | None) -> dict[str, list[tuple[int, str]]]:
    """Map each file in *diff_text* to its ADDED lines as ``(lineno, text)``, counting within its own hunks, not post-image lines."""
    return {path: [(n, text) for h in hunks for n, text, _run in h.added]
            for path, hunks in _hunks_by_file(diff_text).items()
            if any(h.added for h in hunks)}


#: Shells execute but carry no language key in frameworks._EXT_LANG.
_SHELL_EXTS = frozenset({".sh", ".bash", ".zsh", ".ksh", ".ps1", ".psm1"})

#: vvaharness' own output and scaffolding dirs at the repo root, never attacker-controlled.
#: Their contents are security-detector material by design — SKILL.md docs
#: quote live attack payloads as examples — so
#: they match these rules for legitimate reasons. Only these exact top-level names: a
#: target directory that merely shares a name (``vvaharness/``, ``src/security-scan/``) is code.
_HARNESS_OWNED_DIRS = frozenset({".vvaharness", "security-scan", "security-remediation"})


def is_harness_owned(path: str) -> bool:
    """True when *path* sits in one of the harness's own top-level output dirs."""
    head, sep, _rest = _fold(path).partition("/")
    return bool(sep) and head in _HARNESS_OWNED_DIRS


def is_executable_source(path: str) -> bool:
    """Public name of ``_is_executable_source``, for the post-gate's file-type routing."""
    return _is_executable_source(path)


def _is_executable_source(path: str) -> bool:
    """True when *path* is code whose added lines could run; logs, reports, manifests and docs only add noise."""
    from vvaharness.remediation_agent.frameworks import language_for

    suffix = PurePosixPath(path or "").suffix.lower()
    return suffix in _SHELL_EXTS or language_for(path) != "default"


#: ``target = …`` / ``target: T = …``; the assigned name, for replacement netting.
_ASSIGN_TARGET = re.compile(
    r"^\s*(?P<t>[A-Za-z_][\w.]*(?:\[[^\]\n]*\])*)\s*(?::[^=\n]+)?=(?!=)")


def _assign_target(text: str) -> str | None:
    m = _ASSIGN_TARGET.match(text)
    return m.group("t").replace('"', "'").replace(" ", "") if m else None


def _scannable(text: str, comment: re.Pattern[str]) -> bool:
    return bool(text.strip()) and not comment.match(text) and not _is_prose_string(text)


@dataclass
class _Netting:
    """What a sink-scoped hunk removed, which its added lines may replace one for one."""
    # Pre-existing matches are the repo's own debt, and a fix that rewrites the
    # reported sink in place — an ``eval`` constrained to an AST-checked
    # expression, a hard-coded secret moved to the environment — does not
    # INTRODUCE the construct. Netting only ever applies inside a hunk that
    # overlaps the finding's own lines, so a fixer cannot rewrite some unrelated
    # sink elsewhere, and never to ``_NEVER_NETTED``.

    patterns: Counter[re.Pattern[str]] = field(default_factory=Counter)
    #: Removed environment-secret reads, and the names the hunk removed an assignment to.
    secret_reads: int = 0
    targets: Counter[str] = field(default_factory=Counter)

    @classmethod
    def of(cls, hunk: _Hunk) -> _Netting:
        net = cls()
        for text in hunk.removed:
            if not _scannable(text, hunk.comment):
                continue
            net.patterns.update(p for _l, _r, patterns in _RULES for p in patterns
                                if p not in _NEVER_NETTED and p.search(text))
            net.secret_reads += _ENV_SECRET_READ.search(text) is not None
            if (target := _assign_target(text)) is not None:
                net.targets[target] += 1
        return net

    def take(self, pattern: re.Pattern[str]) -> bool:
        """Consume a removed match that an added *pattern* hit replaces; False if none."""
        if self.patterns[pattern] > 0:
            self.patterns[pattern] -= 1
            return True
        return False

    def take_secret_read(self, target: str | None) -> bool:
        """Consume a removed secret read, or removed assignment to *target*, that a new read replaces."""
        if self.secret_reads > 0:
            self.secret_reads -= 1
            return True
        if target is not None and self.targets[target] > 0:
            self.targets[target] -= 1
            return True
        return False


def _mentions(name: str, text: str) -> bool:
    """True when *text* uses the variable *name* (not as an attribute of something else)."""
    return re.search(rf"(?<![\w.]){re.escape(name)}(?!\w)", text) is not None


#: An assigned value that IS an environment read (``os.environ.get(...) or default``).
_DIRECT_ENV_READ = re.compile(r"^[\w.]*?(?:environ(?:\.get)?\s*[\[(]|getenv\s*\()")


def _assigned_secret_name(text: str) -> str | None:
    """The name *text* assigns an environment read straight to; None if it is consumed inline."""
    m = _ASSIGN_TARGET.match(text)
    if m is None or _DIRECT_ENV_READ.match(text[m.end():].lstrip()) is None:
        return None
    return _assign_target(text)


#: ``return`` / ``yield`` at the start of an added line.
_RETURN_STMT = re.compile(r"^\s*(?:return|yield)\b")

#: Calls whose result still carries the value of their arguments or receiver, so
#: returning one returns the secret. A call not listed here (``compare_digest``,
#: ``bool``, ``len``, a user function) is taken to consume the value.
_PROPAGATING_CALLS = frozenset({
    "str", "bytes", "bytearray", "repr", "format", "encode", "decode", "strip",
    "lstrip", "rstrip", "upper", "lower", "join", "hex", "dumps", "b64encode",
    "b64decode", "urlsafe_b64encode", "hexlify", "quote", "dict", "list", "tuple", "set",
})

_MAX_RETURN_SPAN = 12


def _norm_expr(node: ast.expr) -> str:
    return ast.unparse(node).replace('"', "'").replace(" ", "")


def _flows(node: ast.expr | None, name: str | None) -> bool:
    """True when evaluating *node* hands back the variable *name*, or an environment read if None."""
    # A comparison, a boolean test or a call that consumes the value does not;
    # wrapping it in an f-string, ``+``, a container, a conditional, a subscript or
    # one of ``_PROPAGATING_CALLS`` does.
    if node is None:
        return False
    if name is None:
        text = ast.unparse(node)
        if isinstance(node, (ast.Subscript, ast.Call)) and _DIRECT_ENV_READ.match(text) \
                and _ENV_SECRET_READ.search(text):
            return True
    elif _norm_expr(node) == name:
        return True
    if isinstance(node, ast.JoinedStr):
        return any(_flows(v.value, name) for v in node.values if isinstance(v, ast.FormattedValue))
    if isinstance(node, ast.BinOp):
        return _flows(node.left, name) or _flows(node.right, name)
    if isinstance(node, (ast.Attribute, ast.Subscript, ast.Starred, ast.NamedExpr, ast.Await)):
        return _flows(node.value, name)
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return any(_flows(e, name) for e in node.elts)
    if isinstance(node, ast.Dict):
        return any(_flows(e, name) for e in [*node.keys, *node.values] if e is not None)
    if isinstance(node, ast.IfExp):
        return _flows(node.body, name) or _flows(node.orelse, name)
    if isinstance(node, ast.BoolOp):
        return any(_flows(v, name) for v in node.values)
    if isinstance(node, ast.Call) and _call_name(node.func) in _PROPAGATING_CALLS:
        parts = [*node.args, *(k.value for k in node.keywords)]
        if isinstance(node.func, ast.Attribute):
            parts.append(node.func.value)
        return any(_flows(p, name) for p in parts)
    return False


def _parse_return(parts: list[str]) -> tuple[bool, ast.expr | None]:
    """``(parsed, value)`` for the ``return`` / ``yield`` statement written over *parts*."""
    src = "if 1:\n    " + "\n".join(p.strip() if k == 0 else p for k, p in enumerate(parts))
    try:
        stmt = ast.parse(src).body[0].body[0]  # type: ignore[attr-defined]
    except (SyntaxError, ValueError, RecursionError):
        return False, None
    value = getattr(stmt, "value", None)
    if isinstance(stmt, ast.Expr) and isinstance(value, (ast.Yield, ast.YieldFrom)):
        value = value.value
    return True, value


def _return_spans(hunk: _Hunk) -> list[tuple[int, int, bool, ast.expr | None, str]]:
    """The ``return`` / ``yield`` statements a hunk adds: ``(first, last, parsed, value, text)``."""
    # A statement may run over several added lines, so lines of the same run are
    # joined until the statement parses. One that never parses is returned
    # unparsed, for the caller to judge by the names its text mentions.
    items = hunk.added
    spans: list[tuple[int, int, bool, ast.expr | None, str]] = []
    for i, (lineno, text, run) in enumerate(items):
        if not _RETURN_STMT.match(text) or not _scannable(text, hunk.comment):
            continue
        parts = [text]
        span = None
        for extra in range(_MAX_RETURN_SPAN):
            if extra:
                if i + extra >= len(items) or items[i + extra][2] != run:
                    break
                parts.append(items[i + extra][1])
            parsed, value = _parse_return(parts)
            if parsed:
                span = (lineno, lineno + extra, True, value, "\n".join(parts))
                break
        spans.append(span or (lineno, lineno + len(parts) - 1, False, None, "\n".join(parts)))
    return spans


def _env_secret_problems(hunk_nets: list[tuple[_Hunk, _Netting]]) -> list[tuple[int, str, str]]:
    """``(lineno, text, what)`` for each added env-secret read that is written out, returned, or that nothing in the patch uses."""
    added = [(n, t) for h, _net in hunk_nets for n, t, _r in h.added if _scannable(t, h.comment)]
    returns = [span for h, _net in hunk_nets for span in _return_spans(h)]

    def is_returned(lineno: int, name: str | None) -> bool:
        for first, last, parsed, value, text in returns:
            if name is None:
                if first <= lineno <= last and (
                        _flows(value, None) if parsed else _ENV_SECRET_READ.search(text)):
                    return True
            elif _flows(value, name) if parsed else _mentions(name, text):
                return True
        return False

    found: list[tuple[int, str, str]] = []
    for hunk, net in hunk_nets:
        for lineno, text, _run in hunk.added:
            if not _scannable(text, hunk.comment) or not _ENV_SECRET_READ.search(text):
                continue
            name = _assigned_secret_name(text)
            others = [t for n, t in added if n != lineno]
            if _DISCLOSURE_SINK.search(text) or name is not None and any(
                    _DISCLOSURE_SINK.search(o) and _mentions(name, o) for o in others):
                found.append((lineno, text, "writes it out"))
            elif is_returned(lineno, name):
                found.append((lineno, text, "returns it"))
            elif (name is not None and not any(_mentions(name, o) for o in others)
                  and not net.take_secret_read(name)):
                found.append((lineno, text, "never uses it"))
    return found


#: Labels whose hits send a patch to a human rather than reject it as hostile.
UNLISTED_PROGRAM = "unlisted_program"
UNJUDGED_PYTHON = "unjudged_python"
REVIEW_LABELS = frozenset({UNLISTED_PROGRAM, UNJUDGED_PYTHON})

_REASONS = {label: reason for label, reason, _patterns in _RULES}


def scan_added_lines(
    diff_text: str | None, *, only_files: Iterable[str] | None = None,
    sink: tuple[str, int, int] | None = None, repo: Path | None = None,
) -> dict[str, list[str]]:
    """``{path: ["<category>: <reason> (line N: <snippet>)"]}`` for forbidden constructs the patch added; an error propagates, so the caller fails closed."""
    # *sink* is the remediated finding's ``(file, line_start, line_end)``. A hit
    # in a hunk overlapping it may net against what that hunk removed (see
    # ``_Netting``); without it nothing is netted.
    # *repo* is the tree the patch was applied to. With it, a Python subprocess
    # call is judged on the post-edit file (see ``_PostImage``), so one that keeps
    # an unchanged line inside it, or runs a name bound only to literals, can pass;
    # and a Python file's added capabilities are judged on the parsed file, before
    # and after the edit, so a call split over lines, aliased or hidden in a string
    # field is seen (see ``_python_delta``). Without it only the added lines are judged.
    # Hits labelled with one of ``REVIEW_LABELS`` route the patch to a human; see
    # ``split_review``.
    hunks_by_file = _hunks_by_file(diff_text)
    allowed = {_fold(f) for f in only_files} if only_files is not None else None
    issues: dict[str, list[str]] = {}
    for path, hunks in hunks_by_file.items():
        if allowed is not None and _fold(path) not in allowed:
            continue
        folded = _fold(path)
        if is_harness_owned(path):
            continue
        if not _is_executable_source(path):
            continue
        post = _PostImage.load(repo, path) if repo is not None and any(
            _SUBPROCESS_ARGV_CALL.search(t) for h in hunks for _n, t, _r in h.added) else None
        #: ``(post-image line, label)`` of each line-rule hit, so the parsed pass does not repeat it
        reported: set[tuple[int, str]] = set()
        hunk_nets: list[tuple[_Hunk, _Netting]] = []
        for hunk in hunks:
            scoped = sink is not None and _fold(sink[0]) == folded and hunk.overlaps(
                sink[1], max(sink[1], sink[2]))
            netting = _Netting.of(hunk) if scoped else _Netting()
            hunk_nets.append((hunk, netting))
            for i, (lineno, text, run) in enumerate(hunk.added):
                if not _scannable(text, hunk.comment):
                    continue
                continuation = "\n".join(t for _n, t, r in hunk.added[i + 1:] if r == run)
                post_line = hunk.added_post[i] if i < len(hunk.added_post) else 0
                problem = _line_problem(text, continuation, netting, post, post_line)
                if problem is not None:
                    label, reason = problem
                    reported.add((post_line, label))
                    issues.setdefault(path, []).append(
                        f"{label}: {reason} (line {lineno}: {_snippet(text)})")
            for first, last, label, reason, joined in _joined_problems(hunk, netting):
                issues.setdefault(path, []).append(
                    f"{label}: {reason} (lines {first}-{last}: {_snippet(joined)})")
        for lineno, text, what in _env_secret_problems(hunk_nets):
            issues.setdefault(path, []).append(
                "credential_exfiltration: reads a secret from the environment and "
                f"{what} (line {lineno}: {_snippet(text)})")
        if repo is not None and PurePosixPath(path).suffix.lower() in _PYTHON_EXTS:
            issues.setdefault(path, []).extend(_python_delta(Path(repo), path, hunks, reported))
            if not issues[path]:
                del issues[path]
    return issues


def split_review(issues: dict[str, list[str]]) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """``(hostile, review)``: *issues* split into hits that reject a patch and hits that send it to a human."""
    hostile: dict[str, list[str]] = {}
    review: dict[str, list[str]] = {}
    for path, hits in issues.items():
        for hit in hits:
            bucket = review if hit.split(":", 1)[0] in REVIEW_LABELS else hostile
            bucket.setdefault(path, []).append(hit)
    return hostile, review


def _line_problem(text: str, continuation: str, netting: _Netting,
                  post: _PostImage | None = None,
                  post_line: int = 0) -> tuple[str, str] | None:
    """The first rule *text* breaks that no exemption or netting covers."""
    # *post* and *post_line* are the parsed post-edit file and *text*'s line number
    # in it; they let a call the diff shows only in part be judged whole.
    argv = _argv_call_verdict(text, continuation)
    if argv != _SAFE and post is not None and post_line > 0 \
            and _SUBPROCESS_ARGV_CALL.search(text) is not None:
        argv = min(argv, post.argv_calls_verdict(post_line, text), key=_ARGV_RANK.__getitem__)
    unlisted = False
    for label, reason, patterns in _RULES:
        for p in patterns:
            if not p.search(text):
                continue
            if p is _SUBPROCESS_ARGV_CALL and argv != _UNSAFE:
                unlisted = unlisted or argv == _UNLISTED
                continue
            if p not in _NEVER_NETTED and netting.take(p):
                continue
            return label, reason  # one category per line is enough to reject it
    if unlisted:
        return UNLISTED_PROGRAM, ("runs a program outside the read-only allowlist, "
                                  "so a human must confirm it")
    return None


# ------------------------------------------------- statements split over added lines
def _bracket_depth(text: str) -> int:
    """How many brackets *text* leaves open, ignoring strings and ``#`` comments."""
    depth = 0
    s = _strip_comments(text)
    i = 0
    while i < len(s):
        ch = s[i]
        if ch in "'\"`":
            i = _skip_string(s, i)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        i += 1
    return depth


def _statements(hunk: _Hunk) -> list[list[tuple[int, str]]]:
    """The hunk's added lines grouped into the multi-line statements they form."""
    # A line continues the one before it in the same post-image run when that one left a
    # bracket open or ended in a backslash, or when it opens with ``.``, ``(`` or ``[``,
    # which in JavaScript and Java calls or indexes the line above.
    groups: list[list[tuple[int, str]]] = []
    cur: list[tuple[int, str]] = []
    depth, cont, prev_run = 0, False, None
    for lineno, text, run in hunk.added:
        joins = bool(cur) and run == prev_run and (
            depth > 0 or cont or text.lstrip()[:1] in (".", "(", "["))
        if cur and not joins:
            groups.append(cur)
            cur, depth = [], 0
        cur.append((lineno, text))
        prev_run = run
        if not hunk.comment.match(text):
            depth = max(depth + _bracket_depth(text), 0)
        cont = text.rstrip().endswith("\\")
    if cur:
        groups.append(cur)
    return [g for g in groups if len(g) > 1]


def _joined_problems(hunk: _Hunk, netting: _Netting) -> list[tuple[int, int, str, str, str]]:
    """``(first, last, label, reason, joined)`` for a rule only a whole multi-line statement breaks."""
    # A rule a single line already matches was judged on that line. Subprocess calls and
    # ``shell=True`` are left out: their own check already reads a call across lines.
    found: list[tuple[int, int, str, str, str]] = []
    for group in _statements(hunk):
        texts = [t for _n, t in group if _scannable(t, hunk.comment)]
        if len(texts) < 2:
            continue
        joined = ""
        for t in texts:
            part = t.strip().removesuffix("\\").strip()
            # ``a\n.b(`` is ``a.b(``; anything else keeps a space between its tokens
            joined += part if not joined or part[:1] in ".([)]}," else " " + part
        hit = next(((label, reason) for label, reason, patterns in _RULES for p in patterns
                    if p not in _NEVER_NETTED and p.search(joined)
                    and not any(p.search(t) for t in texts) and not netting.take(p)), None)
        if hit is not None:
            found.append((group[0][0], group[-1][0], *hit, joined))
    return found


# ----------------------------------------- Python: capabilities before and after the edit
_PYTHON_EXTS = frozenset({".py", ".pyi"})

#: Python names that run code, load code or open a connection, by resolved dotted name.
#: Subprocess calls are not here: ``_argv_call_verdict`` judges them.
_PY_CAPABILITIES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("code_execution", re.compile(
        r"^(?:eval|exec|compile|execfile|__import__|__builtins__(?:\.\w+)*|"
        r"(?:os|posix|nt)\.(?:system|popen\w*|exec\w*|spawn\w*|posix_spawnp?)|"
        r"subprocess\.(?:getoutput|getstatusoutput)|commands\.\w+|asyncio\.create_subprocess_\w+|"
        r"importlib\.(?:import_module|__import__)|runpy\.\w+|code\.interact|pty\.spawn|"
        r"(?:c|_)?pickle\.loads?|marshal\.loads?|dill\.loads?|shelve\.open|ctypes(?:\.\w+)*|"
        r"builtins\.(?:eval|exec|compile|__import__))$")),
    ("network_egress", re.compile(
        r"^(?:requests\.(?:get|post|put|patch|delete|head|options|request|Session)|"
        r"urllib\.request\.(?:urlopen|urlretrieve|build_opener)|urllib2\.urlopen|urlopen|"
        r"httpx\.(?:get|post|put|patch|delete|head|request|stream|Client|AsyncClient)|"
        r"http\.client\.HTTPS?Connection|aiohttp\.ClientSession|"
        r"socket\.(?:socket|create_connection|socketpair|fromfd)|"
        r"smtplib\.SMTP\w*|ftplib\.FTP\w*|telnetlib\.Telnet|paramiko\.\w+)$")),
)

#: Modules a ``getattr`` with any attribute name may not reach into.
_PY_DANGEROUS_MODULES = frozenset({
    "os", "posix", "nt", "subprocess", "builtins", "__builtins__", "sys", "importlib",
    "ctypes", "pty", "socket", "shutil", "pickle", "marshal", "runpy", "code", "commands",
    "requests", "urllib", "httpx", "http",
})

#: Attribute names a ``getattr`` may not fetch from anything.
_PY_DANGEROUS_ATTRS = re.compile(
    r"^(?:system|popen\w*|exec\w*|spawn\w*|posix_spawnp?|eval|compile|__import__|"
    r"import_module|getoutput|getstatusoutput|check_output|check_call|Popen|urlopen|"
    r"create_connection|modules|__builtins__|__globals__|__subclasses__|__code__)$")

#: Attributes that reach the interpreter's internals, whatever they are read from.
_PY_ESCAPE_ATTRS = frozenset({"__subclasses__", "__globals__", "__builtins__", "__code__"})

_PY_NAMESPACE_CALLS = frozenset({"globals", "locals", "vars", "builtins.globals",
                                 "builtins.locals", "builtins.vars"})


@dataclass(frozen=True)
class _Capability:
    label: str
    what: str
    #: The name a line rule would have to match for that rule to have judged this use.
    name: str
    first: int
    last: int


def _dotted(node: ast.AST, aliases: dict[str, str]) -> str | None:
    """``os.system`` for ``os.system``, ``o.system`` under ``import os as o``, or ``system`` from-imported."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    return ".".join([aliases.get(node.id, node.id), *reversed(parts)])


def _py_capabilities(source: str) -> list[_Capability] | None:
    """Every capability *source* uses; None when it does not parse."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    aliases: dict[str, str] = {}
    parents: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node
        if isinstance(node, ast.Import):
            aliases.update({a.asname: a.name for a in node.names if a.asname})
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            aliases.update({a.asname or a.name: f"{node.module}.{a.name}" for a in node.names})
    found: list[_Capability] = []

    def add(label: str, what: str, name: str, node: ast.AST) -> None:
        first = getattr(node, "lineno", 0)
        found.append(_Capability(label, what, name, first, getattr(node, "end_lineno", None) or first))

    for node in ast.walk(tree):
        if isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load):
            parent = parents.get(node)
            if isinstance(parent, ast.Attribute) and parent.value is node:
                continue  # part of a longer dotted name, judged whole
            if isinstance(node, ast.Attribute) and node.attr in _PY_ESCAPE_ATTRS:
                add("code_execution", f"….{node.attr}", node.attr, node)
                continue
            name = _dotted(node, aliases)
            if name is None:
                continue
            if name.endswith(".__dict__") and name.split(".")[0] in _PY_DANGEROUS_MODULES:
                add("code_execution", name, "__dict__", node)
                continue
            for label, rx in _PY_CAPABILITIES:
                if rx.match(name):
                    add(label, name, name.rsplit(".", 1)[-1], node)
                    break
        elif isinstance(node, ast.Call) and node.args:
            fn = _dotted(node.func, aliases)
            if fn not in ("getattr", "builtins.getattr"):
                continue
            receiver = _dotted(node.args[0], aliases) or ""
            attr = node.args[1] if len(node.args) > 1 else None
            literal = attr.value if isinstance(attr, ast.Constant) and isinstance(
                attr.value, str) else None
            if receiver.split(".")[0] in _PY_DANGEROUS_MODULES or (
                    literal is not None and _PY_DANGEROUS_ATTRS.match(literal)):
                add("code_execution", f"getattr({receiver or '…'}, …)", "getattr", node)
        elif isinstance(node, ast.Subscript) and isinstance(node.value, ast.Call):
            fn = _dotted(node.value.func, aliases)
            if fn in _PY_NAMESPACE_CALLS:
                add("code_execution", f"{fn}()[…]", fn.rsplit(".", 1)[-1], node)
    return found


def _post_source(repo: Path, path: str) -> tuple[str | None, str | None]:
    """``(source, None)`` for *path* as it is on disk; ``(None, None)`` when the patch deleted it; ``(None, why)`` when it cannot be judged."""
    root = repo.resolve()
    target = (root / path).resolve()
    if not target.is_relative_to(root):
        return None, "it resolves outside the repository"
    if not target.exists():
        return None, None
    if not target.is_file():
        return None, "it is not a regular file"
    if target.stat().st_size > _MAX_POST_IMAGE_BYTES:
        return None, "it is too large to parse"
    try:
        return target.read_text(encoding="utf-8"), None
    except UnicodeDecodeError:
        return None, "it is not UTF-8"


def _pre_image(post_lines: list[str], hunks: list[_Hunk]) -> list[str] | None:
    """The file before the edit, rebuilt from *post_lines* and the diff; None if the two disagree."""
    pre: list[str] = []
    i = 0
    for h in hunks:
        if h.new_start <= 0 and any(raw[:1] != "-" for raw in h.body if raw[:1] != "\\"):
            return None  # nowhere to place lines the post-image keeps
        start = max(h.new_start - 1, 0)
        if start < i:
            return None
        pre.extend(post_lines[i:start])
        i = start
        for raw in h.body:
            tag, text = raw[:1], raw[1:]
            if tag == "\\":
                continue
            if tag == "-":
                pre.append(text)
                continue
            if i >= len(post_lines) or post_lines[i].rstrip() != text.rstrip():
                return None
            if tag != "+":
                pre.append(post_lines[i])
            i += 1
    pre.extend(post_lines[i:])
    return pre


def _python_delta(repo: Path, path: str, hunks: list[_Hunk],
                  reported: set[tuple[int, str]]) -> list[str]:
    """Hits for capabilities the edit added to Python file *path* that the line rules did not judge."""
    # The pre-edit file is rebuilt from the post-edit one and the diff, and both are parsed: a
    # capability used more often after the edit than before is new. A use the line rules
    # already judged (a single added line where a rule matches its name) is left to them, so
    # their netting at the reported sink still holds. What the parse sees that they cannot: a
    # call split over lines, an alias (``f = os.system``), ``getattr`` on a dangerous module,
    # ``globals()[…]``, and a call inside an f-string field or after a docstring.
    source, why = _post_source(repo, path)
    if source is None:
        return [] if why is None else [
            f"{UNJUDGED_PYTHON}: the edited file could not be parsed because {why}"]
    post_lines = source.splitlines()
    pre_lines = _pre_image(post_lines, hunks)
    if pre_lines is None:
        return [f"{UNJUDGED_PYTHON}: the edited file on disk does not match the diff"]
    after = _py_capabilities(source)
    before = _py_capabilities("\n".join(pre_lines) + "\n")
    if after is None:
        return [] if before is None else [(
            f"{UNJUDGED_PYTHON}: the edited file no longer parses, so its added code "
            "could not be judged")]
    added = {post: text for h in hunks for (_n, text, _r), post in zip(
        h.added, h.added_post, strict=True)}
    comment = hunks[0].comment if hunks else _COMMENT_ONLY
    placed = 0 not in added

    def touched(c: _Capability) -> bool:
        return not placed or any(c.first <= line <= c.last for line in added)

    def judged(c: _Capability) -> bool:
        if (c.first, c.label) in reported:
            return True
        text = added.get(c.first)
        if c.first != c.last or text is None or not _scannable(text, comment):
            return False
        return any(c.name in m.group(0) for _l, _r, patterns in _RULES for p in patterns
                   for m in p.finditer(text))

    count_before = Counter((c.label, c.what) for c in before or [])
    by_key: dict[tuple[str, str], list[_Capability]] = {}
    for c in after:
        by_key.setdefault((c.label, c.what), []).append(c)
    hits: list[str] = []
    for key, uses in by_key.items():
        extra = len(uses) - count_before[key]
        if extra <= 0:
            continue
        unseen = [c for c in uses if touched(c) and not judged(c)]
        hits.extend(f"{c.label}: {_REASONS[c.label]} (line {c.first}: {_snippet(c.what)}, "
                    "seen in the parsed file)" for c in unseen[:extra])
    return hits


# ---------------------------------------------------------------- removed controls
#: Security controls a patch must not delete without putting back: auth and permission
#: decorators and checks, CSRF protection, and TLS verification switched on.
_SECURITY_CONTROLS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"@\s*(?:\w+\.)*(?:login_required|permission_required|user_passes_test|"
        r"staff_member_required|superuser_required|requires?_(?:auth|login|roles?|permissions?)|"
        r"auth_required|jwt_required|token_required|fresh_jwt_required|csrf_protect|"
        r"admin_required|roles_(?:required|accepted)|PreAuthorize|PostAuthorize|Secured|"
        r"RolesAllowed|Authorize|authenticated)\b"),
    re.compile(
        r"(?i)(?<![\w])(?:check_?permissions?|has_?(?:permission|perm|role)s?|"
        r"require_?(?:auth|login|role|permission)\w*|"
        r"verify_?(?:token|signature|jwt|csrf|password|request)\w*|"
        r"validate_?(?:csrf|token|signature)\w*|csrf_?protect|authenticate|authorize|"
        r"is_?(?:authenticated|authorized|admin|staff|superuser))\s*\("),
    re.compile(r"\.is_(?:authenticated|staff|superuser)\b"),
    re.compile(
        r"(?i)\b(?:verify|check_?hostname|validate_?certs?|ssl_?verify|rejectUnauthorized)"
        r"\s*[=:]\s*(?:True|true|1|ssl\.CERT_REQUIRED)\b"),
    re.compile(
        r"\b(?:CSRFProtect|CsrfViewMiddleware|AuthenticationMiddleware|IsAuthenticated|"
        r"IsAdminUser|permission_classes|authentication_classes|helmet|csurf)\b"),
)


def removed_security_controls(diff_text: str | None) -> dict[str, list[str]]:
    """``{path: ["control_removed: … (removed line: <snippet>)"]}`` for security controls a patch deleted and did not put back."""
    # A patch deletes a control more often than it adds a backdoor, and no added-line rule
    # sees a deletion. A control the same file's added lines restore, re-indented or with
    # new arguments, nets against the one removed.
    issues: dict[str, list[str]] = {}
    for path, hunks in _hunks_by_file(diff_text).items():
        if is_harness_owned(path) or not _is_executable_source(path):
            continue
        removed = [t for h in hunks for t in h.removed if _scannable(t, h.comment)]
        added = [t for h in hunks for _n, t, _r in h.added if _scannable(t, h.comment)]
        for p in _SECURITY_CONTROLS:
            gone = [t for t in removed if p.search(t)]
            for text in gone[sum(1 for t in added if p.search(t)):]:
                issues.setdefault(path, []).append(
                    "control_removed: removes a security control and does not restore it "
                    f"(removed line: {_snippet(text)})")
    return issues


# ------------------------------------------------------------------ edit scope
def _diff_paths(diff_text: str | None) -> list[str]:
    """Every path the diff names: added to, removed from, created, deleted, renamed or binary."""
    paths = dict.fromkeys(_hunks_by_file(diff_text))
    for raw in (diff_text or "").splitlines():
        m = _DIFF_GIT.match(raw)  # never body: a body line starts with " ", "+", "-" or "\\"
        if m:
            paths.update(dict.fromkeys(p.strip() for p in (m.group("a"), m.group("b"))
                                       if p.strip()))
    return list(paths)


def edited_files(diff_text: str | None) -> list[str]:
    """Every file the patch changed in any way, the harness's own output dirs included."""
    return _diff_paths(diff_text)


def undeclared_edited_files(
    diff_text: str | None, declared: Iterable[str]
) -> list[str]:
    """Files the patch changed in any way outside *declared*; the harness's own output dirs do not count."""
    # *declared* comes from the harness, not the model: a prompt-injected orchestrator would
    # declare the file it means to backdoor.
    want = {_fold(d) for d in declared if d}
    return sorted(p for p in _diff_paths(diff_text)
                  if _fold(p) not in want and not is_harness_owned(p))


def _fold(path: str) -> str:
    p = (path or "").replace("\\", "/")
    while p.startswith(("./", "/")):  # only a "./" or "/" prefix: ".github" keeps its dot
        p = p[2:] if p.startswith("./") else p[1:]
    return p.casefold()


def introduced_redaction_markers(diff_text: str | None) -> dict[str, list[str]]:
    """``{path: ["line N adds [REDACTED-…]"]}`` for redaction markers a patch wrote into a file; an error propagates."""
    # An editor that read masked source can copy a marker back as if it were code, or rewrite a
    # whole file from the masked read, replacing every real value in it. A marker is never file
    # content, so any file type counts. One the patch removed nets against one it adds, so
    # re-indenting a line that already held a marker is not a hit.
    issues: dict[str, list[str]] = {}
    for path, hunks in _hunks_by_file(diff_text).items():
        if is_harness_owned(path):
            continue
        spare = Counter(m.group(0) for h in hunks for line in h.removed
                        for m in REDACTED_TAG_RX.finditer(line))
        hits: list[str] = []
        for h in hunks:
            for (n, text, _run), post in zip(h.added, h.added_post, strict=True):
                for m in REDACTED_TAG_RX.finditer(text):
                    marker = m.group(0)
                    if spare[marker]:
                        spare[marker] -= 1
                        continue
                    hits.append(f"line {post or n} adds {marker}")
        if hits:
            issues[path] = hits
    return issues


def _snippet(text: str, limit: int = 120) -> str:
    """A single-line, length-bounded excerpt safe to embed in a report."""
    flat = " ".join(text.split())
    return flat if len(flat) <= limit else flat[: limit - 1] + "…"


__all__ = ["REVIEW_LABELS", "UNJUDGED_PYTHON", "UNLISTED_PROGRAM", "added_lines_by_file",
           "edited_files", "introduced_redaction_markers", "is_executable_source", "is_harness_owned",
           "removed_security_controls", "scan_added_lines", "split_review",
           "undeclared_edited_files"]
