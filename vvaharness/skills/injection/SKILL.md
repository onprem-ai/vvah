---
name: injection
description: "Hunt injection classes (SQL, NoSQL, OS command, LDAP, XPath, XXE, CRLF, SSTI, open redirect, path traversal, SSRF, server-emitted XSS, ReDoS) under a source/sink/no-defence hard gate."
metadata:
  kind: detection
  cwes: "CWE-89 CWE-78 CWE-77 CWE-94 CWE-90 CWE-643 CWE-611 CWE-93 CWE-113 CWE-601 CWE-22 CWE-943 CWE-1333 CWE-917 CWE-434"
---

<!--
Copyright 2026 Visa, Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
-->

# Injection Lens

Find where attacker-controlled input is merged into a downstream interpreter
without separating code from data, across every class named in this skill's
description.

HARD GATE — a finding requires ALL THREE:
  (a) a SINK that interprets its input — SQL executor, shell exec, XML parser,
      HTTP client, response writer, file open, regex compile, template render,
      redirect, header setter,
  (b) a SOURCE reachable from an external actor — request field, message body,
      file upload, CLI arg, env var, or a DB row previously written by an
      untrusted party (second-order),
  (c) NO intervening defence: no parameterisation, no allow-list, no
      context-correct escaper, no library-provided safe wrapper.
If (a)'s argument is a hardcoded literal, or nothing reaches the sink on any
path, DROP it. "We should validate this" with no sink is not a finding here.

## Sinks to sweep

Search each class across the repo, not only the unit's files: `execute`/`executescript`/`raw`
with a built string (SQL); `subprocess` with `shell=True`, `os.system`, `popen`, Perl backticks
and `qx` quotes (command); `DirContext.search` / `ldap.search_s` with a built filter (LDAP);
`DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `lxml.etree` (XXE). Every hit is
a candidate; no hit for a class is a real answer.

## What refutes a candidate

- **Literal argument.** Constant, column name from a fixed tuple, internal enum.
- **Defence in the wrong context.** HTML-escaping a value bound for JS or an
  attribute; `shlex.quote` on the binary but not its args; an allow-list on a
  different variable than the one reaching the sink; `%s` inside the query
  string (interpolation) read as `%s` with a params tuple (binding).
- **Parse-check-use mismatch.** The reverse, and a finding: code parses the URL
  or path to check host/prefix, then builds the request or `open()` from the
  raw string.
- **Second-order flow.** Taint entered on an earlier write — DB row, cache,
  config — later concatenated into a query. The call site looks clean; only
  tracing the write reveals it.
- **XXE flags.** A parser factory is vulnerable only if `disallow-doctype-decl`
  / `FEATURE_SECURE_PROCESSING` / `resolve_entities=False` is absent. Find the
  factory, then check the flag.
- **SSRF allow-list that still permits metadata** — `169.254.169.254`,
  `metadata.google.internal`, `metadata.azure.com`.
- **ReDoS input size.** Catastrophic patterns matter against unbounded input;
  on a length-capped field, LOW.
- **Zip-Slip.** `extractall` counts only with unvalidated member names on an
  attacker-supplied archive.

## ENUMERATION RULE (CRITICAL — do not skip)

Every distinct sink is its own finding, with its own class (SQLi / CMDi /
SSRF / …), file, line, source, and sink. Three raw SQL builders across two
files are three findings; one SSRF plus one path traversal in one handler are
two. Never collapse them into an omnibus "input validation missing" — each sink
has its own exploitability and its own fix location.
