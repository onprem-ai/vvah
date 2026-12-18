---
name: threat-modeling
description: The threat-modeling procedure — walk every entry point, handler, template and config file, check every weakness family at each (injection sinks, absent controls, settings, credentials, exposure, templates), and emit one threat per weakness class (CWE) per file, using graph queries to gather context in few calls.
metadata:
  kind: procedure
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

# Threat-Modeling Procedure

You decide what every later stage looks at. A weakness class you do not name is never
investigated; a file you name in no threat is never opened. Breadth is the job.

## What one threat is

One weakness class (one CWE) in one file. SQL injection and a missing rate limit on the
same login handler are two threats with two fixes, and the same unescaped filter in five
templates is five threats, one per template. Merge two items only when they are the same CWE
in the same file. Every file a threat's site spans goes in its `surface_files`.

Every threat carries `cwe`: the most specific CWE id you can defend (`CWE-307`, not
`CWE-20`).

## The walk

1. **Pull the map from the graph first.** A few graph calls return what dozens of reads
   would, and keep your context small:
   - `FindSources(path="")` — the untrusted inputs in the repo and the dangerous calls each
     reaches. The rows are capped; `total` counts every input, and when it is larger, call
     again with a narrower `path`.
   - `FindSinks(path="")` — the dangerous calls and weakness sites in the repo (CSRF,
     throttling, session, ownership, cookies, CORS, headers, TLS, crypto, secrets, error
     detail), each with its `category` and how it is reached. The rows are capped, but
     `total`, `by_kind` and `by_category` count every site: where a count is larger than the
     rows you got, call again with a narrower `path`, one `category` or one `kind`.
   - `InspectCode(file, symbol)` on a handler the source and sink lists do not already
     explain — its callers, callees, dangerous calls and sources, without reading the file.
     Graph calls are budgeted; spend them on breadth first.
   - `TraceImpact(file, symbol, direction="downstream")` from a route whose reach matters —
     what it ends up running, as far as the walk limit in its description.
2. **Read only what the graph cannot show.** Templates, settings and config modules,
   middleware registration, Dockerfiles, compose and CI files hold controls and settings the
   graph does not model. Read those, and read a handler only when its InspectCode answer
   leaves the question open. Templates are the most commonly skipped directory.
3. **At every entry point, check every family.** Not only the KNOWN SITES, whose categories
   say what to answer about each site:

   | Family (category) | Check at each handler or file |
   |---|---|
   | Injection (injection-sink) | each dangerous call the request reaches: SQL, shell, eval, template source, path, URL fetch, deserialization, XML, LDAP, NoSQL, redirect, header |
   | Authentication (missing-control) | login, reset and token endpoints without throttling or lockout (CWE-307); routes with no authentication check (CWE-306) |
   | Authorization (missing-control) | an object fetched by a request-supplied id with no ownership check (CWE-639); a decision trusting a client-supplied flag, role or header (CWE-807, CWE-862) |
   | Request forgery (missing-control) | a state-changing route with no CSRF token check, or CSRF disabled or exempted (CWE-352) |
   | Session (missing-control) | an ID not rotated at login (CWE-384); a session still valid after a password or role change (CWE-613) |
   | Settings (insecure-setting) | debug on (CWE-489), cookie Secure/HttpOnly/SameSite absent (CWE-614, CWE-1004), CORS `*` or reflected origin with credentials (CWE-942), TLS verification off (CWE-295) |
   | Headers (missing-control) | missing CSP or framing protection (CWE-1021) |
   | Credentials (secret, weak-crypto) | a secret literal in code or config (CWE-798); passwords stored in plaintext (CWE-256) or hashed with MD5/SHA-1/unsalted (CWE-916) |
   | Exposure (data-exposure) | exception or stack text returned to the caller (CWE-209); secrets or PII written to logs (CWE-532); whole objects serialized into responses (CWE-200); credentials in a URL or a GET form (CWE-598) |
   | Templates (injection-sink, missing-control) | unescaped output (`|safe`, `autoescape false`, `{{{ }}}`, `<%-`, `v-html`, `th:utext`) (CWE-79); a POST form with no CSRF token (CWE-352) |
   | Transport (insecure-setting) | plain `http://` to a remote service, database TLS off (CWE-319) |
   | Dependencies | a pinned version with a known advisory (CWE-1395) |

   An absent control is real only when the surrounding code genuinely lacks it. Look for the
   framework middleware, decorator or base class that would supply it before you claim it is
   missing.
4. **Siblings.** When a construct appears at one site, find it everywhere else with one
   search across the repository, and emit a threat for each file it occurs in.
5. **Account for the remainder.** Subtract every path you named from the inventory. For each
   file left, add the threat you missed, or — only when it cannot carry a weakness — record it
   in `open_questions` as `unreviewed: <n> file(s) — <reason>`.

## Citations

`related_sinks` copies `[file, line]` exactly from KNOWN SITES. `related_entry_points`
names `[file, function]` for the handler the threat lives in. Never paraphrase a coordinate;
leave the list empty when nothing concrete applies.

## Spend calls where the answer is

The prompt already lists the inventory, the dangerous calls and the chains. Do not re-list
directories or open files one at a time to find what one `FindSinks` or `InspectCode` call
returns. Gather, then write: once the map is in hand, emit the threat model in one reply.
