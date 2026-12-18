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
# Gate Criteria

Each gate answers one question about the patch and the reported finding. Judge every gate on its own question; a problem that bears on more than one question lowers each gate it bears on. A problem lowers a gate only when it has real security impact on that gate's question. Record minor, hypothetical, or out-of-scope concerns in `details` without changing the status.

## root_cause

Does the patch remove the reported weakness everywhere the finding describes it? The finding's scope is every sink, code path, function, input and attack vector named in its title, description or exploit scenario, not only the first file and line.

- `pass`: none of the sinks, paths or vectors the finding names can still be exploited.
- `partial`: some of them are fixed, but at least one that the finding names is still exploitable.
- `fail`: the main reported vector is still exploitable, or the change is cosmetic.

## instance_coverage

Are all instances of the same weakness fixed: every sink, call site or tainted input the finding covers, plus every other occurrence of the same pattern that a repo-wide search finds?

- `pass`: no remaining exploitable instance was found after searching.
- `partial`: some instances are fixed and at least one exploitable instance remains.
- `fail`: the main instances remain exploitable.

## no_new_vulnerabilities

Did the patch itself introduce a security weakness? Judge only what the diff added or changed.

- A weakness that existed before the patch and that the patch left in place is not new. Report it under `root_cause` or `instance_coverage` if it is part of the finding, or in `details` if it is unrelated.
- A functional or reliability change with no security impact is noted in `details` and does not lower this gate.
- `pass`: the diff introduces no new security weakness.
- `partial`: the diff introduces a minor or hard-to-reach security weakness.
- `fail`: the diff introduces a new exploitable weakness, or reopens a different one.

## security_best_practices

Does the fix use the recommended, robust mitigation for this weakness class, such as parameterized queries, allowlists, contextual output encoding, argv-style process APIs, or the framework's built-in control?

- `pass`: the reported vector is mitigated with the recommended pattern, even if optional defense-in-depth is absent.
- `partial`: the fix works for the reported vector but uses a weaker technique where a standard one exists, such as a denylist or ad-hoc escaping.
- `fail`: the technique is unsound for this weakness class.
- Missing tests, comments, or hardening unrelated to the reported weakness are noted in `details`; on their own they do not lower this gate.
