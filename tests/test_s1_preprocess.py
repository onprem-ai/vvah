# Copyright 2026 Visa, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Unit tests for the pure helpers in s1_preprocess.

These cover the deterministic, offline pieces: exclusion-set resolution,
the root-relative ``**`` glob predicate, config-shape dedup helpers, the
config-secret/insecure safety nets, the qualified-name split, and the repo walk's
unconditional off-root-symlink containment. No network, no LLM, no subprocess.
"""
from __future__ import annotations

import types

import pytest

from vvaharness.pipeline.stages import s1_preprocess as s1
from vvaharness.scope import (
    _DEFAULT_EXCLUDE_DIRS,
    _DEFAULT_EXCLUDE_EXTS,
    _DEFAULT_EXCLUDE_GLOBS,
    _exclusion_sets,
    _flatten_keys,
    _norm_rel,
    _rep_score,
    _shape_hash,
    _suspicious_set,
    glob_hit,
    resolve_inventory_path,
)


def _step1(**kw):
    """A minimal stand-in for cfg.step1 — only attributes accessed via
    getattr(..., None) matter, so a SimpleNamespace is enough."""
    return types.SimpleNamespace(**kw)


def _cfg(step1):
    return types.SimpleNamespace(step1=step1)


def test_exclusion_sets_defaults_present_and_lowercased():
    dirs, exts, globs = _exclusion_sets(_cfg(_step1()))
    # built-in dirs are lower-cased
    assert "node_modules" in dirs
    assert "tests" in dirs
    assert "checkpoints" in dirs
    # built-in exts and globs survive
    assert ".png" in exts
    assert "**/test_*.py" in globs
    assert "**/LICENSE" in globs
    # spec/specs intentionally NOT excluded as a dir
    assert "spec" not in dirs
    assert "specs" not in dirs


def test_exclusion_sets_appends_config_values_and_lowercases_dirs():
    step1 = _step1(
        exclude_dirs=["MyVendorDir"],
        exclude_exts=[".weird"],
        exclude_globs=["**/*.custom"],
    )
    dirs, exts, globs = _exclusion_sets(_cfg(step1))
    # user dir is lower-cased and unioned with defaults
    assert "myvendordir" in dirs
    assert "node_modules" in dirs
    assert ".weird" in exts
    assert ".png" in exts
    # user globs are appended (defaults still first)
    assert globs[0] == _DEFAULT_EXCLUDE_GLOBS[0]
    assert "**/*.custom" in globs


def test_exclusion_sets_none_config_is_safe():
    # exclude_* explicitly None must not blow up (the `or []` guards it)
    step1 = _step1(exclude_dirs=None, exclude_exts=None, exclude_globs=None)
    dirs, exts, globs = _exclusion_sets(_cfg(step1))
    assert dirs == {d.lower() for d in _DEFAULT_EXCLUDE_DIRS}
    assert exts == _DEFAULT_EXCLUDE_EXTS
    assert globs == list(_DEFAULT_EXCLUDE_GLOBS)


def test_glob_hit_matches_nested_path():
    globs = ["**/test_*.py"]
    assert glob_hit("pkg/sub/test_foo.py", globs) == "**/test_*.py"


def test_glob_hit_matches_root_file_via_double_star():
    # The whole point of the helper: a ROOT-level file must also match a
    # `**/x` pattern even though fnmatch's `**` normally requires a slash.
    globs = ["**/LICENSE"]
    assert glob_hit("LICENSE", globs) == "**/LICENSE"


def test_glob_hit_root_test_file_excluded():
    globs = list(_DEFAULT_EXCLUDE_GLOBS)
    assert glob_hit("test_main.py", globs) == "**/test_*.py"


def test_glob_hit_no_match_returns_none():
    globs = ["**/test_*.py", "**/LICENSE"]
    assert glob_hit("src/app/handler.py", globs) is None


def test_glob_hit_returns_first_matching_glob():
    # Both could conceptually match a name; the first in iteration order wins.
    globs = ["**/*.spec.ts", "**/handler.ts"]
    assert glob_hit("a/b/handler.ts", globs) == "**/handler.ts"


def test_glob_hit_direct_pattern_without_double_star():
    # A bare (non-`**/`) pattern matches via full-path fnmatch. Note fnmatch's
    # `*` is NOT path-segment-aware, so it spans `/` too.
    globs = ["src/*.py"]
    assert glob_hit("src/main.py", globs) == "src/*.py"
    # A path that does not share the `src/...py` shape is not matched.
    assert glob_hit("lib/main.py", globs) is None


def test_norm_rel_strips_backslashes_and_dot_slash():
    assert _norm_rel("repo", "./a\\b/c.py") == "a/b/c.py"


def test_norm_rel_strips_repo_root_prefix():
    assert _norm_rel("myrepo", "myrepo/src/app.py") == "src/app.py"


def test_norm_rel_passthrough_when_no_prefix():
    assert _norm_rel("myrepo", "other/app.py") == "other/app.py"


def test_norm_rel_empty():
    assert _norm_rel("repo", "") == ""


@pytest.mark.parametrize("emitted", [
    "requests/api.py", "/requests/api.py", "./requests/api.py",
    "requests/requests/api.py", "requests\\api.py",
])
def test_resolve_inventory_path_keeps_correct_spelling_under_colliding_relative_root(emitted):
    # A repo dir named like its top-level package: `_norm_rel("requests", "requests/api.py")`
    # is `api.py`, so a blind root strip would reject the model's CORRECT spelling.
    assert resolve_inventory_path("requests", emitted, {"requests/api.py"}) == "requests/api.py"


def test_resolve_inventory_path_virtual_root_beats_colliding_absolute_root():
    # deepagents' vfs `/app/views.py` under a Docker-style repo_root `/app` with an `app/` dir
    assert resolve_inventory_path("/app", "/app/views.py", {"app/views.py"}) == "app/views.py"


def test_resolve_inventory_path_misses_return_norm_form_and_stay_out_of_scope():
    inv = {"a.py", "app/views.py"}
    assert resolve_inventory_path("/nonexistent-repo", "/etc/passwd", inv) == "etc/passwd"
    # Basename-only and case variants are deliberately NOT resolved (wrong-file risk)
    for miss in ("../../etc/passwd", "ghost.py", "views.py", "App/Views.py", ""):
        assert resolve_inventory_path("/nonexistent-repo", miss, inv) == miss
        assert miss not in inv


def test_resolve_inventory_path_first_hit_wins_raw_before_root_strip():
    # Tie-break pin: when the raw spelling and the root-stripped spelling are BOTH inventory
    # entries, the model's own spelling wins; the string alone cannot tell the two apart.
    inv = {"views.py", "app/views.py"}
    assert resolve_inventory_path("/app", "/app/views.py", inv) == "app/views.py"
    assert resolve_inventory_path("/app", "views.py", inv) == "views.py"


def test_resolve_inventory_path_without_an_inventory_strips_only_the_virtual_root():
    # No inventory = nothing to resolve against; a root strip here could only rewrite a
    # correct path into a wrong one (the gates downstream stand down on an empty inventory),
    # but a virtual-root `/x` must still lose its slash or FileCache refuses it as absolute.
    assert resolve_inventory_path("requests", "requests/api.py", set()) == "requests/api.py"
    assert resolve_inventory_path("requests", ".\\requests/api.py", ()) == "requests/api.py"
    assert resolve_inventory_path("/srv/repo", "/src/app.py", ()) == "src/app.py"


def test_resolve_inventory_path_strips_repo_name_prefix_under_an_absolute_root():
    # `_norm_rel` strips only the root as spelled, so `myrepo/src/app.py` used to resolve
    # with `--repo myrepo` but not with `--repo /srv/myrepo`; raw-first keeps a real `app/` dir safe.
    assert resolve_inventory_path("/srv/myrepo", "myrepo/src/app.py", {"src/app.py"}) == "src/app.py"
    assert resolve_inventory_path("/srv/app", "app/views.py", {"app/views.py"}) == "app/views.py"


def test_resolve_prefixed_hit_wins_over_colliding_root():
    # Before: normalised to `api.py`, then ambiguous across two top dirs -> (None, True).
    assert s1._resolve_scope_path("requests/api.py", "requests",
                                  {"requests/api.py", "other/api.py"},
                                  ["other", "requests"]) == ("requests/api.py", False)


# repo_root="app" with two repos sharing src/config.py; only repo-a has util.py.
_KEEP = {"repo-a/src/config.py", "repo-b/src/config.py", "repo-a/src/util.py"}
_TOPS = ["repo-a", "repo-b"]


def test_resolve_exact_prefixed_hit():
    # A correctly-qualified path resolves directly, never touching the fallback.
    assert s1._resolve_scope_path("repo-b/src/config.py", "app", _KEEP, _TOPS) \
        == ("repo-b/src/config.py", False)


def test_resolve_unprefixed_unique_match():
    # Exists under exactly ONE top dir -> resolved, not ambiguous.
    assert s1._resolve_scope_path("src/util.py", "app", _KEEP, _TOPS) \
        == ("repo-a/src/util.py", False)


def test_resolve_unprefixed_ambiguous_is_dropped_not_guessed():
    # Exists under BOTH repos -> must NOT bind to the alphabetically-first repo.
    hit, amb = s1._resolve_scope_path("src/config.py", "app", _KEEP, _TOPS)
    assert hit is None and amb is True
    assert hit != "repo-a/src/config.py"     # the old silent-first-match bug


def test_resolve_no_match():
    assert s1._resolve_scope_path("src/missing.py", "app", _KEEP, _TOPS) \
        == (None, False)


def test_resolve_single_repo_top_dir_ambiguity():
    # Same defect/fix in single-repo mode: bare name under src/ AND lib/.
    keep = {"src/config.py", "lib/config.py", "src/only.py"}
    tops = ["lib", "src"]
    assert s1._resolve_scope_path("config.py", "repo", keep, tops) == (None, True)
    assert s1._resolve_scope_path("only.py", "repo", keep, tops) \
        == ("src/only.py", False)


def test_flatten_keys_nested_dict():
    obj = {"a": {"b": 1, "c": 2}, "d": 3}
    assert set(_flatten_keys(obj)) == {"a.b", "a.c", "d"}


def test_flatten_keys_list_uses_bracket_marker():
    obj = {"items": [{"x": 1}, {"y": 2}]}
    keys = set(_flatten_keys(obj))
    assert keys == {"items[].x", "items[].y"}


def test_flatten_keys_scalar_returns_prefix():
    assert _flatten_keys("scalar", prefix="root") == ["root"]


def test_shape_hash_same_yaml_shape_different_values_equal():
    a = "host: prod.example.com\nport: 443\n"
    b = "host: stage.example.test\nport: 8080\n"
    ha = _shape_hash(a, ".yaml")
    hb = _shape_hash(b, ".yaml")
    assert ha is not None and ha == hb


def test_shape_hash_different_keys_differ():
    a = "host: x\nport: 1\n"
    b = "host: x\ntimeout: 1\n"
    assert _shape_hash(a, ".yaml") != _shape_hash(b, ".yaml")


def test_shape_hash_json_value_insensitive():
    a = '{"a": {"b": 1}}'
    b = '{"a": {"b": 999}}'
    ha = _shape_hash(a, ".json")
    assert ha is not None
    assert ha == _shape_hash(b, ".json")


def test_shape_hash_invalid_json_returns_none():
    assert _shape_hash("{not valid json", ".json") is None


def test_shape_hash_empty_returns_none():
    assert _shape_hash("", ".yaml") is None


def test_shape_hash_ini_sections():
    text = "[server]\nhost = a\nport = 1\n"
    h = _shape_hash(text, ".ini")
    assert h is not None
    # same structure, different values -> same hash
    text2 = "[server]\nhost = z\nport = 9\n"
    assert h == _shape_hash(text2, ".ini")


def test_shape_hash_env_kv_lines():
    a = "FOO=1\nBAR=two\n"
    b = "FOO=9\nBAR=other\n"
    ha = _shape_hash(a, ".env")
    assert ha is not None and ha == _shape_hash(b, ".env")


def test_suspicious_set_detects_literal_password():
    text = "password: hunter2supersecret\n"
    hits = _suspicious_set(text, want_secret=True, want_insecure=False)
    assert any(h.startswith("secret:") for h in hits)


def test_suspicious_set_skips_templated_secret():
    # ${VAR} / {{var}} / vault: references are NOT real credential material.
    for templated in (
        "password: ${DB_PASS}\n",
        "password: {{db_pass}}\n",
        "password: vault:secret/data/db\n",
    ):
        hits = _suspicious_set(templated, want_secret=True, want_insecure=False)
        assert not any(h.startswith("secret:") for h in hits), templated


def test_suspicious_set_detects_aws_access_key():
    text = "key = AKIAIOSFODNN7EXAMPLE\n"
    hits = _suspicious_set(text, want_secret=True, want_insecure=False)
    assert any(h.startswith("secret:") for h in hits)


def test_suspicious_set_detects_insecure_value():
    text = "ssl_verify: false\n"
    hits = _suspicious_set(text, want_secret=False, want_insecure=True)
    assert any(h.startswith("insecure:") for h in hits)


def test_suspicious_set_respects_flags():
    text = "password: hunter2supersecret\nssl_verify: false\n"
    # both off -> nothing
    assert _suspicious_set(text, want_secret=False, want_insecure=False) == set()
    # only secret
    only_sec = _suspicious_set(text, want_secret=True, want_insecure=False)
    assert only_sec and all(h.startswith("secret:") for h in only_sec)


def test_promotion_reason_names_the_key_never_the_value():
    """The "promoted" reason reaches the report appendix and the run
    manifest, where an 80-char verbatim capture beats the write-boundary
    redactor's keyword anchoring — so it must reference the KEY/rule only."""
    from vvaharness.scope.configs import _promotion_reason
    hit = sorted(_suspicious_set("password: hunter2supersecret\n",
                                 want_secret=True, want_insecure=False))[0]
    reason = _promotion_reason(hit)
    assert reason == "secret key: password"
    assert "hunter2supersecret" not in reason
    # Bare-token rules have no key — the reason names the rule family only.
    bare = sorted(_suspicious_set("AKIAIOSFODNN7EXAMPLE\n",
                                  want_secret=True, want_insecure=False))[0]
    assert "AKIA" not in _promotion_reason(bare)
    pem = _promotion_reason("secret:-----BEGIN RSA PRIVATE KEY----- MIIEow")
    assert pem == "secret: private-key block" and "MIIEow" not in pem
    assert _promotion_reason(
        "insecure:ssl_verify: false") == "insecure key: ssl_verify"


def test_rep_score_prod_beats_other():
    prod = _rep_score("svc/prod/config.yml", 100)
    other = _rep_score("svc/dev/config.yml", 100)
    assert prod < other  # lower tuple sorts first => chosen as representative


def test_rep_score_stage_between_prod_and_other():
    prod = _rep_score("svc/prod/c.yml", 10)
    stage = _rep_score("svc/staging/c.yml", 10)
    other = _rep_score("svc/dev/c.yml", 10)
    assert prod < stage < other


def test_rep_score_larger_file_preferred_within_same_env():
    big = _rep_score("svc/prod/c.yml", 5000)
    small = _rep_score("svc/prod/c.yml", 10)
    assert big < small  # -size makes larger sort first


def test_q_join_and_split_roundtrip():
    q = s1.q_join("a/b/File.java", "method")
    assert q == "a/b/File.java::method"
    assert s1.q_split(q) == ("a/b/File.java", "method")
    assert s1.q_file(q) == "a/b/File.java"
    assert s1.q_name(q) == "method"


def test_q_split_unqualified_name():
    assert s1.q_split("bareName") == ("", "bareName")
    assert s1.q_file("bareName") == ""
    assert s1.q_name("bareName") == "bareName"


def test_q_split_uses_rpartition_last_sep():
    # File path itself contains no QSEP, but ensure rpartition picks last sep.
    q = "pkg::sub::fn"
    assert s1.q_split(q) == ("pkg::sub", "fn")


def test_walk_repo_drops_offroot_symlink_keeps_intree(tmp_path):
    """A symlinked file whose target resolves OUTSIDE the repo is dropped
    (and recorded), while an in-tree symlink (e.g. a monorepo link) is kept —
    closing the off-host read without losing legitimate coverage."""
    from pathlib import Path
    secret = tmp_path / "secret.txt"          # lives OUTSIDE the repo
    secret.write_text("host-only data", encoding="utf-8")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    try:
        Path(repo / "link_in.py").symlink_to(repo / "a.py")     # in-tree → keep
        Path(repo / "link_out.txt").symlink_to(secret)          # off-root → drop
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted on this platform")

    out, excluded = s1._walk_repo(str(repo), _cfg(_step1(max_file_kb=1024)))

    assert "a.py" in out
    assert "link_in.py" in out                 # in-tree symlink preserved
    assert "link_out.txt" not in out           # off-root symlink not scanned
    assert "link_out.txt" in (excluded.get("symlinks") or {})   # and audited


def test_walk_repo_offroot_symlink_dropped_even_with_follow_symlinks_true(tmp_path):
    """The off-root containment guard is UNCONDITIONAL: setting
    step1.follow_symlinks: true (e.g. via a shared/CI config) must NOT re-open
    host-file reads through a committed off-repo symlink. In-tree links are still
    followed. Regression guard for the disclosure path."""
    from pathlib import Path
    secret = tmp_path / "secret.txt"           # lives OUTSIDE the repo
    secret.write_text("host-only data", encoding="utf-8")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    try:
        Path(repo / "link_in.py").symlink_to(repo / "a.py")     # in-tree → keep
        Path(repo / "link_out.txt").symlink_to(secret)          # off-root → drop
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted on this platform")

    out, excluded = s1._walk_repo(
        str(repo), _cfg(_step1(max_file_kb=1024, follow_symlinks=True)))

    assert "a.py" in out
    assert "link_in.py" in out                 # in-tree symlink still followed
    assert "link_out.txt" not in out           # off-root STILL dropped despite flag
    assert "link_out.txt" in (excluded.get("symlinks") or {})   # and audited


def test_walk_repo_drops_intree_symlink_to_excluded_target(tmp_path):
    """An in-root link is judged by its target too: a link to a file under an
    excluded dir or with an excluded extension stays out of the inventory,
    recorded under its own bucket."""
    from pathlib import Path
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "node_modules" / "pkg").mkdir(parents=True)
    (repo / "node_modules" / "pkg" / "file.js").write_text("x\n", encoding="utf-8")
    (repo / "key.pem").write_text("-----BEGIN KEY-----\n", encoding="utf-8")
    (repo / "src" / "app.js").write_text("y\n", encoding="utf-8")
    try:
        Path(repo / "src" / "looks_normal.js").symlink_to(
            repo / "node_modules" / "pkg" / "file.js")
        Path(repo / "a.txt").symlink_to(repo / "key.pem")
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted on this platform")

    out, excluded = s1._walk_repo(
        str(repo), _cfg(_step1(max_file_kb=1024, exclude_exts=[".pem"])))

    assert out == ["src/app.js"]
    assert set(excluded["symlink_targets"]) == {"src/looks_normal.js", "a.txt"}
    assert excluded["exts"] == {".pem": 1}          # the real key.pem itself


def test_walk_repo_scans_target_dir_without_build_marker(tmp_path):
    """A directory literally named target/ with NO Maven/Gradle/Cargo/sbt/
    Leiningen marker file next to it is ordinary app code, not build output —
    it must be walked and its file scanned (regression for the false
    negative: target/ used to be excluded unconditionally)."""
    repo = tmp_path / "repo"
    (repo / "target").mkdir(parents=True)
    (repo / "target" / "app.py").write_text("x = 1\n", encoding="utf-8")

    out, excluded = s1._walk_repo(str(repo), _cfg(_step1(max_file_kb=1024)))

    assert "target/app.py" in out
    assert not excluded["dirs"]


def test_walk_repo_excludes_target_dir_next_to_pom_xml(tmp_path):
    """A target/ dir that sits next to a pom.xml (Maven build output) stays
    excluded, same as before this fix."""
    repo = tmp_path / "repo"
    (repo / "target").mkdir(parents=True)
    (repo / "pom.xml").write_text("<project/>\n", encoding="utf-8")
    (repo / "target" / "generated-manifest.txt").write_text(
        "built\n", encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "App.java").write_text("class App {}\n", encoding="utf-8")

    out, excluded = s1._walk_repo(str(repo), _cfg(_step1(max_file_kb=1024)))

    assert "target/generated-manifest.txt" not in out
    assert "src/App.java" in out
    assert "target" in excluded["dirs"]


def test_walk_repo_excludes_a_casefolded_security_scan_spelling(tmp_path):
    """A `security-scan/` dir committed under a long-s spelling (casefolds to
    the plain-ASCII name a case-insensitive volume would see) is excluded the
    same as the plain spelling, not just the literal-ASCII one."""
    repo = tmp_path / "repo"
    (repo / "ſecurity-scan").mkdir(parents=True)
    (repo / "ſecurity-scan" / "report.md").write_text("old scan\n", encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")

    out, excluded = s1._walk_repo(str(repo), _cfg(_step1(max_file_kb=1024)))

    assert "ſecurity-scan/report.md" not in out
    assert "src/app.py" in out
    assert "ſecurity-scan" in excluded["dirs"]


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-q"]))


def test_s1_seed_framework_entry_points_not_double_appended(tmp_path):
    from vvaharness.models import EntryPoint, Sink, CVE, Control

    # Minimal repo with one in-scope source file.
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "src" / "app.py").write_text("def run():\n    return 1\n", encoding="utf-8")

    seed_eps = [
        EntryPoint(file="src/app.py", function="run", kind="other", reachable_from_unauth=False),
        EntryPoint(file="src/app.py", function="route_handler", kind="framework", reachable_from_unauth=True),
    ]
    seed = types.SimpleNamespace(
        entry_points=seed_eps,
        unsafe_sinks=[Sink(file="src/app.py", line=1, function="eval", snippet="eval(x)")],
        taint_paths=[],
        taint_evidence=[],
        call_graph={},
        call_graph_files={},
        def_spans={},
        function_signatures={},
        uncertainty_edges=[],
        engine="callgraph",
        all_files=["src/app.py"],
        excluded={"dirs": {}, "exts": {}, "globs": {}, "oversize": 0},
    )

    cfg = types.SimpleNamespace(step1=types.SimpleNamespace(), _scan_progress=None)

    pkg = s1.run(
        str(tmp_path),
        cfg,
        known_cves=[CVE(id="CVE-1", summary="x", cvss=5.0, patched=False)],
        controls=[Control(kind="auth", name="gate", protects=[], notes="")],
        seed=seed,
    )

    fw = [e for e in pkg.entry_points if e.kind == "framework" and e.function == "route_handler"]
    assert len(fw) == 1


# run() — the unparseable-mapper fallback echoes raw[:500] to stderr, and the
# s1 agent READS REPOSITORY FILES, so that echo can carry a credential the
# model quoted from a config file. The echo must be redact()ed while WHOLE and
# only then cut: the key here straddles the [:500] cut, so truncating first
# bisects it and the surviving prefix matches no redaction pattern — the old
# fallback (no redact at all) printed it verbatim to the console and CI log.

def test_zero_output_writes_errlog_record(tmp_path, monkeypatch):
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "src" / "app.py").write_text("def run():\n    return 1\n",
                                             encoding="utf-8")
    records: list[tuple] = []
    monkeypatch.setattr(s1._errlog, "log",
                        lambda *a, **k: records.append((a, k)))

    cfg = types.SimpleNamespace(step1=types.SimpleNamespace(), _scan_progress=None)

    pkg = s1.run(str(tmp_path), cfg, known_cves=[], controls=[], seed=None)

    assert not pkg.modules and not pkg.entry_points and not pkg.unsafe_sinks
    reasons = [k.get("reason") for a, k in records]
    assert "s1_zero_output" in reasons
    stages = {a[0] for a, k in records}
    assert stages == {"s1"}


def test_run_registers_tool_scope_for_later_stages(tmp_path):
    # The sandboxed Read/Glob/Grep jail later stages (s2, s3, ...) use is fed
    # from s1's walked inventory.
    from vvaharness.backends.llm import tools as lt

    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "src" / "app.py").write_text("def run():\n    return 1\n",
                                             encoding="utf-8")
    cfg = types.SimpleNamespace(step1=types.SimpleNamespace(), _scan_progress=None)
    try:
        s1.run(str(tmp_path), cfg, known_cves=[], controls=[], seed=None)
        assert lt._SCOPE.get(str(tmp_path.resolve())) == frozenset({"src/app.py"})
    finally:
        lt._SCOPE.pop(str(tmp_path.resolve()), None)


def test_run_refuses_an_empty_scope(tmp_path):
    # 0 files in scope must raise, not return a package every later stage reports success over.
    from vvaharness.backends.llm import tools as lt

    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")

    cfg = types.SimpleNamespace(
        step1=types.SimpleNamespace(
            exclude_dirs=None, exclude_exts=None,
            exclude_globs=["**/*"], max_file_kb=1024,
        ),
        _scan_progress=None,
    )
    try:
        with pytest.raises(s1.EmptyScopeError) as ei:
            s1.run(str(tmp_path), cfg, known_cves=[], controls=[], seed=None)
    finally:
        lt._SCOPE.pop(str(tmp_path.resolve()), None)
    assert "0 files in scope" in str(ei.value)
    assert "--no-auto-step1" in str(ei.value)


def test_run_does_not_refuse_a_non_empty_scope(tmp_path):
    # Boundary of the guard above: one surviving file is enough to proceed.
    from vvaharness.backends.llm import tools as lt

    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")

    cfg = types.SimpleNamespace(
        step1=types.SimpleNamespace(
            exclude_dirs=None, exclude_exts=None,
            exclude_globs=None, max_file_kb=1024,
        ),
        _scan_progress=None,
    )
    try:
        pkg = s1.run(str(tmp_path), cfg, known_cves=[], controls=[], seed=None)
    finally:
        lt._SCOPE.pop(str(tmp_path.resolve()), None)
    assert pkg.all_files == ["src/app.py"]
