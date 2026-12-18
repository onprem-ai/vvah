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

"""Change-class policy: fail-closed load, dependency/security-posture
glob matching, and the force-full reason it produces."""
from __future__ import annotations

from vvaharness.diffscan.policy import (
    DEFAULT_POLICY_PATH,
    DiffPolicy,
    any_force_full,
    classify_change,
    load_policy,
    policy_sha256,
)


def test_default_policy_file_exists_and_loads():
    assert DEFAULT_POLICY_PATH.is_file()
    policy = load_policy()
    assert policy is not None
    assert len(policy.dependency_manifest) > 0
    assert len(policy.security_posture) > 0


def test_default_policy_sha256_is_stable_and_present():
    assert policy_sha256() == policy_sha256()
    assert policy_sha256() is not None


def test_missing_policy_file_fails_closed_not_open(tmp_path):
    # A missing file must return None (fail-closed), never an empty-but-valid
    # DiffPolicy that would silently read as "no change class matched."
    assert load_policy(tmp_path / "does-not-exist.yaml") is None


def test_malformed_policy_file_fails_closed(tmp_path):
    p = tmp_path / "bad.yaml"
    p.write_text("not: [valid, yaml, :::\n", encoding="utf-8")
    assert load_policy(p) is None


def test_policy_file_that_is_a_scalar_fails_closed(tmp_path):
    p = tmp_path / "scalar.yaml"
    p.write_text("just a string\n", encoding="utf-8")
    assert load_policy(p) is None


def test_dependency_manifest_glob_matches():
    policy = load_policy()
    assert classify_change("package-lock.json", policy) == "dependency_manifest"
    assert classify_change("services/api/requirements.txt", policy) == "dependency_manifest"


def test_security_posture_glob_matches():
    policy = load_policy()
    assert classify_change("config/security.yaml", policy) == "security_posture"
    assert classify_change("certs/server.pem", policy) == "security_posture"


def test_ordinary_source_file_matches_neither():
    policy = load_policy()
    assert classify_change("app/views.py", policy) is None


def test_docs_test_format_is_informational_never_force_full():
    policy = DiffPolicy(docs_test_format=("**/*.md",))
    assert classify_change("README.md", policy) is None


def test_any_force_full_returns_first_match_reason():
    policy = DiffPolicy(dependency_manifest=("**/package.json",))
    assert any_force_full(["app/views.py", "package.json"], policy) == "dependency_manifest"


def test_any_force_full_none_when_nothing_matches():
    policy = DiffPolicy(dependency_manifest=("**/package.json",))
    assert any_force_full(["app/views.py"], policy) is None


def test_any_force_full_with_none_policy_matches_nothing_itself():
    # any_force_full on a None policy must not raise or silently match --
    # the caller (plan.py) is responsible for mapping a None policy to
    # force_full_reason: "policy_unavailable" itself.
    assert any_force_full(["app/views.py"], None) is None
