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

from __future__ import annotations

from vvaharness.context_graph_sdk.analysis.entry_points import (
    entry_point_score,
    heuristic_label,
    is_command_dir,
)


def test_score_zero_without_outgoing_calls() -> None:
    score = entry_point_score("main", "go", True, 3, 0)
    assert score.score == 0.0
    assert score.reasons == ("no-outgoing-calls",)


def test_exported_entry_pattern_and_framework_multiply() -> None:
    plain = entry_point_score("worker", "go", False, 1, 4)
    assert plain.score == 2.0 and plain.reasons == ()
    exported = entry_point_score("worker", "go", True, 1, 4)
    assert exported.score == 4.0 and exported.reasons == ("exported",)
    entry = entry_point_score("main", "go", True, 1, 4)
    assert entry.score == 6.0
    assert entry.reasons == ("exported", "entry-pattern")
    framework = entry_point_score("main", "go", True, 1, 4, "api/server.go")
    assert framework.score == 9.0
    assert "framework:api-handler" in framework.reasons


def test_utility_pattern_dampens_and_language_patterns_boost() -> None:
    utility = entry_point_score("getConfig", "typescript", False, 0, 2)
    assert utility.reasons == ("utility-pattern",)
    assert utility.score == 2 * 0.3
    hook = entry_point_score("useState", "typescript", False, 0, 2)
    assert hook.reasons == ("entry-pattern",)
    rest = entry_point_score("get_users", "python", False, 0, 2)
    assert rest.reasons == ("entry-pattern",)


def test_heuristic_labels_match_documented_rules() -> None:
    assert heuristic_label("main") == "Application entry point"
    assert heuristic_label("TestHandler") == "Test flow"  # test wins over handler
    assert heuristic_label("handleRequest") == "Request handler"
    # "NewServer" hits the earlier Server rule ("serve"); rule order governs.
    assert heuristic_label("NewServer") == "Server"
    assert heuristic_label("NewClient") == "Create operation"
    assert heuristic_label("reconcileState") == "Synchronization"
    assert heuristic_label("mysterious") == "Execution flow"


def test_command_directory_detection() -> None:
    assert is_command_dir("cmd/server/main.go")
    assert is_command_dir("herr/cli/tool.py")
    assert not is_command_dir("core/engine.go")
    assert not is_command_dir("")
