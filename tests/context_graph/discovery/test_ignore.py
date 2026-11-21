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

from vvaharness.context_graph_sdk.discovery import GitIgnoreMatcher, parse_ignore_lines


def matcher(*lines: str) -> GitIgnoreMatcher:
    return GitIgnoreMatcher(tuple(lines))


def test_parse_ignore_lines_drops_comments_and_blanks() -> None:
    parsed = parse_ignore_lines("# comment\n\n  \nbuild/\r\n!keep.log\n")
    assert parsed == ("build/", "!keep.log")


def test_basename_pattern_matches_at_any_depth() -> None:
    ignore = matcher("*.png")
    assert ignore.matches("logo.png", is_dir=False)
    assert ignore.matches("assets/deep/logo.png", is_dir=False)
    assert not ignore.matches("logo.png.txt", is_dir=False)


def test_negation_last_match_wins() -> None:
    ignore = matcher("*.log", "!important.log")
    assert ignore.matches("debug.log", is_dir=False)
    assert not ignore.matches("important.log", is_dir=False)
    assert not ignore.matches("nested/important.log", is_dir=False)
    reordered = matcher("!important.log", "*.log")
    assert reordered.matches("important.log", is_dir=False)


def test_directory_only_pattern() -> None:
    ignore = matcher("build/")
    assert ignore.matches("build", is_dir=True)
    assert ignore.matches("nested/build", is_dir=True)
    assert ignore.matches("build/output.txt", is_dir=False)
    assert not ignore.matches("build", is_dir=False)


def test_anchored_pattern_only_matches_from_root() -> None:
    ignore = matcher("/docs")
    assert ignore.matches("docs", is_dir=True)
    assert not ignore.matches("nested/docs", is_dir=True)


def test_slash_pattern_is_anchored() -> None:
    ignore = matcher("src/generated")
    assert ignore.matches("src/generated", is_dir=True)
    assert ignore.matches("src/generated/a.go", is_dir=False)
    assert not ignore.matches("other/src/generated", is_dir=True)


def test_double_star_patterns() -> None:
    ignore = matcher("a/**/b")
    assert ignore.matches("a/b", is_dir=True)
    assert ignore.matches("a/x/b", is_dir=True)
    assert ignore.matches("a/x/y/b", is_dir=True)
    assert not ignore.matches("a/x/c", is_dir=True)
    leading = matcher("**/temp")
    assert leading.matches("temp", is_dir=True)
    assert leading.matches("x/y/temp", is_dir=True)


def test_question_mark_and_class() -> None:
    ignore = matcher("file?.txt", "data[0-9].csv")
    assert ignore.matches("file1.txt", is_dir=False)
    assert not ignore.matches("file12.txt", is_dir=False)
    assert ignore.matches("data5.csv", is_dir=False)
    assert not ignore.matches("dataX.csv", is_dir=False)


def test_matched_directory_ignores_contents() -> None:
    ignore = matcher("node_modules/")
    assert ignore.matches("node_modules/pkg/index.js", is_dir=False)
    assert ignore.matches("web/node_modules/pkg", is_dir=True)
