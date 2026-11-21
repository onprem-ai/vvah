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

"""Smoke test: every package module imports cleanly, and every name in its ``__all__`` resolves."""
import importlib
from pathlib import Path

import vvaharness


def _iter_vvaharness_modules():
    # The Docker sandbox backend imports the optional `docker` SDK at module top; when it is
    # not installed, skip that subpackage rather than report an environmental import failure.
    try:
        importlib.import_module("docker")
        have_docker = True
    except ImportError:
        have_docker = False
    # rglob, not pkgutil.walk_packages: walk_packages skips namespace packages such as pipeline/stages
    root = Path(vvaharness.__file__).parent
    for path in sorted(root.rglob("*.py")):
        parts = path.relative_to(root.parent).with_suffix("").parts
        name = ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
        if not have_docker and name.startswith("vvaharness.backends.sandbox.docker"):
            continue
        yield name


def test_all_modules_import():
    failed = []
    for name in _iter_vvaharness_modules():
        try:
            importlib.import_module(name)
        except Exception as e:  # noqa: BLE001
            failed.append(f"{name}: {e}")
    assert not failed, "import failures:\n" + "\n".join(failed)


def test_every_name_in_all_resolves():
    stale = []
    for name in _iter_vvaharness_modules():
        module = importlib.import_module(name)
        stale += [f"{name}.{n}" for n in getattr(module, "__all__", ()) if not hasattr(module, n)]
    assert not stale, "names in __all__ that do not resolve:\n" + "\n".join(stale)
