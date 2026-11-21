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

"""Minimal persistent worker used by the context-graph IPC regression tests."""

from __future__ import annotations

import os
import pickle
import sys

from vvaharness.context_graph_sdk._process import FrameReader, FrameWriter


def main() -> None:
    requests = FrameReader(sys.stdin.buffer)
    responses = FrameWriter(sys.stdout.buffer)
    maximum_request_bytes = int(sys.argv[2])
    try:
        while True:
            payload = requests.recv_bytes(maximum_request_bytes)
            if not payload:
                return
            index, relative_path, language = pickle.loads(payload)
            responses.send_bytes(
                pickle.dumps((index, True, (relative_path, language, os.getpid())))
            )
    except EOFError:
        return
    finally:
        requests.close()
        responses.close()


if __name__ == "__main__":
    main()
