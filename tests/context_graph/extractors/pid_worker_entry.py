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

"""Subprocess fixture that identifies the persistent worker serving each item."""

from __future__ import annotations

import os
import pickle
import sys
from multiprocessing.connection import Connection


def main() -> int:
    if len(sys.argv) != 4:
        return 2
    requests = Connection(os.dup(0), readable=True, writable=False)
    responses = Connection(os.dup(1), readable=False, writable=True)
    try:
        while payload := requests.recv_bytes(int(sys.argv[3])):
            index, _, _ = pickle.loads(payload)
            responses.send_bytes(pickle.dumps((index, True, os.getpid())))
    finally:
        requests.close()
        responses.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
