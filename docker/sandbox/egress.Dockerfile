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

# The proxy sidecar for `sandbox.egress: mediated`. It needs no build context:
#   docker build -t vvaharness-egress:local - < docker/sandbox/egress.Dockerfile
#
# Built rather than pulled: a rebuild installs the distribution's current squid, security
# fixes included, on amd64 and arm64 alike, while a published proxy image keeps whatever
# patch level it was last pushed with. Rebuild it when you rebuild the sandbox image.
#
# Nothing here configures squid. The harness generates the config for each run and binds it
# in read-only, supplies the entrypoint, and runs the container read-only as 65534:65534 with
# every capability dropped (vvaharness/backends/sandbox/docker/policy.py). socat is the bridge
# from the Unix socket the scan container reaches to squid on this container's loopback: the
# scan container has no network of its own.

ARG BASE_IMAGE=ubuntu:24.04
FROM ${BASE_IMAGE}

# The setuid/setgid sweep matches the sandbox image: squid's ICMP pinger helper ships setuid,
# and nothing in this container may gain privileges through a file.
RUN apt-get update \
    && apt-get install -y --no-install-recommends squid socat \
    && rm -rf /var/lib/apt/lists/* \
    && find / -xdev -perm /6000 -type f -exec chmod ug-s {} +

USER 65534:65534
