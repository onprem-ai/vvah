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

# Build from the repo root so the vvaharness source is in the build context:
#   docker build -f docker/sandbox/Dockerfile -t vvaharness-sandbox:local .
#
# Add --build-arg VVAHARNESS_IMAGE_VERSION=<pyproject project.version> --build-arg
# VVAHARNESS_IMAGE_GIT_SHA=$(git rev-parse --short HEAD) to bake a real image identity;
# an omitted build-arg lands as "unknown" (see LABEL/ENV further down).
#
# The image the Docker `Sandbox` backend runs. No `USER` identity is baked in
# here: `DockerSandbox.run()` passes `user=<host-uid>:<host-gid>` at
# container-start time instead, so files written into a bind-mounted repo come
# back owned by the invoking host user.

ARG BASE_IMAGE=python:3.12-slim

# Any certificate dropped into docker/sandbox/ca/ (gitignored; never committed) as
# a `.crt` or `.pem` file is added to the image's trust store, so pip installs and
# outbound LLM API calls both go through a private CA-terminating gateway when one
# is present. This throwaway stage sorts the directory: only a file holding a
# certificate and no private key leaves it, so a key kept beside its certificate
# never reaches a layer of the image. Copy the DIRECTORY, not a glob: a glob that
# matches nothing fails the whole COPY on BuildKit, so a clean checkout (only the
# tracked `.gitkeep`) could not build at all.
FROM ${BASE_IMAGE} AS ca
COPY docker/sandbox/ca/ /tmp/ca-stage/
RUN mkdir /ca-out \
    && find /tmp/ca-stage -type f \( -name '*.crt' -o -name '*.pem' \) | while read -r cert; do \
         if grep -q 'BEGIN CERTIFICATE' "$cert" && ! grep -q 'PRIVATE KEY' "$cert"; then \
           cp "$cert" "/ca-out/$(basename "${cert%.*}").crt"; \
         else \
           echo "docker/sandbox/ca: skipping ${cert#/tmp/ca-stage/}: not a PEM certificate, or it holds a private key" >&2; \
         fi; \
       done

FROM ${BASE_IMAGE}

# On a network that blocks direct PyPI downloads, point these at your package
# mirror. The symptom that calls for them is a `403 Forbidden` fetching from
# files.pythonhosted.org -- the index itself resolves, only the file downloads
# are refused, so the failure reads like a broken package rather than a blocked
# network. Credentials for an authenticating mirror travel as a BuildKit secret
# (see the pip install step), never as a build arg or a COPY, so they cannot
# land in an image layer.
#   docker build -f docker/sandbox/Dockerfile -t vvaharness-sandbox:local \
#     --build-arg PIP_INDEX_URL=https://<mirror>/simple \
#     --build-arg PIP_TRUSTED_HOST=<mirror-host> \
#     --secret id=netrc,src=$HOME/.netrc .
ARG PIP_INDEX_URL=https://pypi.org/simple
ARG PIP_TRUSTED_HOST=
# A slow mirror can stall a large download, such as the claude-agent-sdk wheel at over
# 100 MB, past pip's default 15-second read timeout; pip then retries and gives up, or
# reports a hash mismatch on the truncated file. pip reads both settings from the
# environment, which a declared ARG provides to every RUN below. Raise them for a slower
# mirror, e.g. --build-arg PIP_TIMEOUT=300.
ARG PIP_TIMEOUT=60
ARG PIP_RETRIES=10

# The certificates the `ca` stage kept (none on a clean checkout), trusted here.
COPY --from=ca /ca-out/ /usr/local/share/ca-certificates/
RUN update-ca-certificates
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt \
    PIP_CERT=/etc/ssl/certs/ca-certificates.crt

# git is not optional: the pipeline shells out to it for repo state, and `python:*-slim`
# ships without it. `via: cli` roles need node and the `claude` CLI on PATH, which this image
# deliberately does NOT carry -- a contained profile authenticates by API key instead. (The
# copy `claude-agent-sdk` bundles inside its package is what `via: sdk` runs, by API key.)
# `safe.directory`: Docker Desktop shows the bind-mounted repo root as owned by another uid,
# and git then refuses every command in it ("dubious ownership"), so S10 could neither see nor
# revert stray edits. Only the system scope can set it; the repo's own config cannot.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && git config --system --add safe.directory /workspace
# With the repo trusted, git also runs what the TARGET's .git/config names: a hook on checkout,
# an fsmonitor command on status. Environment-scope config is the one scope that outranks the
# repo's own, so these two keys are pinned here for every git the harness spawns; the system
# file cannot do it, since the repo's config would override it.
# safe.bareRepository=explicit: without --git-dir git refuses to treat a directory as a bare
# repository, so a bare layout (HEAD/objects/refs/config) a hostile target plants at its root,
# or reaches through a gitdir:/commondir pointer, is never used -- and its config, which could
# name a driver, is never read. The gate also refuses those pointers (config._refuse_git_drivers).
ENV GIT_CONFIG_COUNT=3 \
    GIT_CONFIG_KEY_0=core.hooksPath \
    GIT_CONFIG_VALUE_0=/dev/null \
    GIT_CONFIG_KEY_1=core.fsmonitor \
    GIT_CONFIG_VALUE_1=false \
    GIT_CONFIG_KEY_2=safe.bareRepository \
    GIT_CONFIG_VALUE_2=explicit

# Semgrep, for a profile that loads the Semgrep plugin, is opt-in and absent by default:
#   docker build -f docker/sandbox/Dockerfile -t vvaharness-sandbox:local \
#     --build-arg INSTALL_SEMGREP=1 .
# It gets a virtualenv of its own, because its pinned dependencies cannot share one with
# vvaharness's; the version is docker/sandbox/semgrep-requirements.txt, the one place it is
# pinned. Installed before the vvaharness source is copied, so a source change does not
# reinstall it. The label lets the gate warn before a run that a profile using the plugin has
# an image without it. The mirror args and the netrc secret serve this install as they do the
# one below.
ARG INSTALL_SEMGREP=
COPY docker/sandbox/semgrep-requirements.txt /opt/semgrep-requirements.txt
RUN --mount=type=secret,id=netrc,target=/root/.netrc \
    --mount=type=cache,id=vvaharness-pip,target=/root/.cache/pip,sharing=locked \
    if [ "${INSTALL_SEMGREP}" = "1" ]; then \
      python3 -m venv /opt/semgrep \
      && /opt/semgrep/bin/pip install --index-url "${PIP_INDEX_URL}" \
         ${PIP_TRUSTED_HOST:+--trusted-host "${PIP_TRUSTED_HOST}"} \
         -r /opt/semgrep-requirements.txt \
      && ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep; \
    fi
LABEL org.vvaharness.semgrep="${INSTALL_SEMGREP}"

# Must match CONTAINER_WORKDIR in vvaharness/backends/sandbox/config.py (spec_from's
# workdir=): this is also the final container cwd -- there
# is no later `WORKDIR /workspace`, so cwd is never the untrusted repo mount even outside
# the backend's explicit working_dir= kwarg.
WORKDIR /opt/vvaharness
# The license-files are required here: this is a second pip install, and Apache-2.0 4(a)/4(d)
# bind the copy inside the image too. setuptools silently skips them when absent.
COPY pyproject.toml README.md LICENSE NOTICE THIRD_PARTY_LICENSES.md docker/sandbox/constraints.txt ./
COPY vvaharness/ ./vvaharness/
# Every [tool.setuptools.data-files] entry must be here or install_data hard-errors mid-build.
# Explicit names, never inputs/*.yaml: a glob would bake an operator's real cmdb/CVE inputs in.
COPY inputs/remediation_policy.yaml inputs/remediation_playbook.yaml \
     inputs/validator_hints.yaml ./inputs/

# `--mount=type=secret` keeps an authenticating mirror's .netrc out of every layer: it exists
# only for this one command. Absent (the public-PyPI case) the mount is simply empty.
# `--mount=type=cache` keeps pip's download cache between builds on this machine, so a rebuild
# after a source change does not download every dependency again. Like the secret, it is never
# written into an image layer; `id=` keeps it separate from other projects' builds, and
# `sharing=locked` stops two concurrent builds from writing it at once. It does persist on the
# build machine: on a shared builder, clear it with `docker builder prune`.
RUN --mount=type=secret,id=netrc,target=/root/.netrc \
    --mount=type=cache,id=vvaharness-pip,target=/root/.cache/pip,sharing=locked \
    pip install --index-url "${PIP_INDEX_URL}" \
    ${PIP_TRUSTED_HOST:+--trusted-host "${PIP_TRUSTED_HOST}"} \
    -c constraints.txt . \
    && rm -rf build ./*.egg-info

# Containment marker: exploit verification admits the host gateway only when this file exists
# (exploit_verification/safety.py). Root-owned and read-only on a root filesystem the run
# mounts read-only, so the unprivileged contained process cannot remove it, and a host CLI flag
# or env var cannot stand in for it.
RUN mkdir -p /etc/vvaharness \
    && touch /etc/vvaharness/contained \
    && chmod 0444 /etc/vvaharness/contained

# The embedded graph database's built-in logging adds a file handler under ./log, relative to the
# cwd, which is read-only here; it prints a Java stack trace on every run. This replacement logs
# to the console only. The file pattern names an existing directory and no file is written.
# Root-owned and read-only; the gate forwards no ARCADEDB_* variable unless env_allowlist adds it.
RUN printf '%s\n' \
      'handlers = java.util.logging.ConsoleHandler' \
      '.level = INFO' \
      'com.arcadedb.level = INFO' \
      'java.util.logging.ConsoleHandler.level = INFO' \
      'java.util.logging.ConsoleHandler.formatter = com.arcadedb.utility.AnsiLogFormatter' \
      'java.util.logging.FileHandler.pattern = %t/arcadedb.log' \
      > /etc/vvaharness/arcadedb-log.properties \
    && chmod 0444 /etc/vvaharness/arcadedb-log.properties
ENV ARCADEDB_JVM_ARGS=-Djava.util.logging.config.file=/etc/vvaharness/arcadedb-log.properties

# Baked image identity: lets a preflight/doctor check (owned elsewhere) warn on a stale
# image without a network call. An omitted --build-arg lands as "unknown", itself a signal.
ARG VVAHARNESS_IMAGE_VERSION=unknown
ARG VVAHARNESS_IMAGE_GIT_SHA=unknown
LABEL org.vvaharness.image-version="${VVAHARNESS_IMAGE_VERSION}" \
      org.vvaharness.image-git-sha="${VVAHARNESS_IMAGE_GIT_SHA}"
ENV VVAHARNESS_IMAGE_VERSION=${VVAHARNESS_IMAGE_VERSION} \
    VVAHARNESS_IMAGE_GIT_SHA=${VVAHARNESS_IMAGE_GIT_SHA}

# PYTHONSAFEPATH drops cwd/"" from sys.path[0], so a target repo can't shadow an installed
# module even if a process's cwd is the repo mount (e.g. a top-level ./vvaharness/ or
# ./yaml.py in the scanned repo). PYTHONNOUSERSITE stops every later interpreter in the run
# loading a `.pth` or `usercustomize` planted in the writable HOME.
ENV PYTHONSAFEPATH=1 \
    PYTHONNOUSERSITE=1

# No contained process needs to gain privilege, and no-new-privileges already makes setuid
# inert; removing the bits keeps that true for a runtime started without it.
RUN find / -xdev -perm /6000 -type f -exec chmod ug-s {} +

# The backend passes ONLY the harness's own argv as the container command, so the interpreter
# and module belong here and nowhere else. Repeating them on both sides is not harmless: docker
# APPENDS the command to the entrypoint, so the run would become
# `python3 -m vvaharness python3 -m vvaharness scan ...` and the CLI would take `python3` for
# its subcommand. `python3` by name, never sys.executable: that is a host path.
ENTRYPOINT ["python3", "-m", "vvaharness"]
