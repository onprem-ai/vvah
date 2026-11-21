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

# Sandbox (SBX, Beta): Run vvaharness inside Docker

> [!NOTE]
> **What "sandbox" means in this document.** The vvaharness sandbox is a Docker
> container that vvaharness starts around one of its own runs, so that the
> operating system, and not only vvaharness's own checks, limits what the run can
> read, write and reach. It is separate from any sandbox a model provider or
> agent SDK applies to its own tools. It reduces the risk of scanning code you do
> not trust; it does not remove it.

The sandbox is a Beta feature: its settings are not yet final. It is opt-in:
unless you turn it on, vvaharness runs as usual,
directly on your host. It runs on Linux and macOS, and on Windows inside WSL2
([Windows: run inside WSL2](#windows-run-inside-wsl2)); in Windows itself a
contained run is refused.

> [!IMPORTANT]
> **The sandbox narrows what a hostile repository can reach. It does not make
> scanning untrusted code safe on its own.**
>
> - The container still holds your model credentials and still sends source to
>   your model provider.
> - Like the default profile, the shipped `sandbox.yaml` stops after S9. S10 fix
>   mode, which you turn on with `--remediate` or `vvaharness remediate`, edits the
>   mounted repository.
> - Reaching anything beyond model endpoints requires changing the `egress`
>   setting and, for `scoped`, adding the appropriate grant.
>
> Read [Risks and limitations](#risks-limitations-and-trust-boundaries) before you rely on it.

**Contents**

- [Why the sandbox exists](#why-the-sandbox-exists)
- [What it protects against](#what-it-protects-against)
- [Architecture](#architecture)
- [Getting started](#getting-started)
- [User guide](#user-guide)
- [CI/CD integration](#cicd-integration)
- [Best practices](#best-practices)
- [Reference](#reference)
- [Risks, limitations, and trust boundaries](#risks-limitations-and-trust-boundaries)
- [Design principles](#design-principles)
- [Further reading](#further-reading)

<details><summary>Key terms used in this document</summary>

| Term | Meaning |
|---|---|
| Target | The repository you scan. |
| Contained run | A vvaharness command that runs inside the sandbox's container. |
| `sandbox.yaml` | The shipped profile that turns the sandbox on. Pass it with `--config`. |
| Gate | The checks vvaharness runs on your machine before it starts the container. It refuses a run that is not safe to start. |
| Egress | Where the run may connect to over the network: `none` (nowhere), `mediated` (your model provider only, the shipped setting), `scoped` (your model provider plus named extras) or `open` (anywhere). |
| Proxy, or egress sidecar | A second, small container that every outbound connection passes through under `mediated` and `scoped`. It allows only the permitted hosts. |
| Mount | A folder on your machine that the container can see. |
| `fs` | Whether the container may write to the target: `workspace-write` (it may, the shipped setting) or `read-only`. |
| Grant | A named extra destination that `scoped` allows: `ingest` (report upload), `ev` (exploit verification against a target on your machine) or `semgrep` (Semgrep registry rules). |
| State directory | Where vvaharness keeps its progress and a contained run's reports, by default `~/.vvaharness/state`. |

</details>

## Why the sandbox exists

A scan reads code that someone else wrote, and sends much of it to a model as
prompt text. Repository content can therefore try to steer the model, and
through it the agents' file tools.

Without the sandbox, vvaharness runs on your host as your user. Its agents' file
tools are confined by checks inside its own process
([security.md](security.md#repo-isolation--sandboxing)), not by the operating
system. Those checks do not limit CPU or memory, and if one of them is bypassed,
the run can reach whatever your account can: files outside the target,
credentials in your home directory, other checkouts, and any network
destination.

The sandbox puts an operating-system boundary around the run:

| | Without the sandbox | With the sandbox |
|---|---|---|
| Read | Any file your account can read | Only the directories the run needs ([Mounts](#mounts)) |
| Write | Anywhere your account can write | Only the target (under `fs: workspace-write`), the run's own state directory, the output directories you name, an in-memory `/tmp` and home directory, and under `mediated` or `scoped` the in-memory socket volume it shares with the proxy. The root filesystem is read-only. |
| Network | Any destination | Under the shipped `egress: mediated`, only the model endpoints the run uses, and nothing else. An endpoint is the gateway URL your profile or environment names, or when none is named, the provider's public API: `api.anthropic.com` or `api.openai.com` ([What the proxy allows](#what-the-proxy-allows)). |
| Credentials | Every credential your account can read, in the environment or on disk | Your model keys are still inside the container, because the model calls need them. Other credentials in your environment stay on the host unless [Environment](#environment) lets them cross, and your home directory itself is never mounted. |
| Resources | No limit | A process limit always; memory and CPU limits when you set them |
| Privileges | Your user's | Runs as your user and cannot gain extra powers (every Linux capability dropped, `no-new-privileges`) |

The in-process checks still run inside the container, as defence in depth.

**When to use it.** Use the sandbox for code you do not fully trust, such as
third-party code or an unreviewed fork. For a repository you trust, the
in-process controls are usually enough. Either way, the sandbox does not replace
the rest of
[Hardening](security.md#hardening-for-less-trusted-or-sensitive-targets): keep
config and credentials outside the target, and review every fix.

## What it protects against

The sandbox is built for a hostile repository: one whose content tries to turn the
run against you.

### 1. Prompt injection

- **Attack:** text planted in the repository steers the model's file tools to
  read credentials or other checkouts, and to send them out.
- **Defence:** the run reads only the image and the directories mounted for it
  ([Mounts](#mounts)), and sends only to its model endpoints and the destinations
  you grant ([What the proxy allows](#what-the-proxy-allows)).
- **Holds under:** reads, always; sends, `mediated` and `scoped`.

### 2. Reaching other systems (network pivot)

- **Attack:** the run reaches internal services, services on your own machine,
  other containers, or a cloud metadata service such as `169.254.169.254`.
- **Defence:** the container has no network of its own, and its only way out is
  the proxy
  ([How `mediated` and `scoped` work](#how-mediated-and-scoped-work)).
- **Holds under:** `mediated`, `scoped` and `none`. Under `scoped` with the `ev`
  grant, the target's forwarded ports on this machine are reachable by design.

### 3. Running commands through git settings (git driver execution)

- **Attack:** a filter, textconv, diff or merge driver in the repository's git
  config runs a command inside the container, where your model keys are. Or git
  metadata the run plants runs at your next git command on the host.
- **Defence:** the gate refuses a git config that names a driver or includes
  another file, before any container starts
  ([What the gate refuses](#what-the-gate-refuses)). The target's `.git` is
  mounted read-only, and git metadata the run creates at the target's root is
  moved aside when the run ends.
- **Holds under:** always.

### What it does not stop

- Data sent to a destination the run may reach: your model provider receives
  source by design, and a granted destination such as `semgrep.dev` accepts data
  too.
- Any network protection under `egress: open`, which reaches every destination.
- A `.git` the run writes in a subdirectory, which is not moved aside
  ([Security considerations](#security-considerations)).

If any of these threats could come from the code you scan, use the sandbox with
`egress: mediated` or `scoped`.

## Architecture

A contained command has two parts: a gate on your host, which checks everything
and starts the containers, and the containers themselves, which run the command.

### How a contained run reaches the network

The scan has no network of its own: every connection goes through a small proxy
that allows only the hosts the run may reach. In detail, under the shipped
`egress: mediated`, and under `scoped`, the scan container has
no network interface except loopback. Its only way out is a Unix socket on a
per-run, in-memory volume that it shares with an egress sidecar:

```mermaid
flowchart LR
  subgraph SCAN["Scan container: loopback only, no network interface"]
    run["vvaharness run"]:::proc
    relay["relay<br/>127.0.0.1:3128"]:::proc
    run -->|"HTTPS_PROXY"| relay
  end
  vol[("Per-run in-memory volume<br/>Unix socket")]:::store
  subgraph SIDE["Egress sidecar"]
    squid["socat → squid<br/>allowlisted hosts only<br/>CONNECT :443"]:::proc
  end
  model["Model endpoints<br/>api.anthropic.com, api.openai.com<br/>or your gateway"]:::net
  blocked["Not reachable<br/>this machine, LAN, other containers,<br/>cloud metadata, any other host"]:::deny

  relay -->|"Unix socket"| vol
  vol -->|"Unix socket"| squid
  squid -->|"HTTPS"| model
  run --x|"no route"| blocked

  classDef proc fill:#d6e9f8,stroke:#2b6ca3,color:#000
  classDef store fill:#e3f1e0,stroke:#3c7a35,color:#000
  classDef net fill:#fde2c8,stroke:#b5651d,color:#000
  classDef deny fill:#f8d7da,stroke:#a12a2a,stroke-dasharray:5 3,color:#000
```

The harness relays `127.0.0.1:3128` inside the scan container to the socket. In
the sidecar, socat hands each connection to squid, which listens on the
sidecar's own loopback, allows `CONNECT` on port 443 to allowlisted hosts, and
plain HTTP on port 80 only to a host an `http://` endpoint names. Under
`scoped`, each grant adds the destination it names
([Scoped grants](#scoped-grants)), and the `ev` grant forwards the target's
port to this machine
([Exploit verification under containment](#exploit-verification-under-containment)).

### Egress modes

| `egress` | Network | Reaches | Exploit verification | Use when |
|---|---|---|---|---|
| `none` | No network of its own, and no proxy | Nothing, and the repository is mounted read-only | Refused | Only S0, and S1 without its auto-exclude survey, with `--skip-preflight`. No stage that calls a model can run. |
| `mediated` (shipped) | No network of its own; connects only through the proxy | The model endpoints only ([What the proxy allows](#what-the-proxy-allows)) | Refused for an armed run | A scan or follow-up that needs only a model, including one of untrusted code |
| `scoped` | The same as `mediated` | The model endpoints, plus what each grant opens: `ingest` and `semgrep` through the proxy, `ev` as forwarded ports to this machine | With the `ev` grant | A run that also uploads its report, verifies exploits against a local target, or fetches Semgrep registry rules. Grant only what it uses. |
| `open` | Docker's default network, unrestricted | Any destination, including services on this machine, other containers and cloud metadata. A `WARN` prints on every run. | Yes | Only when the sidecar cannot reach your model, for example on a network that reaches it only through an upstream proxy. Never on a cloud VM or a shared Docker host. |

> [!WARNING]
> A `sandbox:` block with no `egress` setting gets unrestricted network access.

### Container security posture

The sidecar runs only under `mediated` and `scoped`.

| Setting | Scan container | Egress sidecar |
|---|---|---|
| Root filesystem | Read-only | Read-only |
| Linux capabilities | All dropped | All dropped |
| `no-new-privileges` | Yes | Yes |
| User | Your uid and gid | A fixed unprivileged user |
| Process limit | 4096 (`docker.pids_limit`) | 256 |
| Writable scratch | In-memory `/tmp` and home directory, 1 GB each, `noexec` | In-memory, 64 MB each |
| Network | Loopback only under `mediated`, `scoped` and `none`; Docker's default bridge under `open` | Docker's default bridge |
| Image | Built locally and pinned by ID; pulled only with `allow_pull: true` | Built locally and pinned by ID; never pulled |
| Memory and CPU | Not limited unless you set `docker.mem_limit` and `docker.nano_cpus` | Not limited |
| System-call filter | Docker's standard filter (seccomp) | Docker's standard filter (seccomp) |

vvaharness sets no seccomp or AppArmor profile of its own. The gate prints a
`WARN` when the Docker daemon applies no seccomp profile, and when you run
vvaharness as root, in which case the container runs as root too, still with
every capability dropped.

### How the gate validates a run

Before a contained command runs, the gate on your host:

1. **Decides whether to contain.** `scan`, `remediate`, `validate` (and `s11`)
   and `ev-replay` are contained, unless you pass `--no-sandbox` or ask for
   `--help`. Everything else runs on the host.
2. **Loads a trusted profile.** A profile inside the target cannot choose the
   image, mounts or environment, and a `sandbox:` block that is malformed is
   refused, never treated as no sandbox
   ([Profile and trust](#profile-and-trust)).
3. **Checks the command and its inputs.** It refuses `--repo-file`, a missing
   `--repo`, a target another command is using, a path that leaves the target
   through a symlink, and a target whose git config names a driver
   ([What the gate refuses](#what-the-gate-refuses)).
4. **Derives the mounts and refuses unsafe ones**, such as a directory that is
   too broad, contains the target, or overlaps a read-only mount
   ([Mounts](#mounts)).
5. **Checks Docker.** The daemon must be local, the sandbox image must be
   present, and under `mediated` or `scoped` the sidecar image too.
   The image is pinned by ID, so a re-tag cannot swap it ([Image](#image)).

Each refusal prints one `ERROR:` line and exits `2`. No scan container is created
until every refusal has passed. Before that, only the egress sidecar, and for
exploit verification under `open` a gateway probe, can start, and both are
removed if a later check fails.

Inside the container, the gate passes the profile it checked explicitly, so the
container does not pick its own. The harness runs from its own directory with
`PYTHONSAFEPATH=1`, so a module in the target cannot shadow it. A run counts as
contained only inside an image that carries the marker file
`/etc/vvaharness/contained`.

## Getting started

### Quick start

From the repository root:

```bash
uv sync --extra sandbox                    # or: pip install '.[sandbox]'
docker build -f docker/sandbox/Dockerfile -t vvaharness-sandbox:local \
  --build-arg VVAHARNESS_IMAGE_VERSION="$(uv run python -c 'import vvaharness; print(vvaharness.__version__)')" \
  --build-arg VVAHARNESS_IMAGE_GIT_SHA="$(git rev-parse --short HEAD)" .
docker build -t vvaharness-egress:local - < docker/sandbox/egress.Dockerfile
vvaharness doctor --config vvaharness/config/profiles/sandbox.yaml
vvaharness estimate --repo /path/to/target
vvaharness scan --repo /path/to/target --config vvaharness/config/profiles/sandbox.yaml
```

The [User guide](#user-guide) explains each step.

### How it works

| Question | Answer |
|---|---|
| What runs inside | `scan`, `remediate`, `validate` (and its `s11` alias) and `ev-replay`. `doctor`, `setup`, `estimate` and `gc` always run on the host. |
| How | Before the subcommand starts, the CLI creates a container from a locally built image and runs the same command inside it, with every path rewritten to its mount. Output streams to your terminal, and the command returns the contained run's exit code. |
| Turn it on | Pass a profile with a `sandbox:` block with `--config`, normally the shipped `vvaharness/config/profiles/sandbox.yaml`. A profile without the block runs uncontained. |
| Turn it off for one run | Add `--no-sandbox` to `scan`, `remediate`, `validate` or `ev-replay`. |
| When it cannot start | It prints one `ERROR: …` line and exits `2`. A profile that asks for containment never falls back to an uncontained run. |

### Requirements

| Need | Detail |
|---|---|
| Platform | Linux or macOS, or Windows inside WSL2 ([Windows: run inside WSL2](#windows-run-inside-wsl2)). Windows itself is refused, because the container runs as the invoking user's uid and gid. |
| Docker | A running local Docker Engine or Docker Desktop. A `DOCKER_HOST` or current Docker CLI context that names another machine is refused, because every mount is a path on this host. |
| Python extra | `uv sync --extra sandbox`, or `pip install '.[sandbox]'`. It adds the Docker client library. |
| Images | The sandbox image, and for `egress: mediated` or `scoped` the egress proxy image, both built locally ([Build the images](#build-the-images)). |
| macOS file sharing | Docker Desktop must share every path the run mounts (Settings → Resources → File sharing). A path it does not share fails when the container starts. |
| Credentials | API keys in the environment or `.env`; see [Credentials in the container](#credentials-in-the-container). |

### Windows: run inside WSL2

In Windows itself, from PowerShell or CMD, a contained run stops with "the docker
sandbox runs the container as the invoking user's uid:gid, which this platform
does not have". Run vvaharness inside a WSL2 Linux distribution instead:

1. Install a distribution, for example `wsl --install -d Ubuntu` from an
   administrator PowerShell. Docker Desktop's own `docker-desktop` distribution
   cannot be used.
2. In Docker Desktop, turn on WSL integration for that distribution (Settings →
   Resources → WSL integration), then apply and restart.
3. Inside the distribution, clone vvaharness, and keep the repository, the
   target, the collection and the state directory on the Linux filesystem, for
   example under your home directory, not under `/mnt/c`. Then follow
   [Quick start](#quick-start).
4. Files copied from `/mnt/c` are usually group- and world-writable. vvaharness
   ignores such a `.env` and refuses such an overlay, so run `chmod 600` on them
   after copying.
5. For exploit verification against a target that runs on Windows, turn on WSL
   mirrored networking, so that `localhost` inside the distribution reaches it.
   Add this to `.wslconfig` in your Windows user folder, then run
   `wsl --shutdown` and restart Docker Desktop:

   ```ini
   [wsl2]
   networkingMode=mirrored
   ```

   This applies to every WSL distribution, and shares the distribution's loopback
   with Windows; see [Security considerations](#security-considerations).

What does not work under WSL2 is listed in [Not supported](#not-supported).

### Enterprise networks: private CA and PyPI mirror

Two common settings of a corporate network stop the sandbox image from
building, and both are fixed when you build it.

**A private CA.** On a network that terminates TLS with its own certificate
authority, the sandbox image must trust that CA, or `pip` fails while the image
builds and model calls fail inside the container. The container does not read
your host's CA settings: variables such as `SSL_CERT_FILE` do not cross into it.

1. Copy the CA certificate, as a PEM file ending in `.crt` or `.pem`, into
   `docker/sandbox/ca/`. Files there are git-ignored.
2. Build, or rebuild, the sandbox image ([Build the images](#build-the-images)).
   The build adds every certificate in that directory to the image's trust
   store, which `pip` and the model clients in the container use.
3. Read the build output. A file that is not a PEM certificate, or that also
   holds a private key, is skipped with a line such as
   `docker/sandbox/ca: skipping <file>: not a PEM certificate, or it holds a private key`,
   and no other file in the directory reaches the image.
4. Check which certificates the image trusts:

   ```bash
   docker run --rm --network none --entrypoint ls vvaharness-sandbox:local \
     /usr/local/share/ca-certificates/
   ```

The egress sidecar needs no CA, because it tunnels TLS without decrypting it.

**A PyPI mirror.** If your network reaches PyPI only through a mirror, the build
fails at `pip install`, often with a `403 Forbidden` from
`files.pythonhosted.org`. Pass the mirror to the sandbox image build, and pass
its credentials, if it needs any, as a BuildKit secret so that they stay out of
the image layers:

```bash
docker build -f docker/sandbox/Dockerfile -t vvaharness-sandbox:local \
  --build-arg VVAHARNESS_IMAGE_VERSION="$(uv run python -c 'import vvaharness; print(vvaharness.__version__)')" \
  --build-arg VVAHARNESS_IMAGE_GIT_SHA="$(git rev-parse --short HEAD)" \
  --build-arg PIP_INDEX_URL=https://<mirror-host>/<path>/simple \
  --build-arg PIP_TRUSTED_HOST=<mirror-host> \
  --secret id=netrc,src=$HOME/.netrc .
```

- `PIP_TRUSTED_HOST` makes `pip` skip TLS verification for that host. Leave it
  out when the mirror's certificate verifies, for example once its CA is in
  `docker/sandbox/ca/`.
- Leave out `--secret` when the mirror needs no credentials.
- The build gives `pip` a 60-second read timeout and 10 retries. For a slower
  mirror, raise them, for example `--build-arg PIP_TIMEOUT=300`.
- A hash mismatch from `pip` on a slow mirror usually means a large download was
  cut off; build again. If it repeats, check the mirror.

Build the images on each machine that uses them, and do not push one to a shared
registry: it embeds every certificate you added, and `docker history` records
the build-argument values, such as your `PIP_INDEX_URL`. If your network also
requires an upstream proxy, see [Not supported](#not-supported).

### Credentials in the container

- The image has no `claude` CLI on its `PATH` and no Node.js, and a host `claude`
  login is not mounted. A `via: cli` role, and S11 on `via: sdk`, therefore
  cannot run in the container. Other `via: sdk` stages can: `claude-agent-sdk`
  carries its own copy of the CLI, which they run with the API key.
- The shipped `sandbox.yaml` runs every stage on `via: deepagents`, and one
  Anthropic credential is enough:
  - S1–S10 and exploit verification take `ANTHROPIC_SDK_API_KEY` and
    `ANTHROPIC_SDK_BASE_URL`, from its `sdk:` block. With no
    `ANTHROPIC_SDK_API_KEY`, they fall back to `ANTHROPIC_API_KEY` or
    `ANTHROPIC_AUTH_TOKEN`, and say so.
  - S11, when you turn it on, reads `ANTHROPIC_API_KEY` (or
    `ANTHROPIC_AUTH_TOKEN`, which wins) and `ANTHROPIC_BASE_URL`, so it needs one
    of those two keys.
- These are the shipped profile's needs. The credentials follow the provider each
  role uses: a profile or overlay that routes every role to OpenAI needs
  `OPENAI_API_KEY`, and `OPENAI_BASE_URL` for a gateway, and no Anthropic key.
  `doctor` lists what your profile needs.
- A value already set in your shell takes precedence over `.env`, and crosses
  into the container. Only the variables listed in
  [Environment](#environment) cross.

### Performance

The sandbox costs little time:

- **Start-up and teardown: 1–2 seconds per command**, to create and remove the
  container, and under `mediated` or `scoped` the egress sidecar.
- **Proxy latency: negligible.** Each model connection takes one extra local hop
  through the sidecar, which tunnels TLS without decrypting it. That is small
  next to a model's own response time, which is measured in seconds.
- **Overall: well under one percent** of a scan that runs for several minutes,
  because the start-up cost is paid once per command and most of a scan's time
  is its model calls.

## User guide

The steps below go from a fresh install to a contained detection scan, then
cover follow-up commands, remediation and validation, settings, Semgrep, exploit
verification and clean-up. Run the commands from the repository root.

### Install the sandbox extra

```bash
uv sync --extra sandbox        # or: pip install '.[sandbox]'
```

### Build the images

Build the sandbox image from the repository root, so that the source is in the
build context:

```bash
docker build -f docker/sandbox/Dockerfile -t vvaharness-sandbox:local \
  --build-arg VVAHARNESS_IMAGE_VERSION="$(uv run python -c 'import vvaharness; print(vvaharness.__version__)')" \
  --build-arg VVAHARNESS_IMAGE_GIT_SHA="$(git rev-parse --short HEAD)" .
```

The two build arguments label the image with the version and commit it was
built from. `doctor` compares that version with the installed harness and warns
when the image is stale, and the run manifest records both values. An image
built without them still runs, but `doctor` warns that a run cannot say which
image scanned.

Then build the egress proxy sidecar, which `egress: mediated` (the shipped
setting) and `egress: scoped` need:

```bash
docker build -t vvaharness-egress:local - < docker/sandbox/egress.Dockerfile
```

Neither image is fetched for you. An absent sandbox image is pulled only when
`sandbox.allow_pull: true`. The sidecar is never pulled or built for you, even
then, because every outbound request passes through it.

Rebuild both images after every upgrade: a stale image scans with the code it
was built from, so its results can differ from the installed version. The
sidecar build installs the distribution's current squid, so rebuilding it also
picks up squid security fixes.

Adjust the sandbox image build for your environment:

| Situation | What to do |
|---|---|
| A private CA terminates TLS on your network, or PyPI is reachable only through a mirror | See [Enterprise networks](#enterprise-networks-private-ca-and-pypi-mirror). |
| Your profile loads the Semgrep plugin | Add `--build-arg INSTALL_SEMGREP=1`; see [Run Semgrep in the sandbox](#run-semgrep-in-the-sandbox). |

### Check readiness

```bash
vvaharness doctor --config vvaharness/config/profiles/sandbox.yaml
```

`doctor` sends one short request per model route, which spends a few tokens. For
a profile with a `sandbox:` block it adds these rows. It never pulls an image.

| Row | Checks |
|---|---|
| `sandbox (docker)` | The `[sandbox]` extra is installed and the daemon answers. |
| `sandbox daemon` | The daemon endpoint is local, and its server version. |
| `sandbox image` | The image is present, and its baked version matches the installed harness. |
| `sandbox egress proxy` | Under `egress: mediated` or `scoped`, the sidecar image is present. The row also lists the grants. |
| `state dir filesystem` | `VVAHARNESS_STATE_DIR` is not on a network filesystem. |
| `sandbox EV egress`, `sandbox EV reachability` | When exploit verification is armed: `egress` is `scoped` with the `ev` grant, or `open`, and the target port answers from the host. |

### Run a first contained scan

Estimate the run first. `estimate` runs on the host and spends nothing:

```bash
vvaharness estimate --repo /path/to/target
```

Then run the scan. Like the default profile, `sandbox.yaml` stops after S9, so
the scan finds and reports vulnerabilities and edits no source:

```bash
vvaharness scan --repo /path/to/target --config vvaharness/config/profiles/sandbox.yaml
```

Always pass the profile with an explicit `--config`. An auto-detected
`./config.yaml` that the config trust check ignores falls back to the packaged
default, which has no `sandbox:` block and runs uncontained.

The contained run prints container paths, such as `/vvaharness-state/...`. When
it ends, the gate prints where each one is on this machine, and for a `scan`, how
to resume. For example:

```text
  [out] artifacts dir /vvaharness-state/artifacts/<run_id>/<instance_id>
  ...
  NOTE: sandbox: the paths above are the container's; on this machine they are:
    /workspace          /path/to/target
    /vvaharness-state   <state dir>/contained/<run_id>
    /vvaharness-config  /path/to/vvaharness/config/profiles
  To resume, re-run the same command here with --resume, not the container's resume hint.
```

### Find the report and run follow-up commands

A contained scan writes its report into the state directory, not into
`<repo>/security-scan/`, because the repository mount can be read-only. The
report, SARIF and `findings.json` are in
`$VVAHARNESS_STATE_DIR/contained/<run_id>/artifacts/<run_id>/<instance_id>/`.
The default state directory is `~/.vvaharness/state`. Every output location is
listed in [Output locations](#output-locations).

Follow-up commands see only state from the same side: a contained run's state
is visible only to contained commands. Run them with the same sandbox profile as
the scan:

```bash
# Resume an interrupted scan
vvaharness scan --repo /path/to/target \
  --config vvaharness/config/profiles/sandbox.yaml --resume

# Propose fixes without editing source
vvaharness remediate --repo /path/to/target \
  --config vvaharness/config/profiles/sandbox.yaml --mode report-only
```

- Standalone `remediate` looks for the report in `<repo>/security-scan/` first,
  then falls back to the newest report in the state artifacts directory for that
  repository, and says so when it does.
- An uncontained follow-up of a target that has contained state prints a `NOTE`
  saying so.

### Record a run for audit

The run manifest, written beside the report, records how the run was contained
in its `sandbox` section:

| Field | Records |
|---|---|
| `sandboxed`, `containment_provenance` | Whether the run was contained, and how the containment was established |
| `image_version`, `image_git_sha` | The version and commit baked into the image ([Build the images](#build-the-images)) |
| `forwarded_config`, `forwarded_config_sha256` | The profile the gate passed to the container, and its hash |
| `config_forward_ok`, `config_forward_detail` | Whether the container ran the profile the gate checked, and why not when it did not |

Keep the manifest with the report when you need to show later which image and
which profile produced a result.

### If the run created git metadata

Under `fs: workspace-write`, a run can write git metadata at the root of a
target that had none. When the run ends, the gate moves it aside and prints a
`WARN` for each item, for example:

```text
  WARN: sandbox: the contained run created /path/to/target/.git, a .git that git run there would use, with any hook or driver named. It was moved to /path/to/target/.git.vvaharness-quarantine-20261113T101500; inspect it, then delete it.
```

A bare layout is moved into `.git.vvaharness-quarantine-<time>-bare` the same
way: every one of `HEAD`, `objects`, `refs`, `config`, `packed-refs`, `branches`,
`hooks` and `info` present at the root, including any the target already had,
such as its own `config` or `hooks` folder. A quarantined `.git` holds nothing of
yours and is safe to delete; for a bare layout, move back any of your own files
first. Do not run git inside either. If the gate cannot move it aside, the
command exits `2` even when the scan succeeded.

### Turn on remediation and validation

S10 (remediation) and S11 (validation) are off in `sandbox.yaml`. Turn them on
only for a clean working tree you will review: in its default fix mode, S10
edits source in the mounted repository.

```bash
# Run S10 fix mode at the end of the scan
vvaharness scan --repo /path/to/target \
  --config vvaharness/config/profiles/sandbox.yaml --remediate

# Or run them on an earlier contained scan
vvaharness remediate --repo /path/to/target --config vvaharness/config/profiles/sandbox.yaml
vvaharness validate --repo /path/to/target --config vvaharness/config/profiles/sandbox.yaml
```

- `--remediate` turns on S10 only. For S11 in the scan as well, set
  `step_remediate.enabled: true` and `step_validate.enabled: true` in a copy of
  the profile ([Change a setting](#change-a-setting)).
- S10, `remediate` and `validate` write `<repo>/security-remediation/`, so they
  need `fs: workspace-write`, which `sandbox.yaml` sets.
- S11 needs `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN`; see
  [Credentials in the container](#credentials-in-the-container).
- `--stop-after s9` skips S10 and S11 with any profile.

### Change a setting

Do not edit the shipped `sandbox.yaml`. Copy it to a directory you own, outside
the target, because the CLI refuses a `--config` inside it, edit the copy, and
pass the copy with `--config`:

```bash
mkdir -p ~/vvaharness-profiles
cp vvaharness/config/profiles/sandbox.yaml ~/vvaharness-profiles/sandbox-strict.yaml
# Edit the copy, for example: set sandbox.docker.mem_limit to 8g
vvaharness scan --repo /path/to/target --config ~/vvaharness-profiles/sandbox-strict.yaml
```

A `config.local.yaml` overlay beside the shipped profiles applies to all of
them, so a `sandbox:` block in it contains every profile in that directory.
Every key is listed in [`sandbox:` settings](#sandbox-settings).

### Set the time limit

`sandbox.yaml` stops a contained run after `timeout_seconds: 28800`, 8 hours of
wall-clock time: the container is killed, and the command exits `2`. The limit
exists so that a run stalled on a lost network still ends. It is not an
estimate of how long a scan takes.

A scan's duration depends mostly on its model calls, so it grows with the size
of the repository and with S10 and S11. For a large repository with remediation,
raise the limit in your copy of the profile, or set it to `null` for no limit:

```yaml
sandbox:
  # ... the copy's other sandbox keys stay ...
  timeout_seconds: 43200   # 12 hours; null means no limit
```

A scan stopped by the limit can continue from its checkpoints with `--resume`.

### Run Semgrep in the sandbox

Both Semgrep integrations ([integrations.md](integrations.md)) work in a
contained run.

**An existing Semgrep report** needs nothing extra. Pass it to a scan with any
sandbox profile. Its directory is mounted read-only at `/vvaharness-semgrep`, and
the run needs no `semgrep` and no egress beyond the model endpoints:

```bash
vvaharness scan --repo /path/to/target \
  --config vvaharness/config/profiles/sandbox.yaml --semgrep-report semgrep.json
```

**Semgrep run with the scan** needs an image with Semgrep in it and a profile
with the plugin. The shipped `semgrep.yaml` has no `sandbox:` block, so it runs
on the host. Give a copy of `sandbox.yaml` the plugin instead:

1. Build the sandbox image with Semgrep. The default image has none, and a scan
   that loads the plugin warns before the container starts:

   ```bash
   docker build -f docker/sandbox/Dockerfile -t vvaharness-sandbox:local \
     --build-arg VVAHARNESS_IMAGE_VERSION="$(uv run python -c 'import vvaharness; print(vvaharness.__version__)')" \
     --build-arg VVAHARNESS_IMAGE_GIT_SHA="$(git rev-parse --short HEAD)" \
     --build-arg INSTALL_SEMGREP=1 .
   ```

   The image then carries `semgrep`, in a virtualenv of its own, at the version
   pinned in `docker/sandbox/semgrep-requirements.txt`.

2. Copy `sandbox.yaml` to a directory you own, outside the target. In the copy,
   add `plugins` under the existing `sdk:` key (not a second `sdk:`), and give the
   run a route to the Semgrep registry with the `semgrep` grant. Change the
   existing `egress` and `egress_grants` values rather than adding the keys a
   second time:

   ```yaml
   sdk:
     # ... the copy's own sdk keys stay ...
     plugins:
       - name: semgrep
         configs: []
         rulesets: ["p/security-audit", "p/python", "p/secrets"]

   sandbox:
     # ... the copy's other sandbox keys stay ...
     egress: scoped               # was: mediated
     egress_grants: [semgrep]     # was: []; opens semgrep.dev, and nothing else
   ```

3. Run it:

   ```bash
   vvaharness scan --repo /path/to/target \
     --config ~/vvaharness-profiles/sandbox-semgrep.yaml
   ```

**Your own rules, without the registry.** Local rule files need no network, so
the copy can keep `egress: mediated` and needs no grant. List each file as an
absolute path in a directory of its own; the gate mounts that directory
read-only at the same path. A relative, `~` or missing path refuses the scan
before it starts.

```yaml
sdk:
  plugins:
    - name: semgrep
      configs: ["/absolute/path/to/rules/app.yml"]
      rulesets: []
```

If something is missing, the gate says what before the container starts: an
image built without Semgrep, registry rulesets with no route, or a `semgrep`
grant with no rulesets to fetch.

### Run exploit verification in the sandbox

> [!WARNING]
> **Exploit verification (Beta, API only) sends live attack traffic, including
> state-changing requests, to a target on this machine.** Run it only against an
> application you are authorized to test. It turns on when `EV_API_COLLECTION` is
> set; see [features.md](features.md#exploit-verification-add-live-api-evidence).

The shipped `sandbox.yaml` uses `egress: mediated`, which refuses an armed run.
To verify inside the container:

1. Start the target on this machine, on a port of 1024 or above other than 3128
   and 9090. On Linux Docker Engine, make it listen on an interface the Docker
   gateway can reach, not only on `127.0.0.1`
   ([Reachability](#reachability-and-callbacks)).

2. Copy `sandbox.yaml` and give the copy the `ev` grant:

   ```yaml
   sandbox:
     # ... the copy's other sandbox keys stay ...
     egress: scoped          # was: mediated
     egress_grants: [ev]     # was: []
   ```

3. Keep the collection and any certificate files in a dedicated directory, such
   as `~/ev-inputs/`, and set the target as a loopback URL:

   ```bash
   export EV_API_COLLECTION=~/ev-inputs/openapi.json
   export EV_TARGET_URL=http://127.0.0.1:8000
   ```

   Credentials for an authenticated API come from the `EV_AUTH_*` variables,
   and a client certificate from `EV_TARGET_CLIENT_CERT` and
   `EV_TARGET_CLIENT_KEY`.

4. Check readiness. The `sandbox EV egress` and `sandbox EV reachability` rows
   confirm the route and that the target port answers:

   ```bash
   vvaharness doctor --config ~/vvaharness-profiles/sandbox-ev.yaml
   ```

5. Run the scan:

   ```bash
   vvaharness scan --repo /path/to/target --config ~/vvaharness-profiles/sandbox-ev.yaml
   ```

To send no traffic, unset `EV_API_COLLECTION` and start a fresh run without
`--resume`. How the container reaches the target, and what it may send to, is in
[Exploit verification under containment](#exploit-verification-under-containment).

### Clean up

`vvaharness gc` deletes a run's artifacts directory together with its
checkpoints, so copy out any report you need to keep first.

```bash
vvaharness gc --run /path/to/target --dry-run   # show what would be deleted
vvaharness gc --run /path/to/target             # this target, including its contained state
vvaharness gc --max-age-days 14                 # age-based pruning; see below
```

An age-based `gc` deletes runs older than `--max-age-days` and, with
`--keep-runs` (default 100), any beyond the most recent N. It removes a
target's contained state by age only. See
[State directory](#state-directory) for what `gc` handles.

## CI/CD integration

### What a CI job needs

The sandbox runs in a CI job whose environment provides the following:

- **A Docker daemon on the same machine as vvaharness, seeing the same paths.**
  The gate bind-mounts the target, the state directory and the profile by the
  paths it sees, and Docker resolves those paths on the daemon's machine. Run
  vvaharness in a step on the runner or agent machine itself, where Docker is
  installed.
- **Linux or macOS**, with Docker Engine or Docker Desktop
  ([Requirements](#requirements)).
- **Both images, built in the job**, with BuildKit and the
  `VVAHARNESS_IMAGE_VERSION` and `VVAHARNESS_IMAGE_GIT_SHA` build arguments
  ([Build the images](#build-the-images)).
- **A non-root user, and a daemon with its default seccomp profile.** The gate
  prints a `WARN` when either is not the case.
- **A route to the model** that the egress sidecar can take directly. Behind a
  mandatory upstream proxy, `mediated` and `scoped` cannot reach the model; use a
  model gateway the runner reaches directly, or `egress: open`
  ([Not supported](#not-supported)).
- **A state directory on local disk** (`VVAHARNESS_STATE_DIR`). Collect the report
  from it as a job artifact ([Output locations](#output-locations)).

### Setups that do not provide it

- **A job container that reaches the host's daemon through a mounted socket**,
  such as a GitHub Actions `container:` job, a Jenkins `docker.inside` step or an
  Azure DevOps container job. The job sees the workspace at a different path
  from the host, and Docker creates an empty directory in place of each path it
  cannot find, so the contained run does not see your files. Nothing detects
  this.
- **Docker-in-Docker.** A Docker-in-Docker service is a daemon on another machine,
  such as `tcp://docker:2376`, so the gate refuses it. A Docker socket or a
  loopback address counts as local. `sandbox.allow_remote_daemon: true` skips
  only that check: the mounts still resolve on the other daemon's filesystem.
  Set it only for a daemon that sees this machine's filesystem at the same
  paths.
- **A runner with no Docker daemon of its own.**

### In the job

- **Exit codes:** `2` when the gate or the sandbox refuses or fails, otherwise
  the command's own exit code. No terminal is needed.
- **CI secrets stay on the host.** Variables such as `GITHUB_TOKEN`, `AWS_*` or
  `SYSTEM_*` do not cross into the container unless `env_allowlist` names them
  ([Environment](#environment)).

## Best practices

### Local scans

- **Estimate before you scan.** `estimate` runs on the host and spends nothing.
- **Pass the profile with an explicit `--config`** on every command, including
  follow-ups.
- **Use the same sandbox profile for every follow-up**: `--resume`, `remediate`,
  `validate` and `ev-replay`.
- **Keep inputs and outputs in dedicated directories**, such as
  `~/vvaharness-reports/` and `~/ev-inputs/`, not in your home directory itself,
  `/tmp` or the target. Keep `VVAHARNESS_STATE_DIR` on local disk.
- **Rebuild both images after every upgrade**, and the sidecar regularly for squid
  security fixes.
- **Stop a run with Ctrl-C or `SIGTERM`**, which removes the container and the
  sidecar. A process killed outright (`SIGKILL`, a crash) cannot clean up: its
  scan container keeps running, under `mediated` or `scoped` the sidecar and its
  socket volume stay up, and git metadata it created is not moved aside. The
  next contained run removes leftover containers, including a gateway probe or
  sidecar from a run killed during preflight, and prints a `NOTE` for each;
  `docker ps -f label=com.visa.vvaharness.sandbox` lists what is left.
- **Copy out reports you need** before `gc` evicts the run.
- **Don't keep your profile copy, a `config.local.yaml` or `.env` inside the
  target.** The CLI refuses an explicit `--config` inside the scan target.
- **Don't scan a directory inside the state directory.** Its mount can show the
  container other targets' state
  ([Security considerations](#security-considerations)).
- **Don't run an uncontained follow-up against a target while a contained command
  is using it.** Uncontained `remediate`, `validate` and `ev-replay` take no run
  lock, so nothing refuses them; see [State directory](#state-directory).

### CI/CD operators

- **Build both images in the job** ([What a CI job needs](#what-a-ci-job-needs)).
- **Run as a non-root user, on a daemon with its default seccomp profile.** The
  gate prints a `WARN` when either is not the case.
- **Keep `VVAHARNESS_STATE_DIR` on local disk**, not on a network filesystem.
- **Don't push a locally built image to a shared registry.** It embeds your CA
  roots and records your build arguments.
- **Don't set `allow_pull` or `allow_remote_daemon`** unless you trust the
  registry, or the remote daemon shares this filesystem.
- **Don't use `egress: open` on a cloud VM or a shared Docker host.** It reaches
  the instance metadata service and shares Docker's default bridge with other
  containers.

### Untrusted targets

- **Scan a fresh clone.** A fresh clone has no git driver settings for the gate to
  refuse, no stray `.git` directories, and no work of yours for S10 to edit.
  Review `git status` and the diff after a contained run.
- **Keep the network narrow.** Stay on `egress: mediated`. When a run needs more,
  use `scoped` with only the grants it needs. Use `open` only when the sidecar
  cannot reach your model.
- **Cap memory and CPU.** Set `docker.mem_limit` and `docker.nano_cpus` in your
  copy of the profile.
- **Keep fix mode for a clean working tree you will review.** The shipped
  profile stops after S9; turn on S10 with `--remediate` or `remediate` only
  when you mean to.
- **Don't widen `env_allowlist` beyond what a run needs.** Every prefix it names
  crosses into the container at every egress setting.
- **Don't add the `semgrep` grant unless the run fetches registry rulesets.**
  Local rule files need no network.

## Reference

### `sandbox:` settings

A `sandbox:` block that is present but malformed, such as one with an unknown
key, a wrong type, a blank list entry or no `via`, is refused with exit `2`. It
is never treated as "no sandbox". Delete the whole block to run uncontained.

| Key | Default | `sandbox.yaml` | Meaning |
|---|---|---|---|
| `via` | — | `docker` | `docker`, the one shipped backend, or `none`. Required when the block exists. |
| `fs` | `workspace-write` | `workspace-write` | Whether the repository mount is writable; see [Filesystem](#filesystem-fs). |
| `egress` | `open` | `mediated` | How the container reaches the network; see [Egress modes](#egress-modes). |
| `image` | — | `vvaharness-sandbox:local` | A tag, or a digest such as `vvaharness-sandbox@sha256:<digest>`. See [Image](#image). |
| `allow_pull` | `false` | `false` | Pull an absent image instead of refusing. The sidecar image is never pulled. |
| `allow_remote_daemon` | `false` | `false` | Accept a daemon on another machine. Set it only when that daemon shares this filesystem. |
| `timeout_seconds` | none | `28800` (8 hours) | Wall-clock limit for the contained run, so that a run stalled on a lost network still ends. On expiry the container is killed and the command exits `2`. Raise it, or set `null` for no limit, in your copy of the profile. |
| `env_allowlist` | `[]` | `[]` | Extra environment-variable name prefixes to pass into the container; see [Environment](#environment). |
| `egress_grants` | `[]` | `[]` | The destinations an `egress: scoped` run may reach beyond the model endpoints; see [Scoped grants](#scoped-grants). Required under `scoped`, refused under any other `egress`. |
| `docker.pids_limit` | `4096` | `4096` | Process and thread limit. |
| `docker.tmpfs_size` | `1g` | `1g` | Size of the writable `/tmp` and home directory. |
| `docker.mem_limit`, `docker.nano_cpus` | none | none | Memory limit (for example `8g`) and CPU quota in billionths of a CPU. |

#### Image

The image is resolved once, before the container starts, and the run uses that
image ID, so a re-tag during start-up cannot swap it. A digest also pins the
image across runs.

An image you build yourself must carry the root-owned marker file
`/etc/vvaharness/contained`, as `docker/sandbox/Dockerfile` does. The contained
run refuses to start without it, so that a host run given the internal
containment flag cannot act contained.

### Filesystem (`fs`)

`fs` decides only the repository mount. The container's root filesystem is
read-only at both settings.

| Value | Repository mount | Use it for |
|---|---|---|
| `read-only` | Read-only | The tightest write containment, for a scan that stops after S9 and for `ev-replay`. The packaged skills cannot be copied into the target, so S2 and S4 run without them ([SKILLS.md](SKILLS.md)), and S10, S11, `remediate` and `validate` cannot write `<repo>/security-remediation/`. |
| `workspace-write` | Read-write | The shipped setting. S2 and S4 get the packaged skills, and remediation and validation can write their case files. S10 fix mode, when you turn it on, can edit source in the mounted repository. |

Under `egress: none` the repository is mounted read-only whatever `fs` says, and
the run prints a `NOTE` saying so: every stage that writes the repository needs a
model, which that setting cannot reach.

### Egress

The four modes are compared in [Egress modes](#egress-modes), under
Architecture.

#### How `mediated` and `scoped` work

Under `mediated` and `scoped` the only way out is the sidecar:

- The scan container has no network interface except loopback, the same as under
  `none`, so it cannot reach any address directly, including a Docker network
  gateway or the host.
- It shares one in-memory volume with the sidecar, holding a Unix socket. The
  harness relays `127.0.0.1:3128` inside the scan container to that socket, and
  the sidecar hands the connection to squid, which listens on the sidecar's own
  loopback only.
- The container's proxy variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ANTHROPIC_PROXY`,
  `OPENAI_PROXY`) point at that relay. Other loopback traffic bypasses it.
- squid allows `CONNECT` to an allowlisted host on port 443, and plain HTTP on
  port 80 only to a host that an `http://` endpoint URL names. It denies
  everything else, including other protocols such as `ftp://`, and tunnels TLS
  without decrypting it.
- The sidecar runs with a read-only root filesystem, no capabilities and a fixed
  non-root user. It does not reveal its version, its hostname or the container's
  address to the hosts it connects to.
- If the sidecar does not start, the run is refused. A sidecar image without
  `socat` is refused the same way; rebuild it from
  `docker/sandbox/egress.Dockerfile`.

#### What the proxy allows

Under `mediated`, the proxy allows only the model endpoints your profile and
environment use. Nothing else.

The allowlist is derived, never listed by hand, from three sources:

1. The host of every `sdk`, `openai` and `cli` `base_url` in the profile.
2. The host of any `ANTHROPIC_BASE_URL`, `ANTHROPIC_SDK_BASE_URL` or
   `OPENAI_BASE_URL` that crosses into the container.
3. A provider's default host, only while a model role in the profile routes to
   that provider and nothing above names its endpoint: `api.anthropic.com` when
   no `sdk` or `cli` `base_url`, `ANTHROPIC_SDK_BASE_URL` or `ANTHROPIC_BASE_URL`
   is set, and `api.openai.com` when no `openai` `base_url` or `OPENAI_BASE_URL`
   is set. A run that names a gateway, or uses no model of that provider, never
   calls the default, so the default is not allowed. The shipped `sandbox.yaml`
   routes every role to Anthropic, so it gets `api.anthropic.com` alone.

Under `scoped`, each grant adds the one destination it names
([Scoped grants](#scoped-grants)). A tracing endpoint such as
`LANGSMITH_ENDPOINT` or `OTEL_EXPORTER_OTLP_ENDPOINT` is never allowlisted, even
when `env_allowlist` carries it in.

Rules for endpoint URLs:

- **Ports.** Every endpoint host is reachable over HTTPS on port 443. An
  `http://` URL also opens plain HTTP on port 80 for its host. Any other port is
  refused when the profile loads, because the proxy would deny it mid-scan.
- **Hostnames.** A host read off an endpoint URL must be one bare hostname.
  squid's leading-dot form, which matches every name under a domain, is refused,
  and so is a host with `*`, `%`, a space or a trailing dot, or an IPv6 literal.
- **Loopback.** A loopback endpoint (`localhost`, `127.0.0.1`, `::1`) names the
  container itself, not your machine, so a mediated run cannot reach a server
  there. A route `base_url` or a granted destination on loopback is refused when
  the profile loads, including one a variable fills in: `sandbox.yaml` takes
  `sdk.base_url` from `ANTHROPIC_SDK_BASE_URL` and `openai.base_url` from
  `OPENAI_BASE_URL`. A provider variable on loopback that no route takes, such as
  `ANTHROPIC_BASE_URL` under `sandbox.yaml`, prints a `WARN` instead, since it may
  be unused (`ANTHROPIC_BASE_URL` is, whenever `sdk.base_url` is set).

#### Scoped grants

`egress: scoped` is `mediated` plus the destinations named in
`sandbox.egress_grants`, from a closed list. Each grant opens one destination and
lets the one family of variables that destination needs cross. There is no way
to add a host by name.

```yaml
sandbox:
  via: docker
  egress: scoped
  egress_grants: [ingest]
```

| Grant | Opens | Lets cross |
|---|---|---|
| `ingest` | The host of `output.ingest_url` (`VVAHARNESS_INGEST_URL`), where S9 uploads the report | `VVAHARNESS_INGEST_TOKEN` |
| `ev` | The port of each loopback `EV_TARGET_URL`, `EV_AUTH_LOGIN_URL` and `EV_AUTH_TOKEN_URL`, forwarded from the container's loopback to the same port on this machine, and one host-loopback port for the target's out-of-band callback ([Exploit verification under containment](#exploit-verification-under-containment)) | `EV_*` |
| `semgrep` | `semgrep.dev`, where the Semgrep plugin fetches its registry `rulesets`, only when the plugin lists some. Not `metrics.semgrep.dev`: the plugin runs Semgrep with `--metrics=off`. | Nothing |

- An unknown grant, a grant under any other `egress`, and `scoped` with no grant
  are refused when the profile loads.
- When `output.ingest_url` is set but the run gives it no route (`none`,
  `mediated`, or `scoped` without `ingest`), the gate prints a `WARN`, and the
  contained run skips the upload, since its token does not cross. Under `open`
  the upload goes out directly.
- An `output.ingest_verify` set to a CA-bundle path is not mounted into the
  container, so under `open` or the `ingest` grant the contained upload refuses to
  send unverified, and is skipped with an error in the log. Build the CA into the
  image, or upload from a host run.
- The Semgrep plugin's registry rulesets without the `semgrep` grant are handled
  the same way as an upload with no route: the gate prints a `WARN`, and the run
  has no evidence from them.
- The `semgrep` grant opens a public service that accepts user accounts, so, like
  a model endpoint, it is a destination data could be sent to from inside the
  container. Grant it only to a run that fetches registry rulesets.

### Mounts

| Host path | In the container | Mode |
|---|---|---|
| The `--repo` target | `/workspace` | Per `fs` |
| The target's `.git`, under `fs: workspace-write` | `/workspace/.git` | Read-only; see below |
| `$VVAHARNESS_STATE_DIR/contained/<run_id>` (default `~/.vvaharness/state/contained/<run_id>`), this target's own state | `/vvaharness-state` | Read-write at both `fs` settings |
| The directory of the profile the gate chose | `/vvaharness-config` | Read-only |
| The directory of `--step1-config` | `/vvaharness-overlay` | Read-only |
| The directory of `--semgrep-report` | `/vvaharness-semgrep` | Read-only |
| `--workspace` | `/vvaharness-workspace` | Read-write |
| The directory of `--scan-report` | `/vvaharness-report` | Read-write |
| The directory of each file an `inject:` setting names | Where the contained run resolves that setting | Read-only |
| The directory of each Semgrep plugin rule file (`configs`), on a `scan` | The same path | Read-only |
| The directory of each `EV_*` file setting, when exploit verification is armed | `/vvaharness-ev/<setting>` | Read-only |

- **`.git` is read-only** because a hook or `.git/config` written there runs on
  the host at your next git command in the checkout. A symlinked `.git` gets no
  mount, and neither does a target without one. A `.git` the run creates there is
  moved aside when it ends ([Security considerations](#security-considerations)).
- **A path already inside a mount** gets no second mount.
- **Only these paths are mounted.** A host path that a variable names, such as a
  CA bundle, crosses only when it is inside a mount ([Environment](#environment)),
  and `--log-file` works only for a path inside a mounted directory. Build a CA
  into the image, and write the log inside a mount or keep the relayed stderr.
- **An `inject:` file** that does not exist on this machine is skipped with a
  `NOTE`, as a host run skips it. One that cannot be mounted safely, or that would
  break a rule in [What the gate refuses](#what-the-gate-refuses), is skipped with
  a `WARN`. Either way the run has no such context.
- **A Semgrep rule file** (`configs`) that is not an absolute path, not a file, or
  whose directory cannot be mounted refuses the scan, since the plugin would fail
  it.

### What the gate refuses

The gate refuses a run that could let the container see files beyond what the
scan needs.

The gate refuses each of the following with exit `2`, before a container starts.

**Commands and inputs**

- `--repo-file` batch mode, because its entries can name directories nothing
  mounted. Run one contained `--repo` scan per repository.
- A contained command without `--repo`.
- A path flag or `EV_*` file setting that goes through the target but resolves
  outside it, for example through a symlink in the target.

**Mounts**

- A mount whose source is too broad: `/`, a shared system directory such as
  `/tmp`, `/etc` or `/Users`, the per-user temporary directory, or your home
  directory or a directory above it. Keep reports and inputs in a dedicated
  directory, such as `~/vvaharness-reports/`.
- A mount, other than the target's own, whose directory contains the target,
  because it would show the container every checkout beside the target.
- A writable mount (`--workspace`, `--scan-report`, the state mount) that
  overlaps a read-only one (the target under `fs: read-only`, its `.git`, the
  profile's or `--step1-config`'s directory, an `EV_*` file's directory), in
  either direction, because the read-only files would be writable through a
  second path.
- A `VVAHARNESS_STATE_DIR` that is the target or inside it, at either `fs`
  setting, and any other mount that contains the state directory or sits inside
  it, because the state directory holds every target's findings and the database
  that host commands trust. A target inside the state directory is allowed.

**Git configuration in the target**

Git runs a filter, textconv, external-diff or merge driver on the target's files
inside the container, where the run holds your model credentials, and the
image's hook and `core.fsmonitor` pins cannot reach it. So the gate refuses, at
either `fs` setting:

- A target whose git config sets such a driver, or includes another config file.
  It checks `.git/config`, `.git/config.worktree` and each submodule's own config
  (`.git/modules/<path>/config`).
- A `.git` that is a symlink or holds a `commondir`, a symlinked `.git/config`,
  and a `gitdir:` or `commondir` pointer that names a container path
  (`/workspace`, `/vvaharness-…`) or goes through a symlink in the target. Each of
  these could place such config on the writable mount out of the check's sight.

A `.git` that is a `gitdir:` pointer file is followed when it points into the
target, and the git directory it names is checked and mounted read-only too. One
that points elsewhere on this machine is not mounted, so git in the container
finds nothing there. A fresh clone has none of these settings; remove the
setting, or scan a fresh clone.

**Spelling and links**

- A `--repo` spelled differently from the directory's own name only in case, on a
  case-insensitive volume such as the macOS default. Each spelling would get its
  own run lock and state, so two commands against one target would not exclude
  each other. The error names the spelling to pass.
- A `--config` that is a symbolic link into another directory, when either
  directory holds a `config.local.yaml`: this machine would apply the overlay
  beside the link, the container the one beside the profile it points to. Pass
  the profile's real path.

The gate compares directories as the filesystem sees them, not as they are
spelled: on a case-insensitive volume, `Repo` and `REPO` are one directory.

### Environment

A host variable crosses into the container only when it belongs to one of these
families, and only when the run can use that family. Every other variable stays
on the host.

| Family | Crosses under |
|---|---|
| `VVAHARNESS_*`, the harness's settings | Every `egress` |
| `LANG`, `LC_ALL`, `TZ` | Every `egress` |
| The model keys, endpoints, proxies and TLS files the harness reads: `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_SDK_API_KEY`, `ANTHROPIC_BASE_URL`, `ANTHROPIC_SDK_BASE_URL`, `ANTHROPIC_PROXY`, `ANTHROPIC_SDK_CA_CERT`, `ANTHROPIC_SDK_CLIENT_CERT`, `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `OPENAI_PROXY`, `OPENAI_CA_CERT` | `mediated`, `scoped`, `open` |
| `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, in either case | `mediated`, `scoped`, `open` |
| `VVAHARNESS_TLS_CLIENT_KEY`, the model gateway's TLS client key | `mediated`, `scoped`, `open` |
| `VVAHARNESS_INGEST_TOKEN` | `scoped` with the `ingest` grant, `open` |
| `VVAHARNESS_GHE_TOKEN`, `VVAHARNESS_GHE_ARCHIVED_TOKEN` | `open` only |
| `EV_*`, exploit verification's settings and credentials | `scoped` with the `ev` grant, `open` |

Under `egress: none` there is no network, so only the first two families cross.
A variable in two families, such as `VVAHARNESS_GHE_TOKEN`, crosses only where
both do. `sandbox.env_allowlist` names extra prefixes, which cross at every
setting. In addition:

- Any other `ANTHROPIC_*` or `OPENAI_*` name does not cross, including one only a
  model library reads, such as `ANTHROPIC_CUSTOM_HEADERS`, and the session
  variables a coding agent that launches the scan exports, such as
  `ANTHROPIC_MODEL`. Name one in `env_allowlist` if the run needs it.
- `GEMINI_*` and `GOOGLE_*` do not cross: only `doctor` reads them, for a Gemini
  CLI the image does not carry.
- `CLAUDE_*` and `GITHUB_TOKEN` do not cross. The run does not need them, and a
  coding agent that launches the scan exports its own session variables under
  `CLAUDE_`.
- `LANGSMITH_*` and `LANGCHAIN_*` cross only when `env_allowlist` names them, so
  tracing cannot become an unnoticed egress path.
- `VVAHARNESS_ALLOW_CWD_CONFIG` never crosses.
- A value that is a host path crosses only when the path is inside a mount, and
  is rewritten to its container path; otherwise the variable is dropped.
- The gate sets `VVAHARNESS_STATE_DIR` to the state mount, so checkpoints and
  `--resume` outlive the container.

### Container settings

Every contained run gets:

- a read-only root filesystem, with writable `tmpfs` only for `/tmp` and the
  home directory;
- all Linux capabilities dropped, and `no-new-privileges`;
- a process limit and an init process;
- your uid and gid, so files it writes into the repository are owned by you.

Its working directory is the installed harness (`/opt/vvaharness`), never the
repository mount, and the image sets `PYTHONSAFEPATH=1`, so a module planted in
the target cannot shadow the harness.

### Profile and trust

- The gate reads the profile before anything is contained, so it applies the same
  config trust check as the commands it contains
  ([Configuration](USER_GUIDE.md#select-and-safely-override-a-profile)). A profile
  inside the scan target cannot choose the image, mounts or environment of the
  run that scans it, unless you set `VVAHARNESS_ALLOW_CWD_CONFIG=1` on the host.
- The profile the gate chose is mounted and passed to the contained run
  explicitly, so the container does not pick its own.
- `scan`, `remediate`, `validate` and `ev-replay` given `-h` or `--help` print
  their help without starting a container.
- The container's output is relayed to your terminal with every control character
  except newline and tab replaced by a space, on stdout and stderr alike and
  whether or not they are a terminal, because the scanned target can influence
  it. The harness's own output on stdout is JSON, which carries a control
  character only in an escaped `\uXXXX` form the scrub leaves untouched, so a
  machine reader of it loses nothing.

### Output locations

Each target gets its own state subtree, `$VVAHARNESS_STATE_DIR/contained/<run_id>`,
which the container sees as `/vvaharness-state`, so a contained run can neither
read nor change another target's state, unless the target directory contains
other targets' state, such as `$VVAHARNESS_STATE_DIR/contained`
([Security considerations](#security-considerations)). An uncontained run is
unchanged.

| Output | Uncontained run | Contained run |
|---|---|---|
| Markdown report, SARIF, `findings.json`, `*_errors.jsonl` | `<repo>/security-scan/` | `artifacts/<run_id>/<instance_id>/` in the target's state subtree, printed as `[out] artifacts dir /vvaharness-state/...` |
| `ev-replay` report and its `.json` sidecar | `<repo>/security-scan/` | The artifacts directory of the run whose stored requests it replayed |
| S10 and S11 case files | `<repo>/security-remediation/` | `<repo>/security-remediation/`; needs `fs: workspace-write` |
| Run manifest | The working directory | Beside the report, because the container's working directory is read-only; the state subtree if the run stops before that directory exists |
| Checkpoints and code-graph workspace | `$VVAHARNESS_STATE_DIR` | The target's state subtree |

`<run_id>` is the hash of the target path that also names its checkpoints, and
each contained invocation gets its own `<instance_id>`, so a later scan does not
overwrite an earlier report. The directories are created owner-only.

- **Finding a report again.** Report discovery checks both locations, repository
  first. `validate` reads the case files under `<repo>/security-remediation/`,
  which S10 writes in either mode.
- **The run manifest** gains a `sandbox` section: whether the run was contained,
  the version and commit baked into the image, and whether the profile the gate
  chose is the one the contained run loaded (`config_forward_ok`); see
  [Record a run for audit](#record-a-run-for-audit).

### State directory

- **Follow-up commands see only state from the same side.** A contained run's
  state is visible only to contained commands, and an uncontained run's only to
  uncontained ones.
- **Run lock.** On Docker Desktop, file locks do not cross the state-directory
  mount, so every contained command takes its target's run lock on the host. A
  second contained command, or a host scan, against the same target is refused
  while one runs, and `gc` leaves that target's contained state alone.
  Uncontained `remediate`, `validate` and `ev-replay` take no run lock, so they
  are not refused.
- **Retention.** `vvaharness gc` deletes a run's artifacts directory together
  with its checkpoints. `gc --run <repo>` also removes that target's contained
  state subtree, and an age-based `gc` removes subtrees not written for
  `--max-age-days`. Because the contained run writes that subtree, `gc` reclaims a
  directory in it that the run made unreadable and a tree nested deeper than the
  open-file limit, and ignores a modification time more than a day in the future
  when it judges age. A chain locked deeper than a few dozen levels is left with a
  `WARN` rather than retried without bound; evict it with `gc --run` after fixing
  its permissions.
- **Keep the state directory on local disk.** SQLite's write-ahead log is unsafe
  on a network filesystem, and `doctor` warns when it finds one.
- **The state directory is a trust boundary.** A container writes only its own
  target's subtree. The host never opens that subtree's database, and `gc` deletes
  it without reading it. Whatever reads state still checks it: run and instance
  IDs must have the exact form vvaharness creates, no directory under the state
  root may be a symlink, a database that defines a trigger or view is refused, and
  `remediate` reads a report from there only as a regular file inside the state
  root. A malformed ID stops the command with an error that tells you to evict the
  run (`vvaharness gc --run <repo>`) or remove the state directory.

### Exploit verification under containment

Exploit verification (Beta, API only) still targets only this machine. Inside a
container, `127.0.0.1` is the container itself, so containment changes how
exploit verification reaches your target, not where it may send.

#### Egress and which commands are armed

- Exploit verification needs `scoped` with the `ev` grant, or `egress: open`. A
  profile that pairs `none`, `mediated`, or `scoped` without `ev` with an armed run
  is refused before the container starts:
  `ERROR: exploit verification needs a route to its target, but sandbox.egress is 'mediated': …`.
  The message names what armed the run, so you can switch egress or disarm
  exploit verification.
- Only `scan` and `ev-replay` are armed. `remediate` and `validate` never verify,
  so they get no exploit-verification bridge, forwarded port, out-of-band
  callback, input mount or `EV_*` setting, although under `egress: open` they
  still share Docker's default bridge like any `open` run.
- `ev-replay` is contained like a scan, because it judges responses from the
  target. It always counts as a verifying run, with or without
  `EV_API_COLLECTION`: it gets the route to the target and the input mounts, and
  under `none`, `mediated`, or `scoped` without `ev` the gate refuses it before a
  container starts. It writes its report into the state artifacts directory, so
  `fs: read-only` works.
- A resumed run whose collection comes only from its checkpoint does not count as
  armed under `enabled: auto`, so it gets no route to the target. Export
  `EV_API_COLLECTION` again to resume a contained exploit-verification run.

#### Target and forwarded ports

Keep the target running on this machine, and keep writing `EV_TARGET_URL` as a
loopback URL, such as `http://127.0.0.1:8000`.

- **Under `scoped` with `ev`**, loopback URLs are not rewritten. The container
  listens on the same loopback port and forwards it, through the sidecar, to that
  port on this machine, so exploit verification still sends only to loopback.
  The forwarded ports are those of each loopback `EV_TARGET_URL`,
  `EV_AUTH_LOGIN_URL` and `EV_AUTH_TOKEN_URL`, or the scheme's default port when
  the URL names none. Nothing else on this machine is reachable, and the model
  proxy still decides every other destination.
- **Refused ports.** A port below 1024, which the unprivileged container cannot
  listen on, port 3128 (the model proxy's) and port 9090 (the out-of-band
  listener's) are refused before the container starts.
- **IPv4 only.** Write the target as `127.0.0.1` or `localhost`, not `[::1]`: the
  forward listens on IPv4 loopback.
- **Under `open`**, a loopback `EV_TARGET_URL`, `EV_AUTH_LOGIN_URL` or
  `EV_AUTH_TOKEN_URL` is rewritten inside the container to the host-gateway
  address the Docker daemon reports.

#### Allowed destinations

A contained run accepts loopback, plus only the host-gateway addresses the Docker
daemon reports, and `host.docker.internal` when it resolves to one of them. Every
other address is refused, including other LAN addresses.

- A gateway value that is not an IP literal in a range a Docker bridge uses (RFC
  1918, or unique-local IPv6 `fc00::/7`), such as a public address,
  `169.254.169.254` or another reserved range, is ignored, which leaves the run
  loopback-only.
- The gateway counts only when the gate started the container. A
  `VVAHARNESS_EV_HOST_GATEWAY` set on the host is ignored and never crosses into
  the container.
- The gateway also requires the marker file `/etc/vvaharness/contained`, which
  the image bakes in as root, so passing the containment flag on a host does not
  admit it. A contained run refuses to start in an image without the marker
  ([Image](#image)).

#### Reachability and callbacks

- **Reachability.** On Linux Docker Engine the gateway is the bridge address, so
  a target that listens only on `127.0.0.1` may not answer, under `open` and
  `scoped` alike. Make the target listen on an interface the Docker gateway can
  reach. `doctor` probes the target port from the host.
- **Out-of-band callbacks under `open`.** The listener binds port 9090 on the
  container's interfaces. That port is published only on host loopback, at a free
  port reserved when the container is created, and `EV_OOB_URL` is set to that
  published address.
- **Out-of-band callbacks under `scoped`.** The listener binds the container's
  loopback only, and the sidecar publishes the callback port instead, on host
  loopback at a free port reserved when the run starts. It hands each callback
  over the shared volume to the listener, and `EV_OOB_URL` is set to the published
  address. Before the scan starts, the gate connects to that port and refuses the
  run unless the sidecar sees the connection.
- Other containers on Docker's default bridge can reach the sidecar's side of the
  callback port, as they reach the listener under `open`. A callback counts only
  when it carries a nonce the run minted.

#### Input files

For each of `EV_API_COLLECTION`, `EV_TARGET_CA_CERT`, `EV_TARGET_CLIENT_CERT` and
`EV_TARGET_CLIENT_KEY` that is set, its directory is mounted read-only at
`/vvaharness-ev/<setting>`, and the variable is rewritten.

- A `~` or relative path means what it does on the host, relative to the
  directory you run vvaharness in.
- A path that does not exist is refused, and so is a file directly in a directory
  too broad to mount, such as your home directory, `/tmp` or `/`, because its
  directory would be mounted. Keep inputs in a dedicated directory, such as
  `~/ev-inputs/`.
- A file inside the target, such as a collection the repository ships, needs no
  extra mount. One reached through a symlink in the target that resolves outside
  it is refused.

## Risks, limitations, and trust boundaries

### Security considerations

The sandbox bounds what a run can reach. These choices stay with you:

- **Data sent to the model.** The container holds your model credentials and
  sends source to your provider, as a host run does. Apply
  [Data sent to the LLM provider](security.md#data-sent-to-the-llm-provider).
- **Fix mode.** When you turn on S10, or run `remediate` in its default fix mode,
  it edits source in the mounted repository. Review every change before you merge
  it.
- **The checkout is writable under `fs: workspace-write`.** Only the top-level
  `.git` is mounted read-only, and a target without one, such as a folder inside a
  larger checkout, gets none, so a run can write a new `.git` in a subdirectory.
  Git metadata it creates at the root of a target that had none (a `.git`, or a
  bare layout such as `HEAD`, `objects`, `refs` and `config`, which can take the
  target's own files of those names with it) is moved into
  `.git.vvaharness-quarantine-<time>`, or for a bare layout
  `.git.vvaharness-quarantine-<time>-bare`, with a `WARN` when the run ends.
  Review `git status` after a contained run, before you run git in a subdirectory
  of it, and delete any quarantined metadata you do not need.
- **A target inside the state directory can see other targets' state.** The gate
  allows a `--repo` inside `VVAHARNESS_STATE_DIR`, and if that directory holds
  other targets' state, such as `$VVAHARNESS_STATE_DIR/contained`, the container
  sees it, writable under `fs: workspace-write`. Scan a directory outside the
  state directory.
- **Memory and CPU are uncapped by default**, so a legitimate large scan is never
  stopped by a guessed limit; only the process count is capped. For untrusted
  targets, set `docker.mem_limit` (for example `8g`) and `docker.nano_cpus`.
- **`egress: open` is unrestricted.** It reaches any destination, including
  services on this machine: on Docker Desktop, `host.docker.internal` reaches
  services bound to the host's loopback, and on Linux Docker Engine the bridge
  gateway reaches services bound to all interfaces. Other containers on Docker's
  default bridge can reach it back, and on a cloud VM it reaches the instance
  metadata service. The gate prints a `WARN` on every `open` run. Prefer
  `mediated` or `scoped`.
- **WSL mirrored networking shares loopback with Windows.** With
  `networkingMode=mirrored`, `localhost` inside every WSL distribution is also
  Windows' loopback, so exploit verification's localhost-only rule then covers
  services running on Windows too: a loopback `EV_TARGET_URL`, `EV_AUTH_LOGIN_URL`
  or `EV_AUTH_TOKEN_URL` can name one. Check that each port you name belongs to
  the target you are authorized to test, and turn mirrored networking off when you
  no longer need it.
- **The allowlist also reads the environment.** Under `mediated` and `scoped`,
  endpoint variables such as `ANTHROPIC_BASE_URL` add hosts, as does a provider's
  default host while a role uses that provider and nothing names its endpoint.
  Review the environment as well as the profile
  ([What the proxy allows](#what-the-proxy-allows)).
- **You build the proxy image.** The sidecar is whatever image you tag
  `vvaharness-egress:local`, and it keeps the squid version it was built with.
  Build it from `docker/sandbox/egress.Dockerfile`, and rebuild it regularly for
  squid security fixes.
- **Authorization.** Containment does not make it acceptable to scan code, or to
  send exploit traffic to a target, that you are not authorized to test.

### Not supported

| Not supported | Instead |
|---|---|
| Windows itself (outside WSL2) | Run inside WSL2 ([Windows: run inside WSL2](#windows-run-inside-wsl2)). |
| Under WSL2, a Windows drive such as `/mnt/c` for the repository, target, collection, `.env`, profile or state directory. Files there read as group- and world-writable, so vvaharness ignores a `.env` and refuses an overlay there. | Keep them on the distribution's Linux filesystem, for example under your home directory. |
| Docker Desktop's own `docker-desktop` WSL distribution. | Install a separate distribution, such as Ubuntu, and turn on WSL integration for it. |
| `--repo-file` batch mode | Run one contained `--repo` scan per repository. |
| `via: cli` roles, and S11 on `via: sdk`. The image has no `claude` CLI, and your host `claude` login is never mounted into the container. | Use `via: deepagents`, `via: sdk` or `via: openai`, as `sandbox.yaml` does. |
| An upstream proxy under `mediated` or `scoped`. The sidecar connects out directly, not through a host `HTTPS_PROXY`. | Use a model gateway this machine reaches directly, or `egress: open` with the proxy variables set. |

## Design principles

The sandbox is self-hosted: it runs on your machine or CI runner, from images you
build from this repository, and no vvaharness service takes part in the run. It
is configurable per profile, from no network at all, through the model
endpoints only, to a closed list of named extra destinations, with the
filesystem, resource and time limits you set. Its trust model is written down:
this document states what the sandbox bounds, what it refuses before a container
starts, and what stays with you, so you can judge it against your own
requirements before you rely on it.

## Further reading

[USER_GUIDE.md](USER_GUIDE.md) · [security.md](security.md) ·
[features.md](features.md#exploit-verification-add-live-api-evidence) ·
[integrations.md](integrations.md) · [limitations.md](limitations.md) ·
[SECURITY.md](../SECURITY.md)
