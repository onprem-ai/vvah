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

# Sandbox (SBX, Beta): run vvaharness inside Docker

Run `scan`, `remediate`, `validate` and `ev-replay` inside a Docker container. The operating system then limits what a hostile repository can read, write and reach. This page is for operators who scan code they do not fully trust.

The sandbox is Beta: its `sandbox:` settings can still change. It is opt-in; without it, vvaharness runs on your host.

> [!IMPORTANT]
> **The sandbox narrows what a hostile repository can reach. It does not make scanning untrusted code safe on its own.**
>
> - The container holds your model credentials and sends source to your model provider.
> - The shipped `sandbox.yaml` turns S10 and S11 off. S10 fix mode (`--remediate`, or `vvaharness remediate`) edits the mounted repository.
> - Reaching more than the model endpoints needs a changed `egress` setting, and for `scoped` a named grant.
>
> Read [What it does not stop](#what-it-does-not-stop) and [Not supported](#not-supported) before you rely on it.

On this page, the *gate* is the set of checks that vvaharness runs on your machine before it starts a container, and the *sidecar* is the second container that carries all outbound traffic under `mediated` and `scoped`.

## What the sandbox protects against

**What you get:** an operating-system boundary around one vvaharness command. **When to use it:** for third-party code or an unreviewed fork. **What to do:** pass `sandbox.yaml` with `--config` ([Quick start](#quick-start)).

Without the sandbox, checks inside vvaharness's own process confine the file tools ([Execution boundary](security.md#execution-boundary)). If one is bypassed, the run reaches whatever your account reaches. The sandbox moves the limit to the operating system:

| | Without the sandbox | With the sandbox |
|---|---|---|
| Read | Any file your account can read | Only the image and the directories mounted for the run ([Mounts](#mounts)) |
| Write | Anywhere your account can write | Only the target (under `fs: workspace-write`), its own state subtree, the directories of `--workspace` and `--scan-report`, and in-memory scratch space |
| Network | Any destination | Under the shipped `egress: mediated`, only the run's model endpoints |
| Credentials | Every credential your account can read | Your model keys, because model calls need them. Other variables stay on the host unless [Environment](#environment) lets them cross. |
| Privileges | Your user's | Your uid and gid, no capabilities, a process limit ([Container security posture](#container-security-posture)) |

It targets three attacks:

- **Prompt injection.** Text in the repository steers the model's file tools to read credentials or other checkouts, then send them out. The run reads only the image and mounted directories, and sends only to its model endpoints and your grants.
- **Network pivot.** The run reaches internal services, services on your machine, other containers or a cloud metadata service. The container has no network interface except loopback, and its only way out is the sidecar ([How a contained run reaches the network](#how-a-contained-run-reaches-the-network)).
- **Git driver execution.** A driver in the repository's git config runs a command where your model keys are, or git metadata the run plants runs at your next git command on the host. The gate refuses a config that names a driver, mounts the target's `.git` read-only, and moves aside metadata the run creates at the target's root.

### What it does not stop

- **Data sent to a destination the run may reach.** Your model provider receives source by design ([Data sent to the model provider](security.md#data-sent-to-the-model-provider)). A granted destination such as `semgrep.dev` accepts data too.
- **Everything under `egress: open`.** It reaches every destination, including services on this machine, and other containers can reach back.
- **A secret file in a mounted directory.** A flag or an `EV_*` setting that names a file mounts its whole directory, so a `.env` beside it is readable ([Mounts](#mounts)).
- **A target inside the state directory.** The gate allows it, and the container then sees other targets' state. Scan a directory outside the state directory.
- **Changes to the target.** Under `fs: workspace-write` the run can write any file in the target, and S10 fix mode edits source by design.
- **A `.git` written in a subdirectory.** Only the target's top-level `.git` is mounted read-only, and the gate moves aside only git metadata at the root ([If the run created git metadata](#if-the-run-created-git-metadata)). Review `git status` before you run git in a subdirectory.
- **An allowlist that also reads the environment.** Endpoint variables such as `ANTHROPIC_BASE_URL` add hosts ([What the proxy allows](#what-the-proxy-allows)).
- **Runaway resources and flaws below the container.** Memory and CPU are uncapped unless you set `docker.mem_limit` and `docker.nano_cpus`. Docker enforces the boundary, and vvaharness sets no seccomp or AppArmor profile of its own.
- **Unauthorized targets.** Containment does not make it acceptable to scan code, or send exploit traffic to a target, that you are not authorized to test ([What not to scan](security.md#what-not-to-scan)).

If any of these could come from the code you scan, use `egress: mediated` or `scoped`, scan a fresh clone, and review the result. All Beta limits are in [Docker sandbox (Beta)](limitations.md#docker-sandbox-beta). Report a vulnerability in the sandbox itself as [SECURITY.md](../SECURITY.md#reporting-a-vulnerability) says.

## How it works

The gate on your host checks everything and starts the containers. The containers run the command.

| Question | Answer |
|---|---|
| What runs inside | `scan`, `remediate`, `validate` (and its `s11` alias) and `ev-replay`. Every other command, such as `doctor`, `setup`, `estimate`, `gc` and `dedup`, runs on the host. |
| How | The CLI runs the same command inside a container from a locally built image, with every path rewritten to its mount. Output streams to your terminal, and the command returns the contained run's exit code. |
| Turn it on | Pass a profile with a `sandbox:` block through `--config`, normally the shipped `vvaharness/config/profiles/sandbox.yaml`. A profile without the block runs uncontained. |
| Turn it off for one run | Add `--no-sandbox` to `scan`, `remediate`, `validate` or `ev-replay`. The flag does not appear in `--help`. |
| When it cannot start | It prints one `ERROR:` line and exits `2`. A profile that asks for containment never falls back to an uncontained run. |

### How a contained run reaches the network

Under `mediated` and `scoped`, the scan container has no network interface except loopback. Every connection leaves through the sidecar:

1. The run sends model traffic to its proxy variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ANTHROPIC_PROXY`, `OPENAI_PROXY`), which point at `127.0.0.1:3128` in the scan container. The model clients use this relay even for a host that the profile's `no_proxy` covers.
2. A relay copies each connection over a per-run, in-memory Unix socket to the sidecar, where `socat` hands it to `squid`.
3. `squid` allows `CONNECT` on port 443 to allowlisted hosts, and plain HTTP on port 80 only to a host that an `http://` endpoint names. It denies everything else and tunnels TLS without decrypting it.
4. The sidecar connects out through Docker's default bridge, or through an upstream proxy ([Behind a company proxy](#behind-a-company-proxy)).

<p align="center">
<img src="images/sandbox-egress.svg" alt="A loopback-only scan container sends traffic through a relay and socket volume to a sidecar proxy that allows listed destinations, optionally through an upstream proxy, and denies the rest." width="820">
</p>

Under `scoped`, each grant adds the one destination it names ([Scoped grants](#scoped-grants)). If the sidecar reports no listening socket within 20 seconds, the run is refused. A sidecar image without `socat` is refused too: rebuild it ([Build the images](#build-the-images)).

### Egress modes

| `egress` | Network path | Reaches | Use when |
|---|---|---|---|
| `none` | No network of its own, no sidecar | Nothing. The repository is mounted read-only. | Only S0, and S1 without its auto-exclude survey, with `--skip-preflight --stop-after s1`. No stage that calls a model can run. A missing-credential message says `sandbox.egress: none gives the run no network, so no model credential is passed in`; exporting a key does not help. |
| `mediated` (shipped) | Loopback only; through the sidecar | The model endpoints only ([What the proxy allows](#what-the-proxy-allows)) | A scan or follow-up that needs only a model, including a scan of untrusted code. |
| `scoped` | The same as `mediated` | The model endpoints, plus what each grant opens ([Scoped grants](#scoped-grants)) | A run that also uploads its report, verifies exploits against a local target, or fetches Semgrep registry rulesets. Grant only what the run uses. |
| `open` | Docker's default bridge, unrestricted | Any destination, including services on this machine, other containers and cloud metadata. The gate prints a `WARN` on every run, and the proxy settings in your Docker client config, credentials included, reach the container. | Only when a run needs more than `scoped` grants. A company proxy needs `sandbox.upstream_proxy`, not `open` ([Behind a company proxy](#behind-a-company-proxy)). Never on a cloud VM or a shared Docker host. |

> [!WARNING]
> A `sandbox:` block with no `egress` key gets `egress: open`, which is unrestricted. Always write `egress` explicitly.

### Container security posture

| Setting | Scan container | Sidecar (`mediated`, `scoped`) |
|---|---|---|
| Root filesystem, capabilities | Read-only; all dropped | Read-only; all dropped |
| `no-new-privileges`, init process | Yes | Yes |
| User | Your uid and gid | Fixed unprivileged user `65534:65534` |
| Process limit | 4096 (`docker.pids_limit`) | 4096 |
| Writable scratch | In-memory `/tmp` and home directory, 1 GB each (`docker.tmpfs_size`), `noexec,nosuid,nodev` | In-memory, 64 MB each |
| Image | Built locally, pinned by ID. Pulled only with `allow_pull: true`. | Built locally, pinned by ID. Never pulled. |
| System-call filter | Docker's default seccomp profile | Docker's default seccomp profile |

The image also removes setuid bits, runs the harness from its own install directory (never from the repository mount), and pins git hooks and `fsmonitor` off. Every container and volume the gate starts carries the label `com.visa.vvaharness.sandbox`. The gate prints a `WARN` when the daemon applies no seccomp profile, and when you run as root, because the container then runs as root too.

## Get started

### Quick start

Run these from a checkout of the repository, which the image builds need as their build context.

```bash
uv sync --extra sandbox                    # with pip: pip install '.[sandbox]', then activate the environment and drop `uv run`
```

Build both images ([Build the images](#build-the-images)), then:

```bash
uv run vvaharness doctor --config vvaharness/config/profiles/sandbox.yaml
uv run vvaharness estimate --repo <path>
uv run vvaharness scan --repo <path> --config vvaharness/config/profiles/sandbox.yaml
```

### Requirements

| Need | Detail |
|---|---|
| Platform | Linux or macOS, or Windows inside WSL2 ([Windows: run inside WSL2](#windows-run-inside-wsl2)). Windows itself is refused. |
| Docker | A running local Docker Engine or Docker Desktop. A `DOCKER_HOST` or Docker CLI context that names another machine is refused. |
| Python extra | The `sandbox` extra from [Quick start](#quick-start). Without it, a `via: docker` profile is refused with a message that names the extra. |
| macOS file sharing | Docker Desktop must share every path the run mounts (Settings, Resources, File sharing), or the container fails to start. |

#### Windows: run inside WSL2

In Windows itself, a contained run stops with "the docker sandbox runs the container as the invoking user's uid:gid, which this platform does not have". Use a WSL2 Linux distribution instead:

1. Turn on Docker Desktop's WSL integration for that distribution (Settings, Resources, WSL integration).
2. Inside the distribution, clone vvaharness. Keep the repository, the target, the collection and the state directory on the Linux filesystem, not under `/mnt/c`. Files on `/mnt/c` read as group- and world-writable, so vvaharness ignores such a `.env` and refuses such a `config.local.yaml` overlay. For a file you copy in, run `chmod 600` on it and `chmod go-w` on its directory.
3. Follow [Quick start](#quick-start). For exploit verification, run the target inside the same distribution.

### Credentials in the container

General credential setup, and which credential wins when several are set, are in [Credentials and `.env`](USER_GUIDE.md#credentials-and-env). These points are specific to the container:

- **Variables load on the host first.** Only the families that [Environment](#environment) lists cross. A `.env` inside the target is ignored.
- **The image has no `claude` CLI, and your host login is never mounted.** A role on `via: cli`, a role with no `via:`, and S11 on `via: sdk` cannot run in the container. The shipped `sandbox.yaml` routes every role to `via: deepagents`. For other roles use `via: openai`, or `via: sdk` (not for S11).
- **The gate refuses such a role before any container starts**, with exit `2` and a message that names the role. It checks only the roles the command calls, so an off stage such as S10 does not block a run. With exploit verification armed, even `--stop-after ev` does not get its roles past this check.
- **Credentials follow each role's route.** `deepagents` roles read the `sdk:` block's variables (`ANTHROPIC_SDK_API_KEY`, `ANTHROPIC_SDK_BASE_URL`). S11 reads `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN`, and `ANTHROPIC_BASE_URL`. `via: openai` roles read `OPENAI_API_KEY`, and `OPENAI_BASE_URL` for a gateway.

For a gateway or a private CA, see [Connect through a gateway or private CA](models.md#connect-through-a-gateway-or-private-ca) and [Enterprise networks](#enterprise-networks-private-ca-and-pypi-mirror).

### Build the images

Build the sandbox image from the repository root, so that the source is in the build context. The build needs BuildKit. With pip instead of `uv`, write `python` for `uv run python`.

```bash
docker build -f docker/sandbox/Dockerfile -t vvaharness-sandbox:local \
  --build-arg VVAHARNESS_IMAGE_VERSION="$(uv run python -c 'import vvaharness; print(vvaharness.__version__)')" \
  --build-arg VVAHARNESS_IMAGE_GIT_SHA="$(git rev-parse --short HEAD)" .
```

The build arguments label the image with its version and commit. `doctor` warns when the version differs from the installed harness, and the run manifest records both. Then build the sidecar, which `mediated` (the shipped setting) and `scoped` need:

```bash
docker build -t vvaharness-egress:local - < docker/sandbox/egress.Dockerfile
```

Leave `sandbox.allow_pull` off: a pulled image is whatever a registry returns. The sidecar is never pulled or built for you, because every outbound request passes through it. For a profile that loads the Semgrep plugin, add `--build-arg INSTALL_SEMGREP=1` ([Run Semgrep in the sandbox](#run-semgrep-in-the-sandbox)).

> [!IMPORTANT]
> Rebuild both images after every upgrade. A stale image scans with the code it was built from, so results can differ from the installed version. A stale sidecar also keeps the `squid` version it was built with, so rebuilding it picks up security fixes.

### Check readiness

For a profile with a `sandbox:` block, `doctor` adds rows for the Docker daemon, both images, the model routes, an upstream proxy, the state directory's filesystem and, when exploit verification is armed, its route and target. It never pulls an image. See [Check readiness with `setup` and `doctor`](USER_GUIDE.md#check-readiness-with-setup-and-doctor).

### Run a first contained scan

Run the `estimate` and `scan` from [Quick start](#quick-start). `estimate` runs on the host. `sandbox.yaml` has S10 and S11 off, so the scan reports vulnerabilities and edits no source.

> [!NOTE]
> Always pass the profile with an explicit `--config`. An auto-detected `./config.yaml` that the config trust check ignores falls back to the packaged default, which has no `sandbox:` block, so the run is uncontained.

The contained run prints container paths such as `/vvaharness-state/...`. When it ends, the gate prints a `NOTE` that maps each one to its place on this machine (for example `/workspace` to `<path>`, `/vvaharness-state` to `<state dir>/contained/<repo_id>`) and, for a `scan`, tells you to resume with `--resume` here, not with the container's resume hint.

### Find the report and run follow-up commands

A contained scan writes its report, SARIF and `findings.json` into the state directory, not into `<repo>/security-scan/`: `$VVAHARNESS_STATE_DIR/contained/<repo_id>/artifacts/<repo_id>/<scan_id>/` (default state directory `~/.vvaharness/state`; see [Output locations](#output-locations)). A contained run's state is visible only to contained commands, so run follow-ups with the same sandbox profile:

```bash
vvaharness scan --repo <path> --config vvaharness/config/profiles/sandbox.yaml --resume
vvaharness remediate --repo <path> --config vvaharness/config/profiles/sandbox.yaml --mode report-only
```

Standalone `remediate` looks for the report in `<repo>/security-scan/` first, then in the state artifacts directory, and says which it used.

## Use the sandbox

### Turn on remediation and validation

S10 and S11 are off in `sandbox.yaml`. Turn them on only for a clean working tree that you will review. In its default fix mode, S10 edits source in the mounted repository.

```bash
vvaharness scan --repo <path> --config vvaharness/config/profiles/sandbox.yaml --remediate   # S10 at the end of the scan
vvaharness remediate --repo <path> --config vvaharness/config/profiles/sandbox.yaml
vvaharness validate --repo <path> --config vvaharness/config/profiles/sandbox.yaml
```

- `--remediate` turns on S10 only. For S11 in the scan, set `step_remediate.enabled: true` and `step_validate.enabled: true` in a copy of the profile ([Change a setting](#change-a-setting)).
- S10, `remediate` and `validate` write `<repo>/security-remediation/`, so they need `fs: workspace-write`, which `sandbox.yaml` sets.
- `--stop-after s9` skips S10 and S11 with any profile.

What S10 and S11 do: [Remediate: propose or apply fixes](features.md#remediate-propose-or-apply-fixes).

### Change a setting

Do not edit the shipped `sandbox.yaml`. Copy it to a directory you own, outside the target (the CLI refuses a `--config` inside the target), edit the copy and pass it with `--config`:

```bash
mkdir -p ~/vvaharness-profiles
cp vvaharness/config/profiles/sandbox.yaml ~/vvaharness-profiles/sandbox-strict.yaml   # then edit the copy
vvaharness scan --repo <path> --config ~/vvaharness-profiles/sandbox-strict.yaml
```

A `config.local.yaml` overlay applies to every profile in its directory, so a `sandbox:` block in it contains all of them ([Override a profile safely](USER_GUIDE.md#override-a-profile-safely)). Every key is in [`sandbox:` settings](#sandbox-settings).

### Set the time limit

`sandbox.yaml` sets `timeout_seconds: 28800`, 8 hours of wall-clock time. On expiry the container is killed and the command exits `2`. The limit ends a run that stalled on a lost network. Scan time grows with repository size and with S10 and S11, so raise the limit in your copy for a large repository. A key that is absent or `null` sets no limit at all, so keep a finite value. `--resume` continues a scan that the limit stopped.

### Run Semgrep in the sandbox

Both Semgrep integrations ([integrations.md](integrations.md#integration-options)) work in a contained run.

**An existing Semgrep report** needs nothing extra: pass `--semgrep-report <file>` with any sandbox profile. Its directory is mounted read-only at `/vvaharness-semgrep`. The run needs no `semgrep` binary and no egress beyond the model endpoints.

**Semgrep run with the scan** needs an image that carries Semgrep and a profile that loads the plugin. The shipped `semgrep.yaml` has no `sandbox:` block, so it runs on the host. Give a copy of `sandbox.yaml` the plugin instead:

1. Build the sandbox image with `--build-arg INSTALL_SEMGREP=1` added to the command in [Build the images](#build-the-images). The default image has none, and a scan that loads the plugin warns before the container starts.
2. Copy `sandbox.yaml` to a directory you own, outside the target. Add `plugins` under the existing `sdk:` key (not a second `sdk:`), and change the existing `egress` and `egress_grants` values:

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

3. Run `vvaharness scan --repo <path> --config ~/vvaharness-profiles/sandbox-semgrep.yaml`.

**Your own rules, without the registry.** Local rule files need no network, so the copy keeps `egress: mediated` and needs no grant. List each file under `configs` as an absolute path in a directory of its own, with `rulesets: []`. The gate mounts that directory read-only at the same path. A relative, `~` or missing path refuses the scan. Only a `scan` loads the plugin; its options are in [Run Semgrep inside a scan](integrations.md#run-semgrep-inside-a-scan).

### Run exploit verification in the sandbox

> [!WARNING]
> **Exploit verification (Beta, API only) sends live attack traffic, including state-changing requests, to a target on this machine.** Run it only against an application you are authorized to test. It turns on when `EV_API_COLLECTION` is set. See [Arm and disarm exploit verification](features.md#arm-and-disarm-exploit-verification).

The shipped `sandbox.yaml` uses `egress: mediated`, which refuses an armed run. To verify inside the container:

1. Start the target on this machine, on a port of 1024 or above other than 3128 and 9090 ([Reachability and callbacks](#reachability-and-callbacks)).
2. Copy `sandbox.yaml` and give the copy the `ev` grant:

   ```yaml
   sandbox:
     # ... the copy's other sandbox keys stay ...
     egress: scoped          # was: mediated
     egress_grants: [ev]     # was: []
   ```

3. Put the collection and any certificate files under `~/ev-inputs/` ([Mounts](#mounts)), and set the target as a loopback URL. Authentication variables are in [Arm and disarm exploit verification](features.md#arm-and-disarm-exploit-verification).

   ```bash
   export EV_API_COLLECTION=~/ev-inputs/openapi.json
   export EV_TARGET_URL=http://127.0.0.1:8000
   ```

4. Run `vvaharness doctor --config ~/vvaharness-profiles/sandbox-ev.yaml`, whose `sandbox EV egress` and `sandbox EV reachability` rows confirm the route and the target. Then run `vvaharness scan --repo <path> --config ~/vvaharness-profiles/sandbox-ev.yaml`.

To be sure no traffic is sent, unset `EV_API_COLLECTION`, remove it from `./.env` and `~/.env`, and start a fresh run without `--resume`. `--stop-after ev` and `ev-replay` also send traffic. How the container reaches the target: [Exploit verification under containment](#exploit-verification-under-containment).

### Record a run for audit

The run manifest ([Run manifest](architecture.md#run-manifest)) has a `sandbox` section. Keep it with the report when you must show later which image and profile produced a result. It records whether the run was contained and how (`sandboxed`, `containment_provenance`), the version and commit baked into the image (`image_version`, `image_git_sha`), the profile the gate passed to the container with its hash (`forwarded_config`, `forwarded_config_sha256`), and whether the container ran that profile (`config_forward_ok`, `config_forward_detail`). On a mismatch, the run prints a `WARNING` and still completes.

### If the run created git metadata

Under `fs: workspace-write`, a run can write git metadata at the root of a target that had none. When the run ends, the gate moves it aside and prints a `WARN` for each item:

```text
  WARN: sandbox: the contained run created <path>/.git, a .git that git run there would use, with any hook or driver named. It was moved to <path>/.git.vvaharness-quarantine-<time>; inspect it, then delete it.
```

A bare layout (any of `HEAD`, `objects`, `refs`, `config`, `packed-refs`, `branches`, `hooks` and `info` at the root, including files the target already had) is moved the same way into `.git.vvaharness-quarantine-<time>-bare`. A quarantined `.git` holds nothing of yours, so delete it. For a bare layout, move back any of your own files first. Do not run git inside either one. If the gate cannot move the metadata aside, the command exits `2` even when the scan succeeded.

### Enterprise networks: private CA and PyPI mirror

Two corporate-network settings stop the sandbox image from building. Fix both when you build it.

**A private CA.** The image must trust the CA that terminates TLS on your network, or `pip` fails during the build and model calls fail inside the container. The container does not read your host's CA settings. Copy the CA certificate, as a PEM file ending in `.crt` or `.pem`, into `docker/sandbox/ca/` (git-ignored), then build or rebuild the sandbox image. The build adds every certificate in that directory to the image's trust store, and skips with a message a file that is not a PEM certificate or that also holds a private key. The sidecar needs no CA, because it tunnels TLS without decrypting it.

**A PyPI mirror.** If your network reaches PyPI only through a mirror, the build fails at `pip install`, often with a `403 Forbidden`. Add these arguments to the build command. Pass credentials as a BuildKit secret so that they stay out of the image layers, and leave `--secret` out if the mirror needs none:

```bash
  --build-arg PIP_INDEX_URL=https://<mirror-host>/<path>/simple \
  --secret id=netrc,src=$HOME/.netrc
```

If the mirror's certificate comes from a private CA, add that CA to `docker/sandbox/ca/`. For a slow mirror, raise `pip`'s 60-second read timeout with `--build-arg PIP_TIMEOUT=300`.

> [!WARNING]
> **Do not skip TLS verification for the mirror.** The build argument `PIP_TRUSTED_HOST=<mirror-host>` makes `pip` skip certificate checks for that host. `pip` then sends your `netrc` credentials to an unverified host and installs the packages of an image that holds your model keys, so anyone on the network path can read the credentials or alter the packages. Add the mirror's CA instead.

Build the images on each machine that uses them, and do not push one to a shared registry: it embeds every certificate you added, and `docker history` records your build-argument values. If model traffic must also leave through a company proxy, see [Behind a company proxy](#behind-a-company-proxy).

### Clean up

`vvaharness gc` deletes a run's artifacts directory together with its checkpoints. Copy out any report you need first.

```bash
vvaharness gc --repo <path> --dry-run  # show what would be deleted
vvaharness gc --repo <path>            # this target, including its contained state
vvaharness gc --max-age-days 14        # age-based pruning
```

Options, defaults and refusals: [Resume and clean up](USER_GUIDE.md#resume-and-clean-up). What `gc` removes of a contained run: [State directory](#state-directory).

## CI/CD integration

The sandbox runs in a CI job on Linux or macOS ([Requirements](#requirements)). A job needs:

- **A Docker daemon on the same machine as vvaharness, seeing the same paths.** The gate bind-mounts the target, the state directory and the profile by the paths it sees, and Docker resolves them on the daemon's machine. Run vvaharness in a step on the runner itself.
- **Both images, built in the job** with BuildKit and the image build arguments ([Build the images](#build-the-images)). Leave `allow_pull` off.
- **A non-root user, and a daemon with its default seccomp profile.**
- **A route to the model.** Behind a mandatory company proxy, set `sandbox.upstream_proxy: true` and `HTTPS_PROXY` to a proxy that needs no password ([Behind a company proxy](#behind-a-company-proxy)).
- **A state directory on local disk** (`VVAHARNESS_STATE_DIR`), from which you collect the report as a job artifact ([Output locations](#output-locations)).

Two setups do not provide this. A job container that reaches the host's daemon through a mounted Docker socket sees the workspace at a different path from the host, so Docker creates an empty directory for each path it cannot find and the contained run does not see your files; the gate cannot detect this. Docker-in-Docker is a daemon on another machine, for example `tcp://docker:2376`, so the gate refuses it. `sandbox.allow_remote_daemon: true` skips only that check: set it only for a daemon that sees this machine's filesystem at the same paths.

In the job, the exit code is `2` when the gate or the sandbox refuses or fails, otherwise the command's own. Variables such as `GITHUB_TOKEN` do not cross unless `env_allowlist` names them ([Environment](#environment)). The relay replaces every control character except newline and tab with a space on stdout and stderr, because the scanned target can influence the output. A line without a control character passes unchanged, so this is not a filter for a CI runner's in-band commands.

## Settings, mounts and gate rules

### `sandbox:` settings

A `sandbox:` block that is present but malformed is refused with exit `2`. Malformed means an unknown key, a wrong type, a blank list entry, an empty block or no `via`. It is never treated as "no sandbox". Delete the whole block to run uncontained.

| Key | Default | `sandbox.yaml` | Meaning |
|---|---|---|---|
| `via` | none (required) | `docker` | `docker`, the one shipped backend, or `none`. |
| `fs` | `workspace-write` | `workspace-write` | Whether the repository mount is writable ([Filesystem](#filesystem-fs)). |
| `egress` | `open` | `mediated` | How the container reaches the network ([Egress modes](#egress-modes)). |
| `image` | none (required) | `vvaharness-sandbox:local` | A tag, or a digest such as `vvaharness-sandbox@sha256:<digest>`. |
| `allow_pull` | `false` | `false` | Pull an absent image instead of refusing. Never applies to the sidecar image. A YAML boolean. |
| `allow_remote_daemon` | `false` | `false` | Accept a daemon on another machine that shares this filesystem. A YAML boolean. |
| `timeout_seconds` | none (no limit) | `28800` | Wall-clock limit ([Set the time limit](#set-the-time-limit)). |
| `env_allowlist` | `[]` | `[]` | Extra environment-variable name prefixes to pass in ([Environment](#environment)). |
| `egress_grants` | `[]` | `[]` | Destinations an `egress: scoped` run may reach beyond the model endpoints ([Scoped grants](#scoped-grants)). Required under `scoped`, refused under any other `egress`. |
| `upstream_proxy` | `false` | `false` | `true` or `docker-desktop` sends the sidecar's connections through a company proxy, under `mediated` and `scoped` only ([Behind a company proxy](#behind-a-company-proxy)). A string such as `"true"` is refused. |
| `docker.pids_limit` | `4096` | `4096` | Process and thread limit of the scan container. A whole number above zero. |
| `docker.tmpfs_size` | `1g` | `1g` | Size of each in-memory directory (`/tmp`, home). A Docker size string such as `512m`. |
| `docker.mem_limit` | none | `null` | Memory limit, a Docker size string such as `8g`. |
| `docker.nano_cpus` | none | `null` | CPU quota in billionths of a CPU. A whole number above zero. |

An unknown key under `sandbox.docker` is refused the same way.

The gate resolves the image once and the run uses that image ID, so a re-tag during start-up cannot swap it. A digest also pins it across runs. An image you build yourself must carry the root-owned marker file `/etc/vvaharness/contained`, as `docker/sandbox/Dockerfile` does. Without it the contained run refuses to start, with exit `2`, so a host run cannot act contained.

### Filesystem (`fs`)

`fs` decides only the repository mount. The container's root filesystem is read-only at both settings.

| Value | Repository mount | Use it for |
|---|---|---|
| `read-only` | Read-only | The tightest write containment, for a scan with S10 and S11 off and for `ev-replay`. S2 and S4 run without the native skill list, because the run cannot copy the packaged skills into the target ([The temporary copy in the target](SKILLS.md#the-temporary-copy-in-the-target)). S10, S11, `remediate` and `validate` cannot write `<repo>/security-remediation/`. |
| `workspace-write` | Read-write | The shipped setting. A scan copies the packaged skills into `<repo>/.vvaharness/skills` for its length. Remediation and validation can write their case files, and S10 fix mode can edit source. |

Under `egress: none` the repository is mounted read-only whatever `fs` says, and the run prints a `NOTE` that says so.

### Egress

[Egress modes](#egress-modes) compares the four settings. These are the rules for the two that use the sidecar.

#### What the proxy allows

The gate derives the proxy's allowlist; you never list hosts by hand. Under `mediated` it holds only the model endpoints your profile and environment use, from three sources:

1. The host of every `sdk`, `openai` and `cli` `base_url` in the profile.
2. The host of any `ANTHROPIC_BASE_URL`, `ANTHROPIC_SDK_BASE_URL` or `OPENAI_BASE_URL` that crosses into the container.
3. A provider's public API host, only while a model role routes to that provider and nothing above names its endpoint.

A tracing endpoint variable is never allowlisted, even when `env_allowlist` carries it in. Rules for endpoint URLs:

- **Ports.** Every endpoint host is reachable over HTTPS on port 443. An `http://` URL also opens plain HTTP on port 80 for its host. A URL with any other port is refused before any container starts, because the proxy would deny it mid-scan: in the profile when it loads, and in an endpoint variable at run start and in `doctor`.
- **Hostnames.** A host must be one bare hostname: squid's leading-dot form, `*`, `%`, a space, a trailing dot and an IPv6 literal are refused.
- **Credentials in a URL.** A username or password in an endpoint URL never appears in a sandbox message. One that holds an unencoded `#`, `/`, `?`, `[` or `]` is refused: percent-encode it (`%23` for `#`, `%40` for `@`).
- **Loopback.** A loopback endpoint (`localhost`, `127.*`, `::1`, `0.0.0.0`) names the container itself, so a mediated run cannot reach a server there. A route `base_url` or granted destination on loopback is refused when the profile loads, even one that a variable fills in. A provider variable on loopback that no route takes prints a `WARN` instead.

#### Scoped grants

`egress: scoped` is `mediated` plus the destinations named in `sandbox.egress_grants`, from a closed list. Each grant opens one destination and lets one family of variables cross. You cannot add a host by name.

```yaml
sandbox:
  via: docker
  egress: scoped
  egress_grants: [ingest]
```

| Grant | Opens | Lets cross |
|---|---|---|
| `ingest` | The host of `output.ingest_url` (`VVAHARNESS_INGEST_URL`), where S9 uploads the report | `VVAHARNESS_INGEST_TOKEN` |
| `ev` | The port of each loopback `EV_TARGET_URL`, `EV_AUTH_LOGIN_URL` and `EV_AUTH_TOKEN_URL`, forwarded to the same port on this machine, and one host-loopback port for the target's out-of-band callback ([Exploit verification under containment](#exploit-verification-under-containment)) | `EV_*` |
| `semgrep` | `semgrep.dev`, where the Semgrep plugin fetches its registry `rulesets`, and only when the plugin lists some | Nothing |

An unknown grant, a grant under any other `egress`, and `scoped` with no grant are refused when the profile loads. When `output.ingest_url` is set but the run has no route to it (`none`, `mediated`, or `scoped` without `ingest`), the gate prints a `WARN` and the contained run skips the upload, because its token does not cross. A CA-bundle path in `output.ingest_verify` is not mounted, so the contained upload is skipped and logs an error: build the CA into the image, or upload from a host run. Registry rulesets without the `semgrep` grant get a `WARN` and yield no evidence. The `semgrep` grant opens a public service, so data could be sent there, as to a model endpoint.

#### Behind a company proxy

On a network that reaches the model only through a company proxy, set `sandbox.upstream_proxy` in your copy of `sandbox.yaml`. The sidecar then sends what its allowlist lets through to that proxy. The allowlist still decides first, so the proxy never sees a connection the sidecar refuses. The setting applies under `mediated` and `scoped` only, and is refused under `open` and `none`.

```yaml
sandbox:
  via: docker
  egress: mediated
  upstream_proxy: true
```

| Value | The sidecar leaves through | Use it when |
|---|---|---|
| `false` (default) | No proxy: it connects directly | The model endpoint is reachable directly. |
| `true` | The proxy that `HTTPS_PROXY` (or `https_proxy`) names in your shell or `.env`, as `http://<host>:<port>` | The proxy needs no password. Works on any Docker daemon, including a CI runner. |
| `docker-desktop` | Docker Desktop's own proxy, which follows Settings > Resources > Proxies | You use Docker Desktop. If the company proxy needs a login, Docker Desktop signs in where it supports that. |

- **No credentials.** vvaharness never handles proxy credentials. An `HTTPS_PROXY` with a username or password, an `https://` scheme, a path or no port is refused, and a proxy that asks for a login (HTTP 407) is not supported. Use `docker-desktop`, or a local proxy that signs in for you, such as px or cntlm.
- **One proxy.** `HTTPS_PROXY` and `https_proxy` must name the same proxy. `HTTP_PROXY` is not read.
- **A proxy on this machine** (loopback) is reached through Docker's host gateway. On Linux it must also listen on the Docker bridge address, for example `172.17.0.1`.
- **Bypass.** A domain in the profile's `no_proxy` skips the proxy. An IP, a CIDR range or `*` is ignored with a `WARN`.
- **An unreachable proxy** refuses the run before the scan starts, and so does `docker-desktop` on any other daemon.

### Mounts

| Host path | In the container | Mode |
|---|---|---|
| The `--repo` target | `/workspace` | Per `fs` |
| The target's `.git`, under `fs: workspace-write` | `/workspace/.git` | Read-only |
| `$VVAHARNESS_STATE_DIR/contained/<repo_id>` (this target's own state) | `/vvaharness-state` | Read-write at both `fs` settings |
| The directory of the profile the gate chose | `/vvaharness-config` | Read-only |
| The directory of `--step1-config`, of `--semgrep-report` | `/vvaharness-overlay`, `/vvaharness-semgrep` | Read-only |
| `--workspace` | `/vvaharness-workspace` | Read-write |
| The directory of `--scan-report` | `/vvaharness-report` | Read-write |
| The directory of each file an `inject:` setting names | Where the contained run resolves that setting | Read-only |
| The directory of each Semgrep plugin rule file (`configs`), on a `scan` | The same path | Read-only |
| The directory of each `EV_*` file setting, when exploit verification is armed | `/vvaharness-ev/<setting>` | Read-only |
| A copy of the MITRE reference database (`$VVAHARNESS_MITRE_DB`, default `~/.vvaharness/reference/mitre.db`), when this machine has one | `/vvaharness-reference/mitre.db` | Read-only |

- **`.git` is read-only** because a hook written there would run on the host at your next git command. A git directory inside the target that a `.git` points to (a `gitdir:` pointer, linked worktree or submodule) is mounted read-only too. A target without a `.git` gets no mount.
- **A named directory is mounted whole**, every sibling and any `.env` included. Put each input in a dedicated directory, such as `~/vvaharness-reports/` or `~/ev-inputs/`. `--log-file` works only inside a mounted directory; otherwise the relayed stderr is the log.
- **An `inject:` file** that is absent on this machine is skipped with a `NOTE`, as on a host run. One that cannot be mounted safely is skipped with a `WARN`. Either way the run has no such context.
- **The MITRE reference database** is mounted as a checked copy that is deleted when the run ends. The original is never mounted. Without a usable copy, the run warns and goes without MITRE data.

### What the gate refuses

The gate loads the profile under the same config trust check as the commands it contains ([Override a profile safely](USER_GUIDE.md#override-a-profile-safely)): a profile inside the target cannot choose the image, mounts or environment of the run that scans it, unless you set `VVAHARNESS_ALLOW_CWD_CONFIG=1` on the host (it never crosses into the container). It then refuses any run that could let the container see files beyond what the scan needs. Each refusal prints one `ERROR:` line and exits `2` before any scan container exists. The gate passes the profile it checked to the container, so the container does not choose its own.

- **Commands and inputs.** `--repo-file` batch mode, a contained command without `--repo`, and a model role the command calls on a route the image cannot run ([Credentials in the container](#credentials-in-the-container)). A path flag or `EV_*` file setting that goes through the target but resolves outside it, for example through a symlink. A `--repo` spelled differently from the directory's own name only in case, on a case-insensitive volume such as the macOS default; the error names the spelling to pass.
- **Mounts.** A source that is too broad: `/`, a shared system directory such as `/tmp`, `/etc`, `/var`, `/opt` or `/Users`, or your home directory or a directory above it. A mount, other than the target's own, whose directory contains the target. A writable mount (`--workspace`, `--scan-report`, the state mount) that overlaps a read-only one, except the read-only `.git` over the repository. A `VVAHARNESS_STATE_DIR` that is the target or inside it, and any other mount that contains it or sits inside it. Two settings that resolve to one host directory with different targets or modes, and a source that does not exist.
- **Profile and Docker.** A `--config` that is a symbolic link into another directory, when either directory holds a `config.local.yaml`: pass the profile's real path. A daemon on another machine, a missing sandbox or sidecar image (the sandbox image unless `allow_pull: true`), and a Windows host.
- **Git configuration in the target.** Git runs a filter, textconv, external-diff or merge driver on the target's files, and inside the container that happens where the run holds your model credentials. So, at either `fs` setting, the gate refuses a target whose git config (`.git/config`, `.git/config.worktree`, each submodule's) sets such a driver or includes another file. It also refuses a `.git` layout that could hide such config: a symlink, a `commondir`, or a `gitdir:` pointer that names a container path, crosses a symlink or resolves to the repository root. A pointer that stays inside the target is followed. A fresh clone has none of these: remove the setting, or scan a fresh clone.

### Environment

A host variable crosses into the container only when it belongs to one of these families, and only when the run can use that family. Every other variable stays on the host.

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

Under `egress: none` only the first two families cross. A variable in two families crosses only where both do. `sandbox.env_allowlist` names extra prefixes, which cross at every setting, so name only what the run needs. Also:

- Any other `ANTHROPIC_*` or `OPENAI_*` name does not cross, including a name only a model library reads. `GITHUB_TOKEN` and `CLAUDE_*` do not cross either. Name one in `env_allowlist` if the run needs it.
- `LANGSMITH_*` and `LANGCHAIN_*` cross only when `env_allowlist` lists the namespace itself (`LANGSMITH_` or `LANGCHAIN_`), so tracing cannot become an unnoticed egress path.
- `VVAHARNESS_ALLOW_CWD_CONFIG`, `VVAHARNESS_IMAGE_VERSION`, `VVAHARNESS_IMAGE_GIT_SHA` and `VVAHARNESS_EV_HOST_GATEWAY` never cross.
- A value that is an existing absolute path crosses only when it is inside a mount, rewritten to its container path. Otherwise the variable is dropped. The gate sets `VVAHARNESS_STATE_DIR` to the state mount, so checkpoints and `--resume` outlive the container.

### Output locations

Each target gets its own state subtree, `$VVAHARNESS_STATE_DIR/contained/<repo_id>`, which the container sees as `/vvaharness-state`. A contained run can neither read nor change another target's state, unless the target directory itself contains it ([What it does not stop](#what-it-does-not-stop)).

| Output | Uncontained run | Contained run |
|---|---|---|
| Report, SARIF, `findings.json`, `*_errors.jsonl` | `<repo>/security-scan/` | `artifacts/<repo_id>/<scan_id>/` in the state subtree, printed as `[out] artifacts dir /vvaharness-state/...` |
| `ev-replay` report and its `.json` sidecar | `<repo>/security-scan/` | The artifacts directory of the run it replayed |
| S10 and S11 case files | `<repo>/security-remediation/` | The same. Needs `fs: workspace-write`. |
| Run manifest (`run_manifest_<time>.json`) | The working directory | Beside the report, or in the state subtree if the run stops before that directory exists |
| Checkpoints and code-graph workspace | `$VVAHARNESS_STATE_DIR` | The state subtree |

`<repo_id>` is the hash of the target path that also names its checkpoints. Each contained invocation gets its own `<scan_id>`, so a later scan does not overwrite an earlier report.

### State directory

- **Same side only.** A contained run's state is visible only to contained commands, and an uncontained run's only to uncontained ones.
- **Run lock.** Every contained command takes its target's run lock on the host. A second contained command against the same target is refused while one runs, `gc --repo` for that target refuses with exit `2`, and an age-based `gc` skips it. Uncontained commands take no run lock.
- **Retention.** `gc --repo <repo>` removes that target's contained state subtree. An age-based `gc` removes subtrees not written for `--max-age-days`, and counts a modification time more than a day in the future as expired. `gc` deletes a subtree without reading it.
- **After a crash.** A process killed outright (`SIGKILL`, a crash) cannot clean up: its containers keep running and git metadata the run created is not moved aside. The next contained run removes leftover containers and volumes whose owner process is gone, and prints a `NOTE` for each container. `Ctrl-C`, `SIGTERM` and `SIGHUP` do clean up.
- **Local disk.** SQLite's write-ahead log is unsafe on a network filesystem, and `doctor` warns when it finds one.
- **Trust boundary.** A container writes only its own target's subtree. Whatever reads state still checks it: IDs must have the form vvaharness creates, a symlinked directory is refused, a database with a trigger or view is refused, and `remediate` reads a report from there only as a regular file.

### Exploit verification under containment

Exploit verification (Beta, API only) still targets only this machine. Inside a container, `127.0.0.1` is the container itself. So containment changes how exploit verification reaches your target, not where it may send. What exploit verification does and how to arm it: [Exploit verification: add live API evidence](features.md#exploit-verification-add-live-api-evidence).

#### Egress and which commands are armed

- The gate refuses an armed run under `none`, `mediated`, or `scoped` without `ev`, before the container starts. The message begins `ERROR: exploit verification needs a route to its target, but sandbox.egress is 'mediated'` and names what armed the run, so you can switch egress or disarm exploit verification.
- Only `scan` and `ev-replay` are armed. `remediate` and `validate` never verify, so they get no exploit-verification route, forwarded port, callback, input mount or `EV_*` setting.
- `ev-replay` always counts as verifying, with or without `EV_API_COLLECTION`, and the same refusal applies. It writes its report into the state artifacts directory, so `fs: read-only` works ([Re-check a fix with `ev-replay`](features.md#re-check-a-fix-with-ev-replay)).
- A resumed run whose collection comes only from its checkpoint does not count as armed under `enabled: auto`, so it gets no route to the target. Export `EV_API_COLLECTION` again to resume a contained exploit-verification run.

#### Target and forwarded ports

Keep the target on this machine and write `EV_TARGET_URL` as an IPv4 loopback URL, such as `http://127.0.0.1:8000` (not `[::1]`).

- **Under `scoped` with `ev`**, loopback URLs are not rewritten. The container listens on the same loopback port and forwards it, through the sidecar, to that port on this machine. Nothing else on this machine is reachable.
- **Refused ports.** A port below 1024, 3128 (the model proxy's) and 9090 (the out-of-band listener's) are refused before the container starts. A URL with no port means 80 or 443, so it is refused too.
- **Under `open`**, a loopback `EV_TARGET_URL`, `EV_AUTH_LOGIN_URL` or `EV_AUTH_TOKEN_URL` is rewritten to the host-gateway address that the Docker daemon reports. Exploit verification then accepts loopback and only that address (and `host.docker.internal` when it resolves to it), and refuses every other address, including other LAN addresses.

#### Reachability and callbacks

- **Reachability.** On Linux Docker Engine a target that listens only on `127.0.0.1` may not answer, under `open` and `scoped` alike. Make it listen on the Docker bridge address (for example `172.17.0.1`), not on every interface, because a target on `0.0.0.0` is also open to your network. `doctor` checks the target port from the host.
- **Callbacks.** The out-of-band listener binds port 9090. Under `open`, Docker publishes it on host loopback only. Under `scoped`, the sidecar publishes the callback port on host loopback instead, and the gate refuses the run unless the sidecar sees a test connection to it. `EV_OOB_URL` names the published address. Other containers on Docker's default bridge can reach that port, so a callback counts only when it carries a nonce that the run minted.

#### Input files

For each of `EV_API_COLLECTION`, `EV_TARGET_CA_CERT`, `EV_TARGET_CLIENT_CERT` and `EV_TARGET_CLIENT_KEY` that is set, the gate mounts its directory read-only at `/vvaharness-ev/<setting>` and rewrites the variable. A path that does not exist is refused, and so is a file directly in a directory too broad to mount, such as your home directory. A file inside the target needs no extra mount, unless a symlink in the target makes it resolve outside the target, which is refused.

## Risks, limitations, and trust boundaries

What the sandbox does not stop is in [What it does not stop](#what-it-does-not-stop). What it cannot run is below.

### Not supported

| Not supported | Instead |
|---|---|
| Windows itself, because the container runs as your uid and gid. Under WSL2, a Windows drive such as `/mnt/c` for any input or the state directory. | [Windows: run inside WSL2](#windows-run-inside-wsl2) |
| `--repo-file` batch mode, because its entries can name directories that nothing mounted. | One contained `--repo` scan per repository. |
| `via: cli` roles, including a role with no `via:`, and S11 on `via: sdk`. The image has no `claude` CLI or Node.js, S11 looks the `claude` binary up on `PATH`, and your host login is never mounted. | `via: deepagents`, as `sandbox.yaml` does, or `via: openai` (for S11, only these two). Or `--no-sandbox`. |
| A company proxy that needs a username or password, or speaks `https://`, and an IP or CIDR range in `no_proxy`. | `docker-desktop`, or a local proxy that signs in for you over `http://`, and bypass hosts by domain ([Behind a company proxy](#behind-a-company-proxy)). |
| Containment of the Python API `sdk.remediate` and `sdk.validate`. They run in the calling process, and `sdk.remediate` refuses a profile that asks for a sandbox. | `vvaharness remediate` or `validate` with a sandbox profile ([Remediate and validate from code](sdk.md#remediate-and-validate-from-code)). |

`sdk.scan` from Python goes through the same containment gate as the CLI ([Run a scan from Python](sdk.md#run-a-scan-from-python)).

