# Phase 7 remote package inspection

## Daily use on a configured Windows server

Start Docker Desktop. In the first PowerShell terminal, run the following
command from any directory with the CLI on PATH.

```powershell
capguard server start
```

The controller loads saved credentials and policy, checks the Docker image
and waits for both worker types. Leave this terminal open. Once Uvicorn
reports that it is listening, run these commands in a second terminal.

```powershell
capguard inspect six==1.17.0 --fresh
capguard inspect six==1.17.0
```

Follow the job IDs in the first terminal. A fresh inspection shows the registry
and offline worker names, stages, elapsed times and result. A repeat may show
`report_cache` after registry verification. Job logs include package names and
finding categories. They omit credentials, approval targets and raw package output.
Periodic idle worker replacement does not produce job logs.

Press Ctrl+C in the server terminal or run `capguard server stop` from the
second terminal to shut down and clean up workers. For single-terminal use:

```powershell
capguard server start --background
capguard server status
capguard inspect six==1.17.0
capguard server stop
```

Repeating start reports the existing controller. Stop it before switching
modes. Only the local account running the managed service can request shutdown.
The separate `capguard-controller` entry point runs unmanaged in the foreground.

On this installation the CLI executable in `$HOME\.local\bin` points to the
CapGuardServer virtual environment. No activation script is required. The
default paths are:

- `$HOME\capguard-server-lock.json` for the reviewed policy.
- `$HOME\CapGuardServer\token.dpapi` for a PowerShell SecureString encrypted
  with Windows DPAPI for the current user. The client verifies the controller's
  challenge response before sending a saved token.
- `$HOME\CapGuardServer\controller.log` for background server and inspection logs.

Explicit `CAPGUARD_POLICY` and `CAPGUARD_TOKEN` settings override the defaults.
Missing or invalid configuration fails closed. Starting the server requires
the prebuilt `capguard-inspection:1` image described below. The CLI does not
start Docker Desktop, create a policy, or grant permissions automatically.

For a static check of a package with dependencies use
`capguard inspect requests --quick`. Standard inspection attempts an import
without fetching dependencies. An incomplete result is possible even when the
controller and workers are healthy.

The installed `capguard` command submits a registry name, optional exact version
and inspection options. The workstation receives progress events and a typed
summary. It never runs pip on a candidate or accepts an archive, URL, project
directory or arbitrary shell command. Losing the connection ends the request
with an error. No automatic fallback exists.

Use a **separate Linux machine** for physical separation. A local Docker daemon
or WSL distribution uses the workstation's hardware. The software cannot verify
where an operator points an SSH tunnel. The CLI itself and its dependencies must
already be trusted. The repository's older commands are available as
`capguard-local` and `python -m capguard.cli`. Both deliberately operate locally.
The Phase 6 demo uses synthetic local fixtures and the local entry point.

## Prepare the remote service

Use a dedicated single-tenant analysis host with Python 3.11+, Docker Engine
and enforced memory, CPU and PID limits. The controller needs permission to
manage containers. Prefer a dedicated rootless daemon with working cgroup limits.
Keep the daemon socket private and the analysis host separate from production
data. Restrict registry egress to PyPI and its file host at the network boundary.
Treat the controller, its image, machine and SSH account as trusted.

Run from the remote CapGuard directory with an activated Python virtual environment.

```bash
python -m pip install .
docker build -f deployment/inspection.Dockerfile -t capguard-inspection:1 .
export CAPGUARD_POLICY="$HOME/capguard-lock.json"
```

Provision an operator-reviewed Python policy on the server. The following
optional initialization creates a new empty comparison baseline and refuses
to overwrite a file. With an empty baseline all packages are new.

```bash
python - <<'PY'
import os
from pathlib import Path
from capguard.scan_lock import build_lockfile
from capguard.policy import serialize_lockfile
path = Path(os.environ["CAPGUARD_POLICY"])
with path.open("x", encoding="utf-8") as f:
    f.write(serialize_lockfile(build_lockfile(path.parent, {})))
PY
```

Provision a random token (at least 32 random bytes encoded as hex) using a
secret manager. Supply the same value on both machines. Never place it in
the Dockerfile, a URL or a command argument. On the server, use a Bash prompt
or service secret injection.

```bash
read -rs -p 'Controller token: ' CAPGUARD_TOKEN
export CAPGUARD_TOKEN
capguard-controller
```

Run one controller process per policy. It binds to 127.0.0.1 port 7790,
resolves the image tag to its immutable ID at startup and checks the policy.
Rebuild the image and restart the controller together after code or rule changes.
Every token holder can read recent summaries and change scoped grants.
Use separate deployments for separate trust domains.

## Connect from Windows

Install the updated client once from the CapGuard directory in your trusted
Python environment. This refreshes the Phase 6 console entry points.

```powershell
python -m pip install -e .
Get-Command capguard
capguard --help
```

Check that help lists remote inspection. In a separate terminal open an SSH
tunnel to the verified host, replacing the sample login. Keep it open.

```powershell
ssh -N -o ExitOnForwardFailure=yes -o StrictHostKeyChecking=yes -L 127.0.0.1:7790:127.0.0.1:7790 user@analysis-host
```

The client uses HTTP only on loopback. SSH supplies transport encryption and
server authentication. Verify the host key before first use and ensure the tunnel
owns that port before submitting a token. Do not publish the API to the LAN.

```powershell
$env:CAPGUARD_TOKEN = [System.Net.NetworkCredential]::new('', (Read-Host 'Controller token' -AsSecureString)).Password
capguard doctor
capguard inspect sampleproject --quick
capguard inspect sampleproject
capguard inspect sampleproject --deep --fresh --json
capguard ui
```

## Command behavior

| Command | Remote behavior |
|---|---|
| `doctor` | Start or reserve an offline worker and check non-root operation and its network interfaces |
| `scan NAME`, `diff NAME`, `inspect NAME --quick` | Static capabilities and changes against the server policy, with no installation |
| `inspect NAME`, `install NAME`, `run NAME` | Standard inspection with disposable installation and an import probe, or an eligible cached report |
| `inspect NAME --deep` | Additional import and reload in a fresh child per top-level module |
| `approve NAME==VERSION ACTION TARGET` | Apply one grant for an existing package entry in the controller policy. Critical grants require `--confirm-critical` |
| `ui` | Show the ten latest summaries in the terminal. The original browser dashboard is local only |

Use `NAME==VERSION` to pin a release. Supported approval actions are
`fs_read`, `fs_write`, `env_read`, `network` and `subprocess`.
Approval affects future comparisons. It cannot install locally or turn off
the probe's denials. Reject a finding by leaving the policy unchanged.

## Reading the server verdict

The server sends its decision with the final report. The terminal displays it
on the last line. Progress goes to stderr. Use `--json` for the structured event
on stdout, or `capguard ui` for recent results.

| Terminal verdict | JSON `report.verdict` | Exit | Meaning |
|---|---|---|---|
| PASSED | `PASSED` | 0 | The selected checks completed without a review requirement or recorded runtime activity. |
| REVIEW REQUIRED | `REVIEW_REQUIRED` | 2 | Policy requires review or the probe recorded an action without blocking it. |
| BLOCKED | `BLOCKED` | 2 | The probe stopped a prohibited operation. |
| INCONCLUSIVE | `INCONCLUSIVE` | 1 | The requested inspection could not finish, even if static findings are available. |

If the server fails before producing a report, it returns `stage: failed` with
a top-level `verdict` of `INCONCLUSIVE`. A disconnected client cannot obtain a
server verdict. Argument errors also exit 2. Quick scans cover static checks
only. A verdict neither grants permissions nor certifies a package as safe.
The separate `approved` field describes an explicit approval operation.

Restart older controllers and update clients together. Earlier versions lack
the required report verdict field.

## Execution and latency

1. An authenticated job enters a three-slot scheduler. Equivalent requests
   serialize before lookup. Two unused workers of each role are prestarted.
   Each is consumed once. Idle workers rotate and a worker alarm bounds orphan lifetime.
2. A registry worker rechecks PyPI metadata, compatible Python tags, version,
   yanked status and wheel digest. It contacts fixed HTTPS hosts without following
   redirects. It never imports the wheel. A report hit still checks metadata.
3. A single controller holds up to 64 MiB of opaque artifacts in RAM and 256
   reports for up to five minutes of reuse. The report key covers wheel filename,
   digest, worker image, policy hash and mode. Restarting clears both caches and
   history. `--fresh` bypasses both reads. Artifact retention is separate from
   disposal of an individual worker.
4. The offline worker has no external network, host mounts, real secrets or
   Docker socket. It uses a read-only root, a 512 MiB non-executable temporary
   filesystem, no Linux capabilities, no new privileges, one CPU, 768 MiB RAM
   and 48 PIDs. Static scanning overlaps digest computation. The local policy
   copy and staged data are removed before import. Installation uses only the
   verified wheel with dependency and index resolution disabled.
5. The trusted controller accepts only fixed event types, bounded counts, package
   identity, a digest and finding categories. Raw output and exception text are
   discarded. A worker failure, bad frame, changed policy, timeout or failed
   cleanup prevents a successful response. Job budget is 65 seconds plus cleanup.
   Check the last progress stage when diagnosing failures.

Measure a fresh request and a repeat on the actual deployment. Compare the CLI
wall clock with the final event's `elapsed_ms` (controller time). Check stderr
for `report_cache` or `artifact_cache`. For a latency distribution repeat with
the same fixture and deployment, recording fresh and cached observations separately.

```powershell
Measure-Command { capguard inspect sampleproject --fresh --json | Out-Host }
Measure-Command { capguard inspect sampleproject --json | Out-Host }
```

## Coverage and verification

The worker accepts compatible wheels up to 32 MiB. Source builds, arbitrary
workloads and transitive dependency installation are excluded. Missing imports,
unsupported startup files, namespace-only packages, native-only wheels and
unsupported module layouts can cause incomplete results. An import can stop
on the first blocked action. Deep mode does not exercise arbitrary APIs.

The installer checks package structure and scripts. The behavioral probe uses
Python audit hooks and synthetic environment and file canaries during import.
It cannot see every native operation or provide tamper-proof telemetry. The
container enforces resource and network restrictions independently. Containers
share the server kernel. Use separate hardened infrastructure for hostile code.
This release does not provide a microVM boundary or comprehensive syscall tracing.

For development, run synthetic tests on an isolated Docker test host from the
CapGuard directory. The test registry is simulated. No real candidate is fetched.

```bash
python -m pip install -e '.[dev]'
docker build -f deployment/inspection.Dockerfile -t capguard-phase7-dev .
CG_TEST_DOCKER=1 python -m pytest tests/unit/test_remote.py -q -s
```
