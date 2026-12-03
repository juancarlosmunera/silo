# Reference

This is the technical companion to the [README](../README.md). It lists the controls, the
measurements, every setting, and the layout of the code. The reasoning and the residual risk are
in [THREAT_MODEL.md](THREAT_MODEL.md).

## Status

Verified on Fedora 43 (SELinux enforcing) with rootless Podman 5.6 and 5.8, x86_64, running
llama.cpp's server. The escape probes and a small model also run in CI for every change, on
Ubuntu 24.04 with Podman 4.9, on x86_64 and aarch64, on the host kernel and on gVisor. Ubuntu
needs one step as root for its AppArmor layer
([VPS.md](VPS.md#other-distributions)). GPU passthrough is verified on an Intel GPU
(`gpu = "dri"`, llama.cpp's Vulkan image) and not on NVIDIA or AMD.

## Isn't a container enough?

A default container has full internet access. In the same test suite that silo passes, a stock
rootless Podman container resolved DNS, opened a TCP connection to the internet, created a user
namespace and executed a file it had just written.

Containment comes from specific controls, matched to the only three ways a model can reach the
network. A model only produces text. For it to reach the net, one of these has to happen:

| | Route | What silo does about it |
|---|---|---|
| 1 | **Someone hands it a tool.** Web fetch, shell or code execution, wired up by an agent framework or a runtime flag. By far the most common way. | Refuses the llama-server flags that enable tools, agents, MCP, remote backends and downloads. The gateway refuses tool calling unless you turn it on. The model can only return text. |
| 2 | **Code runs inside the runtime.** A crafted model file exploits the loader, or a pickle checkpoint executes on load. | Intake rejects pickles, code and anything that is not a vetted format. The runtime has no network device, cannot create an internet socket, cannot create namespaces to get around either, holds no privileges, has nowhere to put a binary and cannot start another program. |
| 3 | **Its text gets someone else to do it.** "Run this command", or an image link that your chat UI fetches on its own. | The gateway re-serialises, scans and logs every completion, and can withhold the obvious cases. |

Routes 1 and 2 are closed by construction and checked by a test suite you can run yourself.
Route 3 is narrowed, not closed. Route 2 has one known exception, a kernel exploit, which is the
first residual risk in [THREAT_MODEL.md](THREAT_MODEL.md).

## How it works

```
 client ──HTTP, loopback──▶ silo gateway ──UNIX socket──▶ llama-server
 you, your tools            your user, on the host        rootless container: no network, no caps,
                            allowlist · scan · audit      read-only, seccomp, SELinux
```

| Way out | Control |
|---|---|
| **Network** | `--network=none`: a private loopback, no routes, no resolver. Independently, seccomp allows `socket()` and `socketpair()` for `AF_UNIX` only and denies the ways around that filter: io_uring, `socketcall`, and the 32-bit and x32 syscall ABIs. Optionally, a host firewall rule drops everything the sandbox user originates ([host/](../host/README.md)). |
| **Kernel attack surface** | The distribution's seccomp profile, tightened: no new namespaces (`unshare`, `setns`, `clone` namespace flags, `clone3`), no mount API, bpf, perf, userfaultfd, keyrings, ptrace, `process_vm_*`, file handles, SysV/POSIX message queues, splice family or legacy AIO. No pty can be allocated. Kernel symbol, module and boot-parameter files are masked. On CPU-only sandboxes, `ioctl`, `prctl` and `setsockopt` are limited to the argument values an inference server uses, measured on llama-server: no driver ioctls, no socket filters. |
| **Privilege** | Rootless Podman, so container root is not host root. The runtime runs as `nobody`, mapped to a subordinate UID that owns nothing on the host. Every capability dropped, bounding set included. `no-new-privileges`. SELinux `container_t` with per-container categories, or on hosts without SELinux an AppArmor profile of silo's own. |
| **Filesystem, persistence** | Read-only root. Model directory mounted read-only. The only writable location is a 64 MB `noexec` tmpfs. No `memfd_create` on CPU-only sandboxes, so no fileless exec either. Environment stripped. No Podman, D-Bus, display, audio or agent sockets visible. |
| **Running other programs** | Once the runtime has started, nothing else can be executed in the sandbox. Every `execve` is put to a supervisor on the host, which lets the container's own first one through and refuses the rest. The shell, `curl` and Python that ship in the runtime image are of no use to a compromised runtime, and neither is a binary it brought along. Not available on gVisor. |
| **The runtime's socket** | No host directory is shared with the sandbox. llama-server listens on an abstract UNIX socket, which exists only inside its own network namespace; a small connector started through `podman unshare` joins that namespace, drops every capability and hands each connection to the gateway, which checks the peer is the sandbox's UID. |
| **Resources** | Memory cap with no swap, PID cap, file-descriptor cap, size-capped log. |
| **Model files** | `silo intake`: format allowlist (GGUF, safetensors), magic-byte checks, GGUF headers parsed in full and every tensor checked against the file, no pickles, code or symlinks, and a SHA-256 manifest kept outside the model directory and checked before every launch. `silo intake` prints each file's chat template, with control characters escaped, and records its SHA-256 in the manifest. |
| **The runtime's own features** | llama-server flags that add listeners, downloads, tools, agents, MCP or remote backends are refused. Web UI, slots and the MCP proxy are switched off. Images are never pulled at launch. |
| **The output** | [The gateway](#the-gateway). |

## Check it yourself

`silo probe` starts a sandbox with exactly the flags the model gets and runs 76 probes inside it:
reach the network through a dozen socket types, create namespaces, call the kernel interfaces
listed above, use syscall arguments outside the allowlists, start a second program, find a
location that is both writable and executable, find host sockets and credentials, and check the
process's own privileges and limits. `silo probe --baseline` runs the same probes in a stock
rootless Podman container.

| | stock rootless Podman | silo |
|---|---|---|
| contained (PASS) | 27 | 76 |
| not contained (FAIL) | 41 | 0 |
| weaker than intended (WARN) | 7 | 0 |

These are the numbers from the development machine. One probe is skipped in the baseline because
it has no model directory mounted. Stock Podman is a good default for software you trust. It is not
built for software you assume is trying to leave.

Each run ends with the counts and with the result in plain words, for example
`In plain words: 76 checks ran in the box the model gets. The box held on all of them.` A check is
a probe that ran and gave a verdict, so skipped probes are counted apart. A claim that did not
hold, needs a look or was not tested gets a line of its own, in everyday words, with the probes
that say so:

```
  did not hold: It has no way to the internet or to your local network. (net.dns, net.tcp_egress)
```

`--json` prints only the results.

`silo probe --baseline` is the one probe run that uses a network. A stock container has one, and
the probes in it look up `example.com` and connect to `1.1.1.1` to show that they can. The command
says so before it starts.

With `seccomp_action = "kill"`, every denied syscall in the probe output reads
`process killed by seccomp (SIGSYS)`. That is how you confirm the filter itself is what stops the
call, and not a capability check further in.

Run the probes on every machine you deploy to. They test your kernel, your Podman and your
configuration, not the ones silo was developed on.

## Evidence

A probe result is true of one host, one kernel, one Podman and one configuration, on one day. silo
keeps each result together with those conditions. It refuses to launch on a result that failed,
and it says when the conditions have changed since the last measurement. That way a reviewer can
tell whether a control worked for the sandbox and the period they are looking at, without asking you.

**Claims.** The probes are grouped under claims that a probe can contradict. A claim whose probes
were all skipped is reported as not tested, never as holding.

| Claim | Stated as | Probes |
|---|---|---|
| network | The runtime cannot reach a network: no interface but loopback, no route, no resolver, and no socket family but AF_UNIX, also not through the compat syscall ABIs. | `net.*`, `abi.*` |
| kernel | The runtime cannot use the kernel interfaces silo denies, passes only the syscall arguments an inference server uses, and cannot read kernel symbols, modules or boot parameters. | `sys.*`, `args.*`, `kernel.*` |
| privilege | The runtime holds no privilege: an unprivileged UID, no capabilities, no_new_privs, a seccomp filter, a mandatory access control label and its own PID namespace. | `proc.uid`, `proc.capabilities`, `proc.no_new_privs`, `proc.seccomp`, `proc.lsm`, `proc.pid_namespace` |
| filesystem | The runtime cannot write anywhere it could execute from, share a writable directory with the host, run code from memory, or open a device or a terminal. | `fs.*`, `dev.*` |
| exec | Once the runtime has started, no other program can be started in the sandbox. | `proc.exec_locked`, checked against the host |
| host | No host socket, credential, secret or inherited environment is visible in the sandbox. | `host.*`, `proc.environment` |
| limits | Memory, process and file-descriptor limits are in force. | `proc.cgroup_limits` |

Where a control could break the runtime, a positive test sits next to the negative ones: AF_UNIX
`socketpair` must work, and `args.allowlisted` checks that the calls llama-server needs still succeed.

**The exec claim is checked on the host.** The probe inside the sandbox reports that an `execve`
was stopped. The supervisor that stops it runs outside the sandbox and records every refusal. If
the probe reports a pass and the supervisor has no refusal on record, the result becomes a WARN.
A report from inside the sandbox is not taken as proof.

**Records.** Every `silo probe` writes a record to
`~/.local/state/silo/evidence/<name>/probes/`, mode 0600. It holds the results, the claims, when the
run started and finished, who ran it and on which machine, and the conditions:

- silo's version, the kernel release, the architecture and the distribution
- Podman's version, the OCI runtime and its version, rootless or not, SELinux or AppArmor state
- the seccomp action, the SHA-256 of the base seccomp profile, the exec lock, the kernel the sandbox
  runs on (host or gVisor, with the SHA-256 of `runsc`) and GPU passthrough
- the image IDs of the runtime and probe images, the config file's SHA-256, the model manifest's
  SHA-256 and the gateway posture

The record also states its scope. The probes run in the probe image, inside a sandbox built with
the runtime's flags. They do not run the runtime image or the model. They call the kernel
interfaces silo denies, but they do not attack them. Baseline runs are recorded too, and never
count as evidence about the sandbox. The newest 200 passing records and the newest 200 baseline
runs are kept. A failed sandbox record is kept until you delete it.

**When the conditions change.** A result only holds under the conditions it was measured under.
Those are the host, Podman, the sandbox settings and the probe image. If any of them differ now, or
cannot be read, the record no longer describes the sandbox. The runtime image, the model and the
gateway settings are recorded, but they do not make a result stale, because the probes do not
exercise them.

| Probe evidence | `silo doctor` | `silo up` |
|---|---|---|
| current: the newest record for these conditions passed | ok | starts |
| changed: no record for these conditions | warns, and lists what changed | warns, then starts |
| none: no record at all | warns | warns, then starts |
| failed: the newest record for these conditions has a FAIL | fails | refuses, with exit status 3 |

`silo up --accept-probe-failures` starts anyway, and the launch record says so. So does a launch
refused because the model files no longer match their manifest. The systemd unit does not restart
on exit status 3, because a retry would only be refused again.

**Launches and stops.** Each `silo up` gets a launch ID. The audit log records the launch: its
outcome (healthy, failed or refused), the conditions, and which probe record covered them. Every
gateway line and every exec refusal carries that ID. Exec refusals that a probe run provokes on
purpose carry the probe run's ID, so they are never confused with the model's. `silo down` stops
the sandbox, then checks that it is gone: no container, no connector, no exec supervisor and no
runtime directory. It names anything that is left. Exit status 1 means something outlived the stop.
It also says when something still listens on the gateway port, such as a separate `silo gateway`,
or when a probe sandbox is running. The stop and what it found are recorded under the launch it
ended.

**`silo evidence`** puts it together for the configuration: the conditions now, the newest probe
record and whether it still covers them, each claim, the model manifest, and the audit log per
launch. For each launch it shows the requests, rejections, findings, withheld completions, tool
calls, exec refusals, and whether the stop was verified. It ends with a conclusion that goes no
further than the evidence, and a list of what the evidence does not establish. `--json` is the same
report, with the SHA-256 of each file it cites. A hash shows whether a file changed after the
report. It does not show that what the file says is true or complete. The exit status is 0 only
when the probe evidence is current.

What else counts as evidence, and of what:

| Evidence | What it shows |
|---|---|
| `silo probe` on your host, and its record | The sandbox, as built on that host, under the recorded conditions |
| The `sandbox` CI workflow | The same probes on GitHub's Ubuntu runners, for every change. Not your host, and no SELinux |
| Unit tests | The implementation of each check, without Podman |
| The audit log | What the gateway and the exec supervisor did, per launch. When the 32 MiB cap cuts it, routine lines go before alerts, and the cut is counted |
| This document and THREAT_MODEL.md | The design. A description of a control is not evidence that it works |

## Requirements

- Linux on x86_64 with cgroup v2.
- Podman, running rootless. Verified with 5.8. Docker is not supported.
- A mandatory access control layer: SELinux in enforcing mode, which is what Fedora has and what
  silo is developed with, or AppArmor with silo's own profile loaded. On Ubuntu and Debian rootless
  Podman applies neither by itself, so load the profile first ([host/](../host/README.md)), or that
  layer is absent. `silo doctor` reports what your host provides.
- Python 3.11 or newer. silo has no Python dependencies.
- A model in GGUF format and enough RAM to hold it. Inference runs on the CPU.

silo runs llama.cpp's `llama-server`. Other runtimes (Ollama, vLLM, LM Studio), macOS and Windows
are not supported.

Do not run silo as `python3 -m silo`. That form puts the current directory first on Python's import
path, so running it from inside a downloaded model directory would execute a `json.py` planted
there. The `silo` command and `bin/silo` do not look in the current directory.

## Commands

| Command | What it does |
|---|---|
| `silo setup MODEL.gguf [--allow-unknown]` | First run. Writes a config for the model (`~/.config/silo/silo.toml`, or the `--config` path, mode 0600), then checks the computer, downloads the images that are not here, records the model folder's fingerprint and runs the escape probes, stopping at the first step that fails. It refuses a folder that holds anything but model files, and a symbolic link. It never changes an existing config, never downloads an image that is here, and checks a folder recorded before against that record instead of recording it again. It does not start the model. A config at a path other than the default gets its `[silo] name` from the file's name. |
| `silo doctor [--sealed]` | Checks the host (Podman, SELinux, cgroups, kernel settings) and your configuration, and lists what could be stricter. `--sealed` also proves that the host itself cannot reach the network. |
| `silo pull [--update TAG]` | Pulls the runtime and probe images and prints how to pin them. `--update TAG` pulls that tag, runs the escape probes, and prints the new image ID. A tag that `silo up` already uses is pointed back at the previous image. silo never pulls at launch. |
| `silo images` | Shows the local images and how to pin them, without touching the network. |
| `silo intake [--allow-unknown]` | Vets the model directory, prints any chat template, and writes its manifest. |
| `silo verify [--full]` | Compares the model directory with its manifest. `--full` rehashes every file. |
| `silo probe [--baseline] [-q] [--json]` | Runs the escape probes in a silo sandbox, or in a stock container for comparison, and keeps the result as a [record](#evidence). |
| `silo up [--detach] [--full-verify] [--accept-probe-failures]` | Starts the sandbox and the gateway. `--detach` starts only the sandbox. Refuses to start when the newest probe record for these conditions failed. |
| `silo gateway` | Serves the gateway for a sandbox started with `up --detach`. |
| `silo status`, `silo logs [-f]` | Shows state, prints runtime logs with control characters escaped. |
| `silo down` | Stops and cleans up, then checks that nothing of the sandbox is left running. |
| `silo evidence [--json]` | Shows what was tested, under which conditions, whether that still holds, and what the audit log shows per launch. |
| `silo audit [--all] [--content]` | Prints alerts, exec refusals, rejected requests and responses that had fields removed. Prompts and completions stay hidden unless `--content`. `--all` shows every record, still without that text. |
| `silo seccomp [--out FILE]` | Shows what silo removes from the stock seccomp profile, or writes the hardened profile. |
| `silo nft [--sealed]` | Prints a host firewall rule that drops all traffic from the sandbox user. `--sealed` prints one that stops the whole machine from sending anything but SSH replies. See [host/](../host/README.md). |

Configuration is read from `--config PATH`, else `$SILO_CONFIG`, else `~/.config/silo/silo.toml`,
and silo prints which file it used whenever it launches something. It is never read from the
current directory: silo is routinely run next to files it does not trust, and a downloaded model
must not be able to bring its own `silo.toml`. Unknown keys and wrong types are errors. There is
no admin API and no admin page. Restarting `silo up` is how a changed file takes effect.

## Configuration

Every option, with comments, is in [examples/silo.example.toml](../examples/silo.example.toml).
[examples/silo.strict.toml](../examples/silo.strict.toml) is the stricter posture `silo doctor`
asks for once a model already runs.

| Setting | Default | Meaning |
|---|---|---|
| `model.dir`, `model.file` | none | A directory that holds only model files, and the GGUF inside it. |
| `model.ctx_size` | `4096` | Context window passed to llama-server. |
| `model.threads` | unset | llama-server thread count. |
| `model.extra_args` | `[]` | Extra llama-server flags. Listeners, downloads, tools, agents and MCP are refused. |
| `runtime.memory` | `"8g"` | Hard memory cap, with no swap on top. It has to fit the model plus its context. |
| `runtime.cpus` | unset | Cap on CPU cores. Unset means the sandbox can use every core on the machine. |
| `runtime.pids_limit` | `256` | Cap on processes inside the sandbox. |
| `runtime.seccomp_action` | `"errno"` | `"errno"` makes denied syscalls fail. `"kill"` terminates the runtime on the first one. |
| `runtime.image` | llama.cpp server | Pin it with the image ID printed by `silo images`. |
| `runtime.probe_image` | `docker.io/library/python:3.13-slim` | Image the escape probes run in. Pin it the same way. |
| `runtime.exec_lock` | `true` | After the runtime has started, refuse every `execve` in the sandbox. Turn it off only for an image whose entrypoint is a wrapper that starts the real server. |
| `runtime.runsc` | none | Path to gVisor's `runsc`: run the sandbox on gVisor's user-space kernel. See [GVISOR.md](GVISOR.md). |
| `runtime.gvisor_platform` | `"systrap"` | With `runsc`: `"systrap"` works everywhere, `"kvm"` is faster and hands `/dev/kvm` to gVisor. |
| `runtime.gpu` | `"none"` | GPU passthrough: `"dri"` (Vulkan: Intel, AMD), `"amd"` (ROCm), `"nvidia"` (CDI). Exposes a GPU driver to the sandbox; DRM GPUs get their render nodes only. Verified with `"dri"` on Intel. |
| `runtime.startup_timeout` | `600` | Seconds to wait for the model to become healthy. |
| `runtime.seccomp_base` | `/usr/share/containers/seccomp.json` | The distribution profile silo tightens. A wrong path is a missing control. |
| `gateway.listen`, `gateway.port` | `127.0.0.1`, `8088` | A non-loopback address is refused unless `api_key_env` is set. |
| `gateway.scanner` | `"monitor"` | `"off"`, `"monitor"` (log and alert) or `"enforce"` (withhold high-severity completions). The patterns are fixed in `scanner.py`. There is no rule file. |
| `gateway.allow_tools` | `false` | Tool calling. When on, whatever executes the calls is outside the silo. |
| `gateway.tools` | `[]` | With tool calling on: the only tool names a request may offer. Empty means any. |
| `gateway.max_tool_arguments_bytes` | `32768` | Cap on the arguments of each tool call the model makes. |
| `gateway.log_content` | `false` | Record prompts and completions in the audit log, not only their hashes. |
| `gateway.allowed_origins` | `[]` | Browser origins allowed to call the gateway, exactly as the browser sends them, e.g. `"http://localhost:3000"`. |
| `gateway.api_key_env` | none | Name of the variable that holds the bearer token. The token stays in a vault. This setting only names the variable. |
| `gateway.max_request_bytes` | 1 MiB | Largest request body accepted. |
| `gateway.max_response_bytes` | 16 MiB | Largest response accepted from the sandbox. |
| `gateway.timeout` | `600` | Seconds for one request, from connect to the last byte. |
| `gateway.max_concurrency` | `4` | How many requests run at once. |
| `silo.name` | `"default"` | Names the container, the runtime directory, the manifest and the audit log. |

Routes, the response field allowlist, and the seccomp denials are not settings.

## The gateway

The gateway treats both sides as untrusted and terminates the protocol instead of piping bytes.
There is no web UI and no admin route. A browser that opens the listen address receives JSON
with a deny-all content security policy. llama-server is started with its own web UI off.

- **Five routes**, matched verbatim: `/health`, `/v1/models`, `/v1/chat/completions`,
  `/v1/completions`, `/v1/embeddings`. No admin, slots, props, metrics or web UI.
- **JSON in, JSON out.** Every body is parsed strictly and re-serialised, in both directions, so
  what was inspected is byte for byte what is forwarded. No client header reaches the model and no
  model header reaches the client. A response is projected onto a field allowlist before that:
  a completion, an embedding, a model list or a health check. A field the allowlist does not name
  is removed. A string removed that way is scanned with the rest, and in enforce mode a
  high-severity one withholds the completion. logprobs are not forwarded; their token strings are
  model-authored text outside the completion.
- **Nothing renderable.** The gateway sets the response type itself (JSON or an event stream) and
  sends `nosniff` and a deny-all CSP, so a compromised runtime cannot serve a page to a browser that
  opens the gateway URL.
- **No drive-by access.** Requests with a non-loopback `Host` (DNS rebinding) or a POST that is not
  `application/json` are refused, and so are requests with an `Origin` header, unless that exact
  origin is listed in `gateway.allowed_origins`. Listed origins get CORS headers and their
  preflights are answered by the gateway itself; the response never allows credentials, and the
  API key, if set, is still required. Its token stays in a vault. A listed page can use the model,
  and so can any script that runs on it, so list only clients you trust and keep them from
  rendering remote images or HTML.
- **Text only by default.** Requests that carry tools or functions are refused, and tool calls from
  the model are cut off, unless `allow_tools = true`.
- **Per-tool policy when tools are on.** `gateway.tools` lists the tools a client may offer; anything
  else is refused before it reaches the model. The model may only call a tool the request offered:
  a call to anything else, a call that changes its name mid-stream or sends arguments before naming
  a tool is cut off, and arguments are capped per call. The audit log records the tools offered and
  the tools called.
- **Output tripwire.** Completions are scanned for the usual ways text borrows someone else's
  network or hands: pipe-to-shell, reverse shells, remote images that a markdown renderer would
  fetch on its own, raw terminal escape sequences, sandbox-weakening flags, hidden Unicode,
  credential paths. `monitor` logs and alerts. `enforce` withholds high-severity completions, and
  holds streams until they finish clean so that a blocked one is never partly delivered.
- **Limits.** Size caps both ways, one total deadline per request, bounded concurrency.
- **Audit log.** One JSON line per request in `~/.local/state/silo/audit/`, mode 0600: hashes of
  what was sent and delivered, findings, tool-call names, and the launch the request was served by.
  Launches and stops are recorded too ([Evidence](#evidence)). Prompts and completions are recorded
  only with `log_content = true`. Exec refusals from the sandbox are in the same file. Both writers
  lock the file. `silo audit` prints the alerts.
- **The audit log's cap.** The file is capped at 32 MiB. When it is full, it is cut back to 24 MiB.
  Routine lines go first, then alerts (rejected requests, errors, removed fields), and last the
  findings, exec refusals, launches and stops, oldest first in each group. A flood of ordinary
  requests therefore cannot push an alert out. A flood of alerts can push out older lines of its own
  group and the ones below it. One line at the top counts what every cut so far has dropped from
  each group, and since when.

Pointing a chat program at the gateway is [CLIENTS.md](CLIENTS.md).

## Tightening it further

The defaults favour getting a model running. Once yours runs cleanly, start from
[examples/silo.strict.toml](../examples/silo.strict.toml), or apply the same settings yourself:

1. Set `runtime.seccomp_action = "kill"`. A compromised runtime that probes for a way out then dies
   on its first denied call, which you will notice, instead of getting an error and trying the next.
2. Set `gateway.scanner = "enforce"`.
3. Set `runtime.cpus` to the cores the model should be allowed to occupy.
4. Pin both images with the IDs printed by `silo images`. To move a pin later, `silo pull --update TAG`
   pulls that tag, runs the probes, and prints the new ID. If the config already names that tag and
   it was local, the tag is pointed back at the previous image, so `silo up` is unchanged until you
   paste the new ID. If the tag was not local, the next launch uses the new image, and the command
   says so. A config that is already pinned by image ID is not moved by pulling a tag.
5. Apply the host firewall rule and the kernel settings in [host/](../host/README.md). They need root
   and are the layers that still stand if something gets out of the container.
6. Set `gateway.api_key_env` if other users or untrusted processes share the machine. Keep the token
   in a vault. The config names the variable and does not hold the token.
7. Put a second boundary around all of it: a VM with no network device
   ([LOCAL_VM.md](LOCAL_VM.md)) on your own machine, or a dedicated, sealed server
   ([VPS.md](VPS.md)). Everything above narrows the way to a kernel exploit. This is the step that
   limits what one would reach. [gVisor](GVISOR.md) is the lighter option: it puts a second kernel
   in the way on the machine you already use.

`silo doctor` lists whichever of these are still open.

## Roadmap

- Verification on NVIDIA and AMD GPUs. The Intel measurement is `gpu = "dri"` with llama.cpp's
  Vulkan image, seccomp `kill`, one completion on the device, then `silo probe`. AMD Vulkan is the
  same image with `gpu = "dri"`. AMD ROCm is `gpu = "amd"` and `server-rocm`. NVIDIA is
  `gpu = "nvidia"` and `server-cuda`, with that host's CDI spec.

## Development

```sh
PYTHONPATH=src python3 -m unittest discover -s tests   # no network, no Podman needed
```

The unit tests run in CI on Python 3.11 and 3.13. A second workflow (`sandbox.yml`) runs the escape
probes in both seccomp modes and a small model in a silo, on x86_64 and aarch64, on the host kernel
and on gVisor, and fails on any probe that is not contained. It runs on GitHub's Ubuntu machines,
so it does not cover SELinux: run `silo probe` and `silo probe --baseline` on your own host as well
when you change anything in `sandbox.py`, `seccomp.py`, `runtime.py`, `connector.py` or
`execlock.py`.

`tests/test_network_claim.py` reads silo's own source and fails when it gains a way to reach
outside the machine: a new networking import, a socket that is not `AF_UNIX`, another
`podman pull`, or a program that fetches. Four commands reach outside today, and each is one you
ask for: `silo setup` (only for an image that is not here yet), `silo pull`, `silo doctor --sealed`
and `silo probe --baseline`. silo has no telemetry and no update check. The test is a tripwire for honest changes, not a proof.

```
src/silo/sandbox.py     the podman flags, and the check that refuses to launch without them
src/silo/seccomp.py     profile hardening, with the reason for every denied syscall
src/silo/gateway.py     the host-side proxy
src/silo/connector.py   reaches the runtime's socket inside the sandbox's network namespace
src/silo/execlock.py    the supervisor that refuses every execve after the runtime's own
src/silo/scanner.py     output tripwire rules
src/silo/intake.py      model-directory vetting and manifest
src/silo/runtime.py     lifecycle: launch, connector, probes, the conditions a launch or probe run holds under
src/silo/evidence.py    claims, probe records, when they go stale, launch records, the evidence report
src/silo/probes/        the escape-probe suite that runs inside the sandbox
src/silo/doctor.py      host and configuration checks
src/silo/hostrules.py   host firewall rule generation
bin/silo                runs silo from a checkout, ignoring the current directory
bin/silo-vm             creates and runs a local VM with no network device
src/silo/apparmor.py    AppArmor on hosts without SELinux: detection, and the runtime wrapper that sets the profile
host/                   optional root-level hardening: firewall rules, sysctls, the AppArmor profile
examples/               annotated configuration, systemd unit
docs/WHY.md             published incidents with model files, loaders and local servers
docs/THREAT_MODEL.md    assumptions, controls, residual risk
docs/VPS.md             deploying on a rented server, step by step
docs/LOCAL_VM.md        a second kernel on your own machine: silo inside a VM
docs/GVISOR.md          a second kernel without a VM: silo on gVisor
docs/CLIENTS.md         pointing a chat program at the gateway
```
