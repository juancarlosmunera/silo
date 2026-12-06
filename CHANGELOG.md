# Changelog

## Unreleased

- The README opens with who silo is for: people who run a model file they have no reason to trust.
  A new section says what silo is not: a filter, a service, a record of your prompts, a lock on the
  model, or a sandbox for agents. [docs/WHY.md](docs/WHY.md) lists published incidents with model
  files, loaders and exposed local servers, each with its source. The threat model says who the
  adversary is. No behaviour changes.
- `silo probe` keeps each result as a record, with the conditions it was measured under: kernel,
  Podman, OCI runtime, SELinux or AppArmor, seccomp settings, image IDs, and the config's and
  manifest's SHA-256. The probes are grouped under testable claims. A claim with nothing that passed
  is reported as not tested.
- `silo probe` ends with the result in plain words: how many checks ran, on how many the box held,
  and how many got through. A claim that did not hold is named in everyday words, with the probes
  that say so. `silo probe --baseline` says before it starts that its container has a network and
  what the probes in it reach.
- The exec-lock probe is checked against the host. A pass that the supervisor outside the sandbox
  has no refusal on record for becomes a WARN.
- `silo up` refuses to start when the newest probe record for the current conditions has a failed
  probe (exit status 3; `--accept-probe-failures` overrides, and is recorded). It warns when the
  conditions have changed since the last probe run, and `silo doctor` reports the same.
- Every launch gets an ID. The audit log records each launch, healthy, failed or refused, with its
  conditions. Gateway lines and exec refusals carry that ID. Refusals that a probe run provokes are
  labelled as such.
- `silo down` checks that the container, the connector, the exec supervisor and the runtime
  directory are gone, and names what is left (exit status 1). It also says when something still
  listens on the gateway port. The stop is recorded.
- `silo evidence [--json]` reports the chain for a configuration: conditions now, the probe record
  and whether it still applies, the claims, the model manifest, the audit log per launch, and a
  conclusion that goes no further than the evidence.
- The systemd unit does not restart a launch that silo refused (exit status 3).
- When the audit log reaches its cap, routine lines are dropped before alerts, and alerts before
  findings, exec refusals, launches and stops. A single line counts what every cut has dropped of
  each kind. The log is cut back to three quarters of the cap, so a full log is rewritten once every
  few megabytes instead of on every request.
- The README is the short guide. Controls, measurements, settings and the code map are in
  [docs/REFERENCE.md](docs/REFERENCE.md).
- The gateway forwards only the response fields it names. A string in any other field is removed,
  recorded, and in enforce mode can withhold the completion. Every string that is forwarded is scanned.
- `silo intake` prints a model's chat template, escaped, and records the template's SHA-256 in the manifest.
- `silo audit` prints alerts, refusals and rejected requests. Prompts stay out of that output unless
  `--content` is given. The audit log is capped at 32 MiB.
- `silo pull --update TAG` pulls a tag, runs the escape probes, and prints the new image ID to paste
  into `silo.toml`. A tag that `silo up` already uses is pointed back at the previous image. Launch
  still never pulls.
- `examples/silo.strict.toml` is the posture `silo doctor` asks for: seccomp kill, scanner enforce,
  a CPU cap and an API key. The token stays in a vault; the config only names the variable.
  `silo doctor` warns when `runtime.cpus` is unset.
- The systemd unit confines the gateway process: no new privileges, a private /tmp, a read-only home
  except the directories podman and silo write, and a limited set of socket families.
- [docs/CLIENTS.md](docs/CLIENTS.md) is how to point a chat client at the gateway without handing the
  model's text a network.
- A unit test reads silo's source and fails when it gains a way to reach outside the machine. Today
  that is `silo setup` (for an image that is not here yet), `silo pull`, `silo doctor --sealed` and
  `silo probe --baseline`, and nothing else: no telemetry and no update check.
- `silo setup MODEL.gguf` is the first run in one command. It writes a config for the model, then
  checks the computer, downloads the images that are not here, records the model folder's
  fingerprint and runs the escape probes, stopping at the first step that fails. It refuses a
  folder that holds anything but model files, and says how to move the model into one of its own.
  It never changes an existing config, and it does not start the model: `silo up` still never pulls.

## 0.1.0

Initial release.
