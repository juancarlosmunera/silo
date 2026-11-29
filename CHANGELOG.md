# Changelog

## Unreleased

- The README is the short guide. Controls, measurements, settings and the code map are in
  [docs/REFERENCE.md](docs/REFERENCE.md).
- The gateway forwards only the response fields it names. A string in any other field is removed,
  recorded, and in enforce mode can withhold the completion. Every string that is forwarded is scanned.
- `silo intake` prints a model's chat template, escaped, and records the template's SHA-256 in the manifest.
- `silo audit` prints alerts, refusals and rejected requests. Prompts stay out of that output unless
  `--content` is given. The audit log is capped at 32 MiB; the newest lines are kept.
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

## 0.1.0

Initial release.
