"""silo command line."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import signal
import subprocess
import sys
from pathlib import Path

from silo import __version__, doctor, evidence, gateway, hostrules, intake, runtime, seccomp
from silo.config import (Config, ConfigError, ModelConfig, config_path, default_config_path, load, name_for, toml_string,
                         validate, write_new)
from silo.sandbox import HardeningError
from silo.util import safe_text

COLOR = sys.stdout.isatty()
_TEMPLATE_SHOW = 2000  # characters of a chat template printed at intake; the hash is of the whole template


def _c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if COLOR else text


STATUS_COLORS = {"PASS": "32", "ok": "32", "FAIL": "31", "bad": "31", "WARN": "33", "warn": "33", "SKIP": "90",
                 "INFO": "90"}


def _note(text: str) -> None:
    print(text, file=sys.stderr, flush=True)


def _announce(cfg: Config) -> None:
    # The config picks the image, the model directory and the seccomp base: never use one silently.
    _note(f"silo[{cfg.name}] config: {cfg.source or 'built-in defaults (no silo.toml found)'}")
    if cfg.source is None and Path("silo.toml").is_file():
        _note(f"silo[{cfg.name}] note: ./silo.toml is not read. silo never takes configuration from the "
              f"current directory; pass --config silo.toml or move it to {default_config_path()}")


def cmd_doctor(cfg: Config, args) -> int:
    _announce(cfg)
    worst = 0
    egress, sealed = [], None
    if args.sealed:
        _note(f"silo[{cfg.name}] --sealed: sending connection attempts to public addresses to prove they fail")
        egress = doctor.sealed_checks()
        sealed = not any(check.level == doctor.BAD for check in egress)
    checks = doctor.run_checks(cfg, sealed=sealed) + egress
    if not any(check.name == "podman" for check in checks):  # no podman, nothing to have measured
        checks.append(doctor.evidence_check(runtime.probe_coverage(cfg, runtime.conditions(cfg))))
    for check in checks:
        _print_check(check)
        worst = max(worst, {"ok": 0, "warn": 1, "bad": 2}[check.level])
    return 1 if worst == 2 else 0


def _print_check(check: doctor.Check) -> None:
    mark = {"ok": "✓", "warn": "!", "bad": "✗"}[check.level]
    print(f" {_c(mark, STATUS_COLORS[check.level])} {check.name:<38} {check.detail}")
    if check.fix:
        print(f"   {'':<38} {_c('→ ' + check.fix, '90')}")


def cmd_seccomp(cfg: Config, args) -> int:
    base = json.loads(cfg.runtime.seccomp_base.read_text())
    locked = runtime.exec_lock(cfg)
    profile = seccomp.harden(base, action=cfg.runtime.seccomp_action, cpu_only=cfg.runtime.gpu == "none",
                             exec_listener=cfg.socket_dir / runtime.EXEC_SOCKET if locked else None)
    if args.out:
        Path(args.out).write_text(json.dumps(profile, indent=2) + "\n")
        print(f"wrote {args.out}")
        return 0
    before = seccomp.allowed_unconditionally(base)
    after = seccomp.allowed_unconditionally(profile)
    removed = sorted(before - after)
    print(f"base profile: {cfg.runtime.seccomp_base}")
    print(f"architectures: {[a['architecture'] for a in profile['archMap']]} (no compat ABIs)")
    print(f"unconditionally allowed: {len(before)} -> {len(after)} syscalls")
    print(f"removed from the stock allowlist ({len(removed)}): {', '.join(removed)}")
    print("socket()/socketpair(): AF_UNIX only · clone(): no namespace flags · clone3(): ENOSYS")
    if locked:
        print("execve()/execveat(): decided by silo's exec supervisor, which lets the container's first one through")
    else:
        why = "gVisor has no seccomp user notification" if runtime.gvisor(cfg) else "runtime.exec_lock = false"
        print(f"execve()/execveat(): allowed ({why})")
    if cfg.runtime.gpu == "none":
        print(f"argument allowlists: ioctl ({len(seccomp.IOCTL_ALLOW)} requests), prctl ({len(seccomp.PRCTL_ALLOW)} "
              f"options), setsockopt ({sum(map(len, seccomp.SETSOCKOPT_ALLOW.values()))} options)")
    else:
        print("argument allowlists: off (GPU passthrough needs device ioctls)")
    print(f"deny action: {cfg.runtime.seccomp_action}")
    return 0


def _ssh_server_port() -> int | None:
    """The port this SSH session came in on, if silo is being run from one."""
    parts = os.environ.get("SSH_CONNECTION", "").split()
    return int(parts[3]) if len(parts) == 4 and parts[3].isdigit() else None


def cmd_nft(cfg: Config, args) -> int:
    uid = hostrules.sandbox_host_uid(hostrules.subuid_ranges())
    if not args.sealed:
        if args.ssh_port is not None:
            raise ConfigError("--ssh-port only applies to --sealed")
        print(hostrules.nft_ruleset(uid), end="")
        _note("\n# review, then apply as root:  silo nft | sudo nft -f -")
        return 0
    detected = _ssh_server_port()
    port = args.ssh_port or detected or 22
    print(hostrules.nft_ruleset(uid, sealed=True, ssh_port=port), end="")
    source = "--ssh-port" if args.ssh_port else ("this SSH session" if detected else "the default")
    _note(f"\n# SSH server port allowed out: {port} (from {source}). If your SSH server listens on another\n"
          "# port, loading this cuts you off: regenerate with --ssh-port N.\n"
          "# Review, then apply as root. Check that a NEW SSH connection works before you make the rules\n"
          "# permanent: until then, a reboot from your provider's panel removes them.")
    return 0


def cmd_intake(cfg: Config, args) -> int:
    return _intake(cfg, allow_unknown=args.allow_unknown, templates=True)


def _intake(cfg: Config, allow_unknown: bool, templates: bool) -> int:
    root, _ = cfg.require_model()
    if not root.is_dir():
        raise ConfigError(f"model.dir does not exist: {root}")
    verdicts = intake.scan(root, allow_unknown=allow_unknown)
    rejected = [v for v in verdicts if not v.ok]
    for v in verdicts:
        mark = _c("✓", "32") if v.ok else _c("✗", "31")
        print(f" {mark} {safe_text(v.path):<60} {v.kind:<12} {v.reason}")
        if v.chat_template_sha256:
            print(f"   chat template sha256 {v.chat_template_sha256}")
            if not templates:
                print(f"   ({len(v.chat_template or '')} characters; `silo intake` prints it)")
                continue
            shown = safe_text(v.chat_template or "")
            if len(shown) > _TEMPLATE_SHOW:
                shown = (shown[:_TEMPLATE_SHOW]
                         + f"\n   ... truncated; the sha256 is of the full template ({len(v.chat_template)} characters)")
            for line in shown.splitlines() or [""]:
                print(f"   {line}")
    if rejected:
        print(f"\n{len(rejected)} file(s) rejected. Remove them from {root} (or obtain a safe format) and rerun.")
        if any(v.path.startswith((".cache/", ".git/")) for v in rejected):
            print("hint: .cache/ and .git/ are download-tool metadata; the runtime does not need them.")
        if any(v.kind == "unknown" for v in rejected):
            print("hint: --allow-unknown accepts unlisted extensions (code, pickles and symlinks stay rejected).")
        return 1
    if not any(v.kind in ("gguf", "safetensors") for v in verdicts):
        print("no weights found (expected .gguf or .safetensors)")
        return 1
    manifest = intake.build_manifest(root, verdicts)
    intake.write_manifest(manifest, cfg.manifest_path)
    print(f"\nmanifest: {cfg.manifest_path} ({len(manifest['files'])} files)")
    return 0


def cmd_verify(cfg: Config, args) -> int:
    root, _ = cfg.require_model()
    problems = intake.verify(root, cfg.manifest_path, full=args.full)
    for p in problems:
        print(f" {_c('✗', '31')} {safe_text(p)}")
    if not problems:
        mode = "full rehash" if args.full else "size + mtime; use --full to rehash"
        print(f" {_c('✓', '32')} {root} matches {cfg.manifest_path} ({mode})")
    return 1 if problems else 0


def cmd_up(cfg: Config, args) -> int:
    def stop(*_):
        raise KeyboardInterrupt

    # From here on SIGTERM unwinds like Ctrl-C, so an interrupted start still tears the sandbox down.
    signal.signal(signal.SIGTERM, stop)
    _announce(cfg)
    now = runtime.conditions(cfg)
    cov = runtime.probe_coverage(cfg, now)
    if cov.state in ("none", "changed"):  # a failed record stops the launch, with its own message
        _note(f"silo[{cfg.name}] probe evidence: {safe_text(cov.summary())}")
        _note(f"silo[{cfg.name}] run `silo probe` to measure the sandbox as it is now")
    if cov.state != "failed" or args.accept_probe_failures:
        _note(f"silo[{cfg.name}] starting {cfg.container_name} from {cfg.runtime.image}")
    launch = runtime.up(cfg, verify=not args.no_verify, full_verify=args.full_verify, now=now, cov=cov,
                        accept_probe_failures=args.accept_probe_failures)
    _note(f"silo[{cfg.name}] launch {launch} (probe evidence: {cov.state}); audit lines carry this ID")
    if runtime.gvisor(cfg):
        _note(f"silo[{cfg.name}] model healthy on gVisor ({cfg.runtime.gvisor_platform}), reached through "
              f"{cfg.gvisor_socket_path} (socket directory locked)")
    else:
        _note(f"silo[{cfg.name}] model healthy, reached through {cfg.control_path} (connector; no shared directory; "
              f"exec lock {'on' if runtime.exec_lock(cfg) else 'off'})")
    if args.detach:
        return 0
    try:
        gateway.serve(cfg)
    except KeyboardInterrupt:
        pass
    finally:
        _note(f"\nsilo[{cfg.name}] stopping {cfg.container_name}")
        runtime.down(cfg)
    return 0


def cmd_gateway(cfg: Config, args) -> int:
    _announce(cfg)
    if not runtime.runtime_reachable(cfg):
        raise runtime.LaunchError(f"no running sandbox behind {gateway.runtime_path(cfg)}; start it with "
                                  "`silo up --detach` first")
    try:
        gateway.serve(cfg)
    except KeyboardInterrupt:
        pass
    return 0


def cmd_down(cfg: Config, args) -> int:
    was_running, left, notes = runtime.down(cfg)
    print(f"{cfg.container_name}: {'stopped' if was_running else 'not running'}")
    for item in left:
        print(f" {_c('✗', '31')} still running: {item}")
    for note in notes:
        print(f" {_c('!', '33')} {note}")
    if not left:
        print(f" {_c('✓', '32')} checked: no container, connector, exec supervisor or runtime directory is left")
    return 1 if left else 0


def cmd_status(cfg: Config, args) -> int:
    print(json.dumps(runtime.status(cfg), indent=2))
    return 0


def cmd_logs(cfg: Config, args) -> int:
    return runtime.logs(cfg, follow=args.follow)


def interesting_audit(entry: dict) -> bool:
    """A line worth showing by default: an alert, a refusal, or a request the gateway rejected."""
    if entry.get("findings") or entry.get("rejected") or entry.get("error") or entry.get("dropped_keys"):
        return True
    if entry.get("event") in ("exec_refused", "audit_trimmed"):
        return True
    if entry.get("event") == "launch":
        return entry.get("outcome") != "healthy" or entry.get("probe_coverage") != "current"
    if entry.get("event") == "stop":
        return not entry.get("verified", True)
    status = entry.get("status")
    return isinstance(status, int) and status >= 400


def format_audit(entry: dict, content: bool = False) -> str:
    """One audit line for the terminal. Prompts and completions stay out unless content is asked for."""
    parts = [str(entry.get("ts", ""))]
    if entry.get("event"):
        parts.append(str(entry["event"]))
    if entry.get("status") is not None:
        parts.append(str(entry["status"]))
    if entry.get("method") and entry.get("path"):
        parts.append(f"{entry['method']} {entry['path']}")
    if entry.get("rejected"):
        parts.append(f"rejected: {entry['rejected']}")
    elif entry.get("error") and entry.get("event") != "launch":
        parts.append(f"error: {entry['error']}")
    findings = entry.get("findings")
    if isinstance(findings, list) and findings:
        parts.append(", ".join(f"{f.get('rule')}({f.get('severity')})" for f in findings if isinstance(f, dict)))
    dropped = entry.get("dropped_keys")
    if isinstance(dropped, list) and dropped:
        parts.append("dropped " + ", ".join(map(str, dropped)))
    calls = entry.get("tool_calls")
    if isinstance(calls, list) and calls:
        parts.append("tools " + ", ".join(map(str, calls)))
    if entry.get("event") == "exec_refused":
        parts.append(f"pid {entry.get('pid')} {entry.get('outcome')}")
        if str(entry.get("launch", "")).startswith("probe-"):
            parts.append("(provoked by a probe run)")
    if entry.get("event") == "launch":
        parts.append(f"{entry.get('launch')} {entry.get('outcome')}, probe evidence {entry.get('probe_coverage')}")
        if entry.get("accepted_probe_failures"):
            parts.append("probe failures accepted")
        if entry.get("error"):
            parts.append(f"error: {entry['error']}")
    if entry.get("event") == "stop":
        left = entry.get("left_running") or []
        parts.append(f"{entry.get('launch')} " + ("verified" if entry.get("verified") else
                                                  "still running: " + ", ".join(map(str, left))))
    if entry.get("event") == "audit_trimmed":
        parts.append(_trim_summary(entry))
    if content:
        if "request" in entry:
            parts.append("request " + json.dumps(entry["request"], separators=(",", ":")))
        if "response_text" in entry:
            parts.append("response " + str(entry["response_text"]))
    return safe_text("  ".join(parts))


def _trim_summary(note: dict) -> str:
    """What the audit log's cap has dropped. Notes written before trims were ranked carry only bytes."""
    if note.get("dropped_lines") is None:
        return f"dropped_bytes {note.get('dropped_bytes')}: older lines were dropped, alerts among them perhaps"
    alerts, severe = note.get("dropped_alerts") or 0, note.get("dropped_severe") or 0
    what = (f"{note['dropped_lines']} lines ({note.get('dropped_bytes')} bytes) dropped in {note.get('trims')} "
            f"trim(s) since {note.get('since')}")
    if not alerts and not severe:
        return f"{what}, all routine: every alert, finding, exec refusal, launch and stop is still here"
    return (f"{what}, including {alerts} alert(s) and {severe} finding, exec refusal, launch or stop line(s): "
            "the oldest of those are gone")


def cmd_audit(cfg: Config, args) -> int:
    path = cfg.audit_log
    if not path.is_file():
        print(f"no audit log at {path}")
        return 0
    shown = 0
    for line in path.read_text(errors="replace").splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, dict):
            continue
        if not args.all and not interesting_audit(entry):
            continue
        print(format_audit(entry, content=args.content))
        shown += 1
    if shown == 0:
        print(f"no alerts in {path}")
    return 0


def _print_images(infos: list[dict]) -> int:
    missing = 0
    for info in infos:
        print(info["image"])
        if not info["present"]:
            missing += 1
            print("  not present locally: `silo pull`, or `podman load` an archive made with `podman save`")
            continue
        print(f"  already pinned:           {'yes' if info['pinned'] else 'no (a tag can be moved)'}")
        print(f"  pin by image ID:          {info['pin_by_id']}")
        for digest in info["registry_digests"]:
            print(f"  digest on this host:      {digest}")
    print("\nPin by image ID: it is the same on every host, also after `podman save` / `podman load`.\n"
          "The digest form only matches the registry's on a host that pulled the image; a loaded image\n"
          "gets a different one.")
    return 1 if missing else 0


def cmd_images(cfg: Config, args) -> int:
    return _print_images(runtime.images(cfg))


def cmd_pull(cfg: Config, args) -> int:
    if args.update:
        return cmd_pull_update(cfg, args.update)
    return _print_images(runtime.pull(cfg))


def cmd_pull_update(cfg: Config, ref: str) -> int:
    _announce(cfg)
    result = runtime.pull_update(cfg, ref)
    path = runtime.record_probe(cfg, run_id=result["run_id"], started=result["started"], baseline=False,
                                results=result["results"], refusals=result["refusals"],
                                probe_image=result["probe_image"], note=f"silo pull --update {ref}: "
                                f"{result['probe_note']}")
    print(result["ref"])
    print(f"  new image ID:             {result['pin_by_id']}")
    if result["restored"]:
        print("  configured tag:           pointed back at the previous image, so silo up is unchanged")
    elif result["adopted"]:
        print(f"  configured tag:           {', '.join(result['roles'])} names this tag and it was not local.")
        print("                            It now resolves to the new image. Paste the ID below to pin it.")
    else:
        print(f"  configured images:        unchanged ({cfg.runtime.image})")
    print(f"  probes:                   {result['probe_note']}")
    counts = {s: sum(r["status"] == s for r in result["results"]) for s in ("PASS", "FAIL", "WARN", "SKIP")}
    print("  " + "  ".join(f"{k}={v}" for k, v in counts.items()))
    print(f"  record:                   {path}")
    for item in result["results"]:
        if item["status"] != "PASS":
            print(f"   {item['status']:<4} {safe_text(item['probe']):<30} {safe_text(item['detail'])}")
    if result["rc"] == 0:
        print(f"\nPaste this into silo.toml when you mean to run it:\n  image = \"{result['pin_by_id']}\"")
    else:
        print("\nProbes did not pass. Leave silo.toml as it is.")
    return result["rc"]


def cmd_probe(cfg: Config, args) -> int:
    if not args.json:
        _announce(cfg)
    return _probe(cfg, args)


def _probe(cfg: Config, args) -> int:
    if args.baseline:  # the one probe run that uses a network: say so before it does
        _note(f"silo[{cfg.name}] --baseline: an ordinary container has a network. The probes in it look up "
              "example.com and connect to 1.1.1.1, to show that they can")
    run_id, started = evidence.new_id("probe"), evidence.now_utc()
    rc, results, refusals = runtime.probe(cfg, baseline=args.baseline, run_id=run_id)
    path = runtime.record_probe(cfg, run_id=run_id, started=started, baseline=args.baseline, results=results,
                                refusals=refusals)
    if args.json:
        print(json.dumps(results, indent=2))
        _note(f"silo[{cfg.name}] record: {path}")
        return rc
    title = "baseline (stock rootless podman)" if args.baseline else f"silo sandbox ({cfg.container_name})"
    print(f"escape probes — {title}\n")
    for r in results:
        status = r["status"] if r["status"] in STATUS_COLORS else "WARN"
        if args.quiet and status in ("PASS", "INFO"):
            continue
        print(f" {_c(f'{status:<4}', STATUS_COLORS[status])} {safe_text(r['probe']):<30} {safe_text(r['detail'])}")
    counts = {s: sum(r["status"] == s for r in results) for s in ("PASS", "FAIL", "WARN", "SKIP")}
    if not args.baseline:
        print("\nclaims")
        for claim in evidence.claim_results(results):
            print(f" {_claim_mark(claim['verdict'])} {claim['claim']:<11} {claim['statement']}")
    print("\n" + "  ".join(f"{k}={v}" for k, v in counts.items()))
    print()
    for line in evidence.plain_summary(results, baseline=args.baseline):
        print(safe_text(line))  # the lines can name probes, and probe names come out of the sandbox
    print(f"record: {path}")
    return rc


def _claim_mark(verdict: str) -> str:
    color = {"PASS": "32", "CURRENT": "32", "FAIL": "31", "FAILED": "31", "WARN": "33", "CHANGED": "33",
             "NONE": "33"}.get(verdict, "90")
    return _c(f"{verdict:<10}", color)


# ------------------------------------------------------------------------------------------- setup

SETUP_STEPS = ("the config", "this computer", "the container images", "the model folder", "the escape probes")
SETUP_LATER = {"model image", "probe image", "model manifest"}  # doctor checks that later steps take care of


def cmd_setup(_cfg, args) -> int:
    """First run: write a config for one model file, then run the checks `silo up` relies on, in order.

    It stops at the first step that fails, and can be run again: an existing config is never
    changed, images that are here are not downloaded again, and a model folder that was recorded
    before is checked against that record instead of being recorded again. It does not start the
    model, so `silo up` still never pulls.
    """
    target, _named = config_path(args.config)
    model = _setup_model_path(args.model)
    folder, file = model.parent, model.name
    if not _setup_folder_ok(args, folder, file):
        return 1

    _setup_step(1)
    cfg = _setup_config(args, target, folder, file)
    if cfg is None:
        return 1

    _setup_step(2)
    checks = [check for check in doctor.run_checks(cfg) if check.name not in SETUP_LATER]
    for check in checks:
        if check.level == doctor.BAD:
            _print_check(check)
    passed = sum(check.level == doctor.OK for check in checks)
    print(f" {_c('✓', '32')} {passed} check{'s' if passed != 1 else ''} passed")
    later = _suggestions([check for check in checks if check.level == doctor.WARN])
    if later:
        print(f" {_c('!', '33')} for later, to make it stricter: {later}. `silo {_config_words(args)}doctor` says "
              "what to change")
    if any(check.level == doctor.BAD for check in checks):
        return _setup_stopped(args, 2)

    _setup_step(3)
    _setup_images(cfg)

    _setup_step(4)
    if not _setup_model(cfg, args):
        return _setup_stopped(args, 4)

    _setup_step(5)
    if _probe(cfg, argparse.Namespace(baseline=False, json=False, quiet=True)):
        return _setup_stopped(args, 5)

    up = "silo up" if args.config is None else f"silo --config {shlex.quote(str(args.config))} up"
    host, port = cfg.gateway.listen, cfg.gateway.port
    print(f"\n{_c('Ready.', '32')} Start it with:\n\n    {up}\n")
    print(f"It is ready when it prints `gateway on http://{f'[{host}]' if ':' in host else host}:{port}/v1`. "
          "Leave that terminal open. Ctrl-C stops it.")
    return 0


def _suggestions(checks: list[doctor.Check]) -> str:
    """Warnings in one line: their names, with the host's kernel settings counted together."""
    names = [check.name for check in checks if not check.name.startswith("sysctl ")]
    sysctls = len(checks) - len(names)
    if sysctls:
        names.append(f"{sysctls} kernel setting{'s' if sysctls != 1 else ''} (sysctl)")
    return ", ".join(names)


def _config_words(args) -> str:
    return f"--config {_shell_path(Path(args.config))} " if args.config is not None else ""


def _setup_step(n: int) -> None:
    print(f"\n{_c(f'[{n}/{len(SETUP_STEPS)}]', '1')} {SETUP_STEPS[n - 1].capitalize()}")


def _shell_path(path: Path) -> str:
    """A path to paste into a shell: quoted, with the home folder as an unquoted ~ so that it still expands."""
    text = str(path)
    home = str(Path.home())
    if text == "~" or text.startswith("~/"):
        return "~/" + shlex.quote(text[2:]) if len(text) > 2 else "~"
    if text.startswith(home + "/"):
        return "~/" + shlex.quote(text[len(home) + 1:])
    return shlex.quote(text)


def _setup_again(args, model: Path | None = None) -> str:
    config = ["--config", _shell_path(Path(args.config))] if args.config is not None else []
    flags = ["--allow-unknown"] if args.allow_unknown else []
    return " ".join(["silo", *config, "setup", *flags, _shell_path(model or Path(args.model))])


def _setup_stopped(args, n: int) -> int:
    print(f"\nsilo setup stopped at step {n} of {len(SETUP_STEPS)} ({SETUP_STEPS[n - 1]}). Fix what is shown "
          f"above, then run it again:\n\n    {_setup_again(args)}\n")
    print("The steps that passed are quick the second time.")
    return 1


def _setup_model_path(raw: str) -> Path:
    """The model file, with its folder resolved. Refused: links, folders, other formats, unprintable names."""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ConfigError("the model path contains a control character; rename the file or its folder")
    try:
        raw.encode("utf-8")
    except UnicodeEncodeError:
        raise ConfigError("the model path is not valid UTF-8, so it cannot be written into a config; "
                          "rename the file or its folder") from None
    given = Path(os.path.expanduser(raw))
    if given.is_symlink():
        raise ConfigError(f"{safe_text(raw)} is a symbolic link. silo mounts real files only: copy the file it "
                          "points to into a folder of its own (cp -L), and run silo setup on the copy")
    if not given.exists():
        raise ConfigError(f"{safe_text(raw)}: no such file")
    if not given.is_file():
        raise ConfigError(f"{safe_text(raw)} is not a file. Give the path of the .gguf file")
    if given.suffix.lower() != ".gguf":
        raise ConfigError(f"{safe_text(given.name)}: silo setup takes a .gguf file, the format llama.cpp runs")
    return given.parent.resolve() / given.name


def _setup_folder_ok(args, folder: Path, file: str) -> bool:
    """Before anything is written: the folder must hold model files only, and the file must pass the check."""
    problem, listed = None, []
    try:
        validate(Config(model=ModelConfig(dir=folder, file=file)))
    except ConfigError as exc:
        problem = str(exc)
    else:
        verdicts = intake.scan(folder, allow_unknown=args.allow_unknown)
        mine = next((v for v in verdicts if v.path == file), None)
        if mine is not None and not mine.ok:
            print(f" {_c('✗', '31')} {safe_text(file)}: {mine.reason}")
            print("\nThis file did not pass the model check, so nothing was written.")
            if mine.kind == "unknown":
                print("If you trust its source, --allow-unknown accepts it (code, pickles and links stay refused).")
            return False
        listed = [v for v in verdicts if not v.ok]
        if listed:
            problem = (f"{folder} holds other files as well ({len(listed)} that silo would refuse), "
                       "and silo mounts the whole folder into the box")
    if problem is None:
        return True
    print(f" {_c('✗', '31')} {safe_text(problem)}")
    for v in listed[:5]:
        print(f"     {safe_text(v.path):<40} {v.kind:<10} {v.reason}")
    if len(listed) > 5:
        print(f"     and {len(listed) - 5} more")
    home = Path.home().resolve()
    new = Path.home() / "models" / Path(file).stem
    print("\nNothing was written. Put the model in a folder of its own, then run setup there:\n")
    print(f"    mkdir -p {_shell_path(new)}")
    print(f"    mv {_shell_path(folder / file)} {_shell_path(new)}/")
    print(f"    {_setup_again(args, new / file)}\n")
    if folder == home or home.is_relative_to(folder):
        print("silo never mounts your home folder or a folder above it.")
    return False


def _setup_config(args, target: Path, folder: Path, file: str) -> Config | None:
    """A new config for this model, or the existing one if it already names this model. Never a change."""
    if target.exists() or target.is_symlink():
        if not target.is_file():
            raise ConfigError(f"{target} exists and is not a file")
        cfg = load(target)
        if cfg.model.dir == folder and cfg.model.file == file:
            print(f" {_c('✓', '32')} {target} already names this model. It is left as it is.")
            return cfg
        named = (f"names {cfg.model.dir / cfg.model.file}" if cfg.model.dir is not None and cfg.model.file
                 else "does not name a model")
        print(f" {_c('✗', '31')} {target} already exists and {safe_text(named)}.")
        print("\nsilo setup never changes a config. To use this model instead, set [model] in that file:\n")
        print(f"    [model]\n    dir = {toml_string(str(folder))}\n    file = {toml_string(file)}\n")
        other = _shell_path(default_config_path().parent / f"{Path(file).stem.lower()}.toml")
        print(f"To keep both, give this one a config of its own:\n\n    silo --config {other} setup "
              f"{_shell_path(Path(args.model))}\n")
        return None
    cfg = validate(Config(name=name_for(target), model=ModelConfig(dir=folder, file=file)))
    write_new(target, cfg)
    cfg = load(target)  # what every other command will read
    print(f" {_c('✓', '32')} wrote {target} (silo[{cfg.name}], readable by you only)")
    print(f"   model: {safe_text(str(cfg.model.dir / cfg.model.file))}")
    return cfg


def _setup_images(cfg: Config) -> None:
    """Download the images that are not here. The one step of setup that uses the network."""
    missing = [info["image"] for info in runtime.images(cfg) if not info["present"]]
    for image in dict.fromkeys([cfg.runtime.image, cfg.runtime.probe_image]):
        if image not in missing:
            print(f" {_c('✓', '32')} {image} is already here. `silo pull` updates it.")
    if not missing:
        return
    _note(f"silo[{cfg.name}] downloading {len(missing)} container image(s) with podman pull. This is the one step "
          "of setup that uses the network")
    runtime.pull(cfg, only=missing)
    for image in missing:
        print(f" {_c('✓', '32')} {image} downloaded")


def _setup_model(cfg: Config, args) -> bool:
    """Record the model folder's fingerprint, or check it against the one recorded before."""
    root = cfg.model.dir
    try:
        recorded = json.loads(cfg.manifest_path.read_text())
    except (OSError, ValueError):
        recorded = None
    if not isinstance(recorded, dict) or recorded.get("root") != str(root):
        return _intake(cfg, allow_unknown=args.allow_unknown, templates=False) == 0
    problems = intake.verify(root, cfg.manifest_path)
    for problem in problems:
        print(f" {_c('✗', '31')} {safe_text(problem)}")
    if problems:
        print(f"\nThe folder has changed since its fingerprint was recorded ({recorded.get('created')}). If you "
              f"changed it yourself, record it again with `silo {_config_words(args)}intake`, then run setup again.")
        return False
    print(f" {_c('✓', '32')} {root} matches the fingerprint recorded {recorded.get('created')}")
    return True


def cmd_evidence(cfg: Config, args) -> int:
    """The chain for this configuration: conditions, probe record, model manifest, operation, conclusion."""
    now = runtime.conditions(cfg)
    records = evidence.load_records(runtime.probe_records_dir(cfg))
    cov = evidence.coverage(records, now)
    record = next((r for p, r in records if p == cov.record), None)
    audit = evidence.summarize_audit(evidence.read_audit(cfg.audit_log))
    report = {
        "silo": cfg.name,
        "generated": evidence.now_utc(),
        "conditions": now,
        "probe_coverage": {"state": cov.state, "summary": cov.summary(), "changes": cov.changes,
                           "failed": cov.failed},
        "probe_record": None if record is None else {
            "path": str(cov.record), "sha256": runtime.file_sha256(cov.record), "id": record["id"],
            "finished": record.get("finished"), "operator": record.get("operator"), "counts": record["counts"],
            "claims": record.get("claims"), "scope": record.get("scope"),
            "exec_refusals_on_host": (record.get("corroboration") or {}).get("exec_refusals_on_host")},
        "probe_records": len(records),
        "audit_log": {"path": str(cfg.audit_log), "sha256": runtime.file_sha256(cfg.audit_log), **audit},
        "conclusion": evidence.conclusion(cov),
        "not_established": list(evidence.NOT_ESTABLISHED),
        "note": "The SHA-256 values show whether these files changed after this report. They do not show "
                "that what the files say is true or complete.",
    }
    if args.json:
        print(json.dumps(report, indent=2))
        return 0 if cov.state == "current" else 1
    _print_evidence(report, cov)
    return 0 if cov.state == "current" else 1


def _print_evidence(report: dict, cov) -> None:
    now = report["conditions"]
    host, podman, box, images = now["host"], now["podman"], now["sandbox"], now["images"]
    print(f"silo evidence: {report['silo']}  ({report['generated']})\n")
    print("conditions now")
    print(f"  host        {host['distribution']}, kernel {host['kernel']}, {host['arch']}")
    print(f"  podman      {podman['version']}, {podman['oci_runtime_version'] or podman['oci_runtime']}, "
          f"{'rootless' if podman['rootless'] else 'NOT rootless'}, {now['lsm']}")
    kernel = f"gVisor ({box['gvisor_platform']})" if box["kernel"] == "gvisor" else "host kernel"
    print(f"  sandbox     {kernel}, seccomp {box['seccomp_action']}, exec lock {'on' if box['exec_lock'] else 'off'}, "
          f"gpu {box['gpu']}")
    for label, role in (("images", "runtime"), ("", "probe")):
        print(f"  {label:<12}{role:<8}{images[role]['ref']}  {images[role]['id'] or '(not present)'}")
    print(f"  config      {now['config']['path'] or 'built-in defaults'}  {now['config']['sha256'] or ''}")
    manifest = now["model_manifest"]
    print(f"  model       " + (f"manifest {manifest['path']}, written {manifest['created']}" if manifest else
                               "no manifest: `silo intake` has not been run"))

    print("\nprobe evidence")
    print(f"  {_claim_mark(cov.state.upper())} {safe_text(cov.summary())}")
    rec = report["probe_record"]
    if rec:
        print(f"  record      {rec['path']}")
        operator = rec["operator"] or {}
        print(f"  run by      {operator.get('user')} on {operator.get('host')}, finished {rec['finished']}")
        print("  counts      " + "  ".join(f"{k}={v}" for k, v in rec["counts"].items()))
        if rec["exec_refusals_on_host"] is not None:
            print(f"  host side   the exec supervisor recorded {rec['exec_refusals_on_host']} refusal(s) "
                  "during the run")
        for claim in rec["claims"] or []:
            print(f"   {_claim_mark(claim['verdict'])} {claim['claim']:<11} {claim['statement']}")
            for item in claim["not_passed"]:
                print(f"   {'':<10} {'':<11} {safe_text(item)}")
    for change in cov.changes:
        print(f"  changed     {safe_text(change)}")

    audit = report["audit_log"]
    print("\noperation (audit log)")
    if not audit["records"]:
        print(f"  no records in {audit['path']}")
    else:
        print(f"  period      {audit['first']} to {audit['last']}, {audit['records']} records")
        for trim in audit["trimmed"]:
            print(f"  {_c('trimmed', '33')}     {_trim_summary(trim)}")
        for row in audit["launches"][-10:]:
            stopped = row["stopped"] or "no stop recorded"
            print(f"  {row['launch']}  {row['started']}  {row['outcome']}, probe evidence {row['probe_coverage']}, "
                  f"{stopped}")
            print(f"    {row['requests']} requests, {row['rejected']} rejected, {row['with_findings']} with findings, "
                  f"{row['withheld']} withheld, {row['fields_removed']} with fields removed, "
                  f"{row['tool_calls']} tool calls, {row['exec_refusals']} exec refusals")
            for item in row["left_running"]:
                print(f"    {_c('still running after stop', '31')}: {safe_text(item)}")
        if len(audit["launches"]) > 10:
            print(f"  ... {len(audit['launches']) - 10} earlier launches in the JSON report (--json)")
        unlinked = audit["unlinked"]
        if unlinked["requests"] or unlinked["exec_refusals"]:
            print(f"  not linked to a launch: {unlinked['requests']} requests, {unlinked['exec_refusals']} exec "
                  "refusal lines (written before launches were recorded, or with no sandbox running)")
        if audit["probe_exec_refusals"]:
            print(f"  probe runs: {audit['probe_exec_refusals']} exec refusals, provoked on purpose")

    print("\nconclusion")
    print(f"  {report['conclusion']}")
    print("  This evidence does not establish:")
    for item in report["not_established"]:
        print(f"   - {item}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="silo",
        description="Run a local model in a sandbox that has no network and no access to your files.")
    p.add_argument("--config", type=Path, help="path to silo.toml")
    p.add_argument("--version", action="version", version=f"silo {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("setup", help="first run: write a config for MODEL.gguf, then check this computer, get the "
                                     "images, record the model's fingerprint and run the escape probes")
    s.add_argument("model", metavar="MODEL.gguf", help="the model file, in a folder that holds model files only")
    s.add_argument("--allow-unknown", action="store_true", help="as for `silo intake`")
    s = sub.add_parser("doctor", help="check host and configuration posture")
    s.add_argument("--sealed", action="store_true",
                   help="also verify that this host itself cannot reach the network (for a dedicated machine "
                        "whose outbound traffic is denied by a firewall); sends probes to public addresses")
    s = sub.add_parser("seccomp", help="show or write the hardened seccomp profile")
    s.add_argument("--out", help="write the profile to this path")
    s = sub.add_parser("nft", help="print the host firewall rule that drops all traffic from the sandbox UID")
    s.add_argument("--sealed", action="store_true",
                   help="print a ruleset that also stops the whole host from sending anything except SSH "
                        "replies, DHCP and IPv6 neighbour discovery")
    s.add_argument("--ssh-port", type=int, metavar="N",
                   help="with --sealed: the port your SSH server listens on (default: the port of the SSH "
                        "session silo is run from, else 22)")
    s = sub.add_parser("intake", help="vet the model directory and record a SHA-256 manifest")
    s.add_argument("--allow-unknown", action="store_true", help="accept files with unlisted extensions")
    s = sub.add_parser("verify", help="check the model directory against its manifest")
    s.add_argument("--full", action="store_true", help="rehash every file")
    s = sub.add_parser("up", help="start the model sandbox and serve the gateway")
    s.add_argument("--detach", action="store_true", help="start the sandbox only (run `silo gateway` separately)")
    s.add_argument("--full-verify", action="store_true", help="rehash every model file before launch")
    s.add_argument("--no-verify", action="store_true", help="skip manifest verification (not recommended)")
    s.add_argument("--accept-probe-failures", action="store_true",
                   help="start even though the newest probe record for these conditions has a failed probe "
                        "(recorded in the audit log)")
    sub.add_parser("gateway", help="serve the gateway for an already running sandbox")
    sub.add_parser("down", help="stop the model sandbox and check that nothing of it is left running")
    sub.add_parser("status", help="show sandbox status")
    s = sub.add_parser("logs", help="show model runtime logs (control characters escaped)")
    s.add_argument("-f", "--follow", action="store_true")
    s = sub.add_parser("pull", help="pull runtime and probe images and print how to pin them")
    s.add_argument("--update", metavar="TAG",
                   help="pull TAG without changing the image `silo up` launches, run the escape probes, "
                        "and print the new image ID")
    s = sub.add_parser("audit", help="show alerts from the audit log (prompts stay hidden unless --content)")
    s.add_argument("--all", action="store_true", help="show every record, not only alerts and refusals")
    s.add_argument("--content", action="store_true",
                   help="include prompts and completions (only present when gateway.log_content is on)")
    sub.add_parser("images", help="show the local runtime and probe images and how to pin them (no network)")
    s = sub.add_parser("evidence", help="show what was tested, under which conditions, and what happened since")
    s.add_argument("--json", action="store_true", help="the same report as JSON, with SHA-256 of each file it cites")
    s = sub.add_parser("probe", help="run the escape-probe suite inside a sandbox and keep the result as a record")
    s.add_argument("--baseline", action="store_true", help="run against a stock container for comparison")
    s.add_argument("--json", action="store_true")
    s.add_argument("-q", "--quiet", action="store_true", help="only show non-PASS results")
    return p


COMMANDS = {
    "setup": cmd_setup, "doctor": cmd_doctor, "seccomp": cmd_seccomp, "nft": cmd_nft, "intake": cmd_intake, "verify": cmd_verify,
    "up": cmd_up, "gateway": cmd_gateway, "down": cmd_down, "status": cmd_status, "logs": cmd_logs,
    "pull": cmd_pull, "images": cmd_images, "probe": cmd_probe, "audit": cmd_audit, "evidence": cmd_evidence,
}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cfg = None if args.command == "setup" else load(args.config)  # setup writes the config the rest read
        return COMMANDS[args.command](cfg, args)
    except runtime.LaunchRefused as exc:  # nothing changes by retrying: a service manager should not
        print(f"silo: {exc}", file=sys.stderr)
        return 3
    except (ConfigError, runtime.LaunchError, hostrules.HostRuleError, HardeningError) as exc:
        print(f"silo: {exc}", file=sys.stderr)
        return 2
    except subprocess.CalledProcessError as exc:
        print(f"silo: command failed ({exc.returncode}): {' '.join(map(str, exc.cmd[:3]))} ...", file=sys.stderr)
        return 2
    except OSError as exc:  # e.g. the gateway port is already in use
        print(f"silo: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
