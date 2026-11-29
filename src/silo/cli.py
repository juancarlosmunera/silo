"""silo command line."""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
from pathlib import Path

from silo import __version__, doctor, gateway, hostrules, intake, runtime, seccomp
from silo.config import Config, ConfigError, default_config_path, load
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
    for check in checks:
        mark = {"ok": "✓", "warn": "!", "bad": "✗"}[check.level]
        print(f" {_c(mark, STATUS_COLORS[check.level])} {check.name:<38} {check.detail}")
        if check.fix:
            print(f"   {'':<38} {_c('→ ' + check.fix, '90')}")
        worst = max(worst, {"ok": 0, "warn": 1, "bad": 2}[check.level])
    return 1 if worst == 2 else 0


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
    root, _ = cfg.require_model()
    if not root.is_dir():
        raise ConfigError(f"model.dir does not exist: {root}")
    verdicts = intake.scan(root, allow_unknown=args.allow_unknown)
    rejected = [v for v in verdicts if not v.ok]
    for v in verdicts:
        mark = _c("✓", "32") if v.ok else _c("✗", "31")
        print(f" {mark} {safe_text(v.path):<60} {v.kind:<12} {v.reason}")
        if v.chat_template_sha256:
            print(f"   chat template sha256 {v.chat_template_sha256}")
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
    _note(f"silo[{cfg.name}] starting {cfg.container_name} from {cfg.runtime.image}")
    runtime.up(cfg, verify=not args.no_verify, full_verify=args.full_verify)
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
    print(f"{cfg.container_name}: {'stopped' if runtime.down(cfg) else 'not running'}")
    return 0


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
    elif entry.get("error"):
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
    if entry.get("event") == "audit_trimmed":
        parts.append(f"dropped_bytes {entry.get('dropped_bytes')}")
    if content:
        if "request" in entry:
            parts.append("request " + json.dumps(entry["request"], separators=(",", ":")))
        if "response_text" in entry:
            parts.append("response " + str(entry["response_text"]))
    return safe_text("  ".join(parts))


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
    rc, results = runtime.probe(cfg, baseline=args.baseline)
    if args.json:
        print(json.dumps(results, indent=2))
        return rc
    title = "baseline (stock rootless podman)" if args.baseline else f"silo sandbox ({cfg.container_name})"
    print(f"escape probes — {title}\n")
    for r in results:
        status = r["status"] if r["status"] in STATUS_COLORS else "WARN"
        if args.quiet and status in ("PASS", "INFO"):
            continue
        print(f" {_c(f'{status:<4}', STATUS_COLORS[status])} {safe_text(r['probe']):<30} {safe_text(r['detail'])}")
    counts = {s: sum(r["status"] == s for r in results) for s in ("PASS", "FAIL", "WARN", "SKIP")}
    print("\n" + "  ".join(f"{k}={v}" for k, v in counts.items()))
    return rc


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="silo", description="Defense-in-depth containment for local LLMs.")
    p.add_argument("--config", type=Path, help="path to silo.toml")
    p.add_argument("--version", action="version", version=f"silo {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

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
    sub.add_parser("gateway", help="serve the gateway for an already running sandbox")
    sub.add_parser("down", help="stop the model sandbox")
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
    s = sub.add_parser("probe", help="run the escape-probe suite inside a sandbox")
    s.add_argument("--baseline", action="store_true", help="run against a stock container for comparison")
    s.add_argument("--json", action="store_true")
    s.add_argument("-q", "--quiet", action="store_true", help="only show non-PASS results")
    return p


COMMANDS = {
    "doctor": cmd_doctor, "seccomp": cmd_seccomp, "nft": cmd_nft, "intake": cmd_intake, "verify": cmd_verify,
    "up": cmd_up, "gateway": cmd_gateway, "down": cmd_down, "status": cmd_status, "logs": cmd_logs,
    "pull": cmd_pull, "images": cmd_images, "probe": cmd_probe, "audit": cmd_audit,
}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cfg = load(args.config)
        return COMMANDS[args.command](cfg, args)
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
