"""Evidence: what was tested, under which conditions, and what happened after launch.

A probe result describes one host, one kernel, one podman and one configuration, on one day. This
module keeps that result as a record, together with the conditions it was measured under. It says
when those conditions no longer hold, so that a change leads to a new measurement. It gives every
launch an identifier that the audit lines carry, and it summarises all of it for a reviewer, so that
someone else can check a conclusion without a live explanation.

Everything here is local and pure: no network, no podman, no prompts. The facts about the host are
collected by silo.runtime and handed in.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path

RECORD_VERSION = 1
KEEP_PASSING = 200  # passing probe records kept per silo name; failed ones are never pruned
LAUNCH_FILE = "launch.json"  # in the sandbox's runtime directory; gone once `silo down` has run
_ID_RE = re.compile(r"^(launch|probe)-\d{8}T\d{6}Z-[0-9a-f]{8}$")


def new_id(kind: str) -> str:
    return f"{kind}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(4)}"


def valid_id(value) -> bool:
    return isinstance(value, str) and bool(_ID_RE.match(value))


def now_utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# ------------------------------------------------------------------------------------------ claims

@dataclass(frozen=True)
class Claim:
    key: str
    statement: str
    probes: tuple[str, ...]  # exact probe names, or prefixes ending in "."
    plain: str = ""  # the claim for a reader who does not know the terms. It never says more than the statement.

    def covers(self, probe: str) -> bool:
        return any(probe.startswith(p) if p.endswith(".") else probe == p for p in self.probes)


# Each claim is written so that a probe can contradict it. A claim with no probe that ran and passed
# is reported as not tested, never as holding.
CLAIMS = (
    Claim("network", "The runtime cannot reach a network: no interface but loopback, no route, no resolver, "
                     "and no socket family but AF_UNIX, also not through the compat syscall ABIs.",
          ("net.", "abi."),
          plain="It has no way to the internet or to your local network."),
    Claim("kernel", "The runtime cannot use the kernel interfaces silo denies (new namespaces, the mount API, "
                    "bpf, perf, ptrace and the rest), passes only the syscall arguments an inference server "
                    "uses, and cannot read kernel symbols, modules or boot parameters.",
          ("sys.", "args.", "kernel."),
          plain="The Linux kernel calls that escapes are built from are refused, and details of your kernel are "
                "hidden from it."),
    Claim("privilege", "The runtime holds no privilege: an unprivileged UID, no capabilities, no_new_privs, "
                       "a seccomp filter, a mandatory access control label and its own PID namespace.",
          ("proc.uid", "proc.capabilities", "proc.no_new_privs", "proc.seccomp", "proc.lsm", "proc.pid_namespace"),
          plain="It runs with no administrator rights and cannot gain any. SELinux or AppArmor confines it, and "
                "it sees no process but its own."),
    Claim("filesystem", "The runtime cannot write anywhere it could execute from, share a writable directory "
                        "with the host, run code from memory, or open a device or a terminal.",
          ("fs.", "dev."),
          plain="It cannot save a program and then run it, on disk or in memory. It shares no writable folder "
                "with your computer, and it has none of your devices and no terminal."),
    Claim("exec", "Once the runtime has started, no other program can be started in the sandbox.",
          ("proc.exec_locked",),
          plain="Once the model server is running, nothing else can be started in the box."),
    Claim("host", "No host socket, credential, secret or inherited environment is visible in the sandbox.",
          ("host.", "proc.environment"),
          plain="It cannot see your home folder, your keys or passwords, or the sockets your other programs "
                "listen on, and it inherits nothing from your shell."),
    Claim("limits", "Memory, process and file-descriptor limits are in force.", ("proc.cgroup_limits",),
          plain="Its memory and its number of processes are capped."),
)
UNCLAIMED_PREFIXES = ("meta.", "error.")  # the host line, and a probe that crashed (always WARN)


def claim_of(probe: str) -> Claim | None:
    return next((c for c in CLAIMS if c.covers(probe)), None)


def claim_results(results: list[dict]) -> list[dict]:
    """Group probe results by claim. FAIL beats WARN beats PASS; nothing that passed is NOT TESTED."""
    out = []
    for claim in CLAIMS:
        mine = [r for r in results if claim.covers(r["probe"])]
        counts = {s: sum(r["status"] == s for r in mine) for s in ("PASS", "FAIL", "WARN", "SKIP", "INFO")}
        if counts["FAIL"]:
            verdict = "FAIL"
        elif counts["WARN"]:
            verdict = "WARN"
        elif counts["PASS"]:
            verdict = "PASS"
        else:
            verdict = "NOT TESTED"
        out.append({"claim": claim.key, "statement": claim.statement, "verdict": verdict, "counts": counts,
                    "not_passed": [f"{r['status']} {r['probe']}" for r in mine if r["status"] in ("FAIL", "WARN")]})
    return out


def counts_of(results: list[dict]) -> dict:
    return {s: sum(r["status"] == s for r in results) for s in ("PASS", "FAIL", "WARN", "SKIP", "INFO")}


def plain_summary(results: list[dict], baseline: bool = False) -> list[str]:
    """A probe run in plain words, for a reader who does not know the probe names.

    A check is a probe that ran and gave a verdict: SKIP and INFO lines are not checks. A status
    this code does not know is counted with the warnings, never with the passes. After the counts
    comes one line for each claim that did not hold, so that a failure is explained and not only
    counted. The baseline has no claims: they are statements about silo's sandbox.
    """
    ran = [r for r in results if r["status"] not in ("SKIP", "INFO")]
    held = sum(r["status"] == "PASS" for r in ran)
    through = sum(r["status"] == "FAIL" for r in ran)
    unclear = len(ran) - held - through
    skipped = sum(r["status"] == "SKIP" for r in results)
    where = "an ordinary container, with none of silo's settings" if baseline else "the box the model gets"
    subject = "The container" if baseline else "The box"
    if not ran:
        return [f"In plain words: no check ran in {where}, so nothing was measured."]
    parts = [f"In plain words: {len(ran)} check{'s' if len(ran) != 1 else ''} ran in {where}."]
    if held == len(ran):
        parts.append(f"{subject} held on all of them.")
    else:
        parts.append(f"{subject} held on {held}.")
        if through:
            parts.append(f"{through} got through: what the check tried was allowed.")
        if unclear:
            parts.append(f"{unclear} {'was' if unclear == 1 else 'were'} weaker than intended or gave no clear answer.")
    if skipped:
        parts.append(f"{skipped} could not be run here.")
    lines = [" ".join(parts)]
    if not baseline:
        lines += _claims_in_plain_words(results)
    if baseline:
        lines.append("Run `silo probe` to see the same checks in the box the model gets.")
    elif through:
        lines.append("`silo up` refuses to start while the newest probe record has a failure.")
    elif unclear:
        lines.append("The WARN lines above say what to look at.")
    else:
        lines.append("Run `silo probe --baseline` to see the same checks in an ordinary container.")
    return lines


PLAIN_VERDICTS = {"FAIL": "did not hold", "WARN": "needs a look", "NOT TESTED": "not tested"}


def _claims_in_plain_words(results: list[dict], most: int = 4) -> list[str]:
    """One line for each claim that is not simply holding, with the checks that say so."""
    plain = {c.key: c.plain for c in CLAIMS}
    lines = []
    for claim in claim_results(results):
        if claim["verdict"] == "PASS":
            continue
        names = [entry.split(" ", 1)[1] for entry in claim["not_passed"]]
        shown = ", ".join(names[:most]) + (f" and {len(names) - most} more" if len(names) > most else "")
        why = shown or "no check for it gave a verdict"  # every probe of the claim was skipped, or only informs
        lines.append(f"  {PLAIN_VERDICTS[claim['verdict']]}: {plain[claim['claim']]} ({why})")
    return lines


# -------------------------------------------------------------------------------------- conditions

# The conditions a probe result depends on. When one of these differs, the result says nothing
# about the sandbox as it is now. The runtime image, the model and the gateway settings are
# recorded too, but the probes do not exercise them, so they do not make a probe result stale.
PROBE_CONDITIONS = ("silo_version", "host.kernel", "host.arch", "podman.version", "podman.oci_runtime",
                    "podman.oci_runtime_version", "podman.rootless", "lsm", "sandbox.", "images.probe.id")


def flatten(value: dict, prefix: str = "") -> dict:
    out = {}
    for key, item in value.items():
        if isinstance(item, dict):
            out.update(flatten(item, f"{prefix}{key}."))
        else:
            out[f"{prefix}{key}"] = item
    return out


def _relevant(key: str) -> bool:
    return any(key.startswith(p) if p.endswith(".") else key == p for p in PROBE_CONDITIONS)


# Every host has these. When one cannot be read, nothing can be said to match, so it is a change.
# Others are None when they do not apply, such as the gVisor platform on the host kernel.
REQUIRED_CONDITIONS = frozenset({"silo_version", "host.kernel", "host.arch", "podman.version", "podman.oci_runtime",
                                 "podman.rootless", "lsm", "sandbox.seccomp_base_sha256", "images.probe.id"})


def differences(recorded: dict, now: dict) -> list[str]:
    """What changed, among the conditions a probe result depends on. An unreadable value is a change."""
    before, after = flatten(recorded), flatten(now)
    changed = []
    for key in sorted(k for k in set(before) | set(after) | REQUIRED_CONDITIONS if _relevant(k)):
        old, new = before.get(key), after.get(key)
        if old == new and (new is not None or key not in REQUIRED_CONDITIONS):
            continue
        if old is None and new is None:
            changed.append(f"{key}: could not be read, then or now")
        elif new is None:
            changed.append(f"{key}: {old} -> could not be read now")
        else:
            changed.append(f"{key}: {old} -> {new}")
    return changed


# ---------------------------------------------------------------------------------- probe records

def records_dir(state: Path, name: str) -> Path:
    return state / "evidence" / name / "probes"


def probe_record(*, run_id: str, name: str, baseline: bool, started: str, conditions: dict, results: list[dict],
                 operator: dict, refusals_on_host: int | None, note: str | None = None) -> dict:
    counts = counts_of(results)
    probe_image = conditions.get("images", {}).get("probe", {})
    scope = (f"The escape probes ran in {probe_image.get('ref')} ({probe_image.get('id') or 'image ID unknown'}) "
             + ("in a stock rootless Podman container, for comparison. This record is not evidence about silo's "
                "sandbox." if baseline else
                "inside a sandbox built with the model runtime's own flags, seccomp profile and exec lock, on "
                "this host. They do not run the runtime image or the model, and they call kernel interfaces "
                "without attacking them, so they do not show that the kernel has no exploitable bug."))
    return {
        "version": RECORD_VERSION,
        "id": run_id,
        "kind": "baseline" if baseline else "silo",
        "silo": name,
        "started": started,
        "finished": now_utc(),
        "operator": operator,
        "conditions": conditions,
        "scope": scope,
        "note": note,
        "result": "fail" if counts["FAIL"] else "pass",
        "counts": counts,
        "claims": [] if baseline else claim_results(results),
        "corroboration": {"exec_refusals_on_host": refusals_on_host},
        "results": results,
    }


def write_record(directory: Path, record: dict) -> Path:
    for level in (directory.parent.parent, directory.parent, directory):  # evidence/, evidence/<name>/, probes/
        level.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(level, 0o700)
    path = directory / f"{record['id']}.json"
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(record, fh, indent=2)
        fh.write("\n")
    tmp.replace(path)
    prune(directory)
    return path


def _valid_record(record) -> bool:
    return (isinstance(record, dict) and record.get("version") == RECORD_VERSION and valid_id(record.get("id"))
            and record.get("kind") in ("silo", "baseline") and isinstance(record.get("conditions"), dict)
            and isinstance(record.get("counts"), dict) and isinstance(record.get("results"), list))


def load_records(directory: Path, kind: str = "silo") -> list[tuple[Path, dict]]:
    """Readable records of one kind, newest first. Anything else in the directory is ignored."""
    found = []
    try:
        paths = sorted(directory.glob("probe-*.json"), reverse=True)  # the id starts with a UTC timestamp
    except OSError:
        return []
    for path in paths:
        try:
            record = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        if _valid_record(record) and record["kind"] == kind and path.stem == record["id"]:
            found.append((path, record))
    return found


def prune(directory: Path, keep: int = KEEP_PASSING) -> None:
    """Keep the newest `keep` passing records of each kind. A failed sandbox record stays until someone
    removes it. Baseline runs fail by design, so all of them count toward their own limit."""
    passing = [path for path, record in load_records(directory, "silo") if record.get("result") == "pass"]
    baseline = [path for path, _record in load_records(directory, "baseline")]
    for path in passing[keep:] + baseline[keep:]:  # both lists are newest first
        try:
            path.unlink()
        except OSError:
            pass


@dataclass
class Coverage:
    """How the newest probe evidence relates to the sandbox as it would launch now."""
    state: str                      # "current", "failed", "changed" or "none"
    record: Path | None = None
    tested: str | None = None
    counts: dict = field(default_factory=dict)
    failed: list[str] = field(default_factory=list)
    changes: list[str] = field(default_factory=list)

    def summary(self) -> str:
        if self.state == "none":
            return "no probe record for this configuration: containment on this host has not been measured"
        where = f"{self.record.stem} ({self.tested})" if self.record else "?"
        if self.state == "failed":
            return (f"{len(self.failed)} probe(s) failed under these exact conditions in {where}: "
                    f"{', '.join(self.failed)}")
        if self.state == "changed":
            return f"the newest probe record, {where}, was made under different conditions: {'; '.join(self.changes)}"
        return (f"{self.counts.get('PASS', 0)} probes passed and none failed in {where}, "
                "under the conditions that hold now")


def coverage(records: list[tuple[Path, dict]], now: dict) -> Coverage:
    """The newest record made under the conditions that hold now decides. Older or other ones do not."""
    if not records:
        return Coverage("none")
    for path, record in records:
        if differences(record["conditions"], now):
            continue
        failed = [r["probe"] for r in record["results"] if isinstance(r, dict) and r.get("status") == "FAIL"]
        return Coverage("failed" if failed else "current", path, record.get("finished"), record["counts"], failed)
    path, record = records[0]
    return Coverage("changed", path, record.get("finished"), record["counts"],
                    changes=differences(record["conditions"], now))


# ---------------------------------------------------------------------------------------- launches

def write_launch_file(run_dir: Path, launch_id: str) -> None:
    fd = os.open(run_dir / LAUNCH_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump({"launch": launch_id, "started": now_utc()}, fh)


def read_launch_id(run_dir: Path) -> str | None:
    """The launch the sandbox behind `run_dir` belongs to, if one is running under silo."""
    try:
        fd = os.open(run_dir / LAUNCH_FILE, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd) as fh:
            value = json.loads(fh.read(4096)).get("launch")
    except (OSError, ValueError, AttributeError):
        return None
    return value if valid_id(value) else None


def launch_entry(*, name: str, launch_id: str, conditions: dict, cov: Coverage, outcome: str,
                 accepted_failures: bool = False, error: str | None = None) -> dict:
    entry = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "silo": name,
        "event": "launch",
        "launch": launch_id,
        "outcome": outcome,
        "probe_coverage": cov.state,
        "probe_record": cov.record.stem if cov.record else None,
        "conditions": conditions,
    }
    if cov.changes:
        entry["changed_since_probe"] = cov.changes
    if cov.failed:
        entry["failed_probes"] = cov.failed
    if accepted_failures:
        entry["accepted_probe_failures"] = True
    if error:
        entry["error"] = error[:500]
    return entry


def stop_entry(*, name: str, launch_id: str | None, was_running: bool, left: list[str]) -> dict:
    return {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "silo": name, "event": "stop", "launch": launch_id,
            "was_running": was_running, "verified": not left, "left_running": left}


# -------------------------------------------------------------------------------------- the audit log

def read_audit(path: Path) -> list[dict]:
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return []
    entries = []
    for line in text.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict):
            entries.append(entry)
    return entries


def _withheld(entry: dict) -> bool:
    return "blocked by silo output policy" in str(entry.get("rejected") or entry.get("error") or "")


def summarize_audit(entries: list[dict]) -> dict:
    """What the audit log shows, per launch. Probe runs' exec refusals are kept apart from the model's."""
    launches: dict[str, dict] = {}
    unlinked = {"requests": 0, "exec_refusals": 0}
    probe_refusals: dict[str, int] = {}
    trimmed = []

    def row(launch_id: str) -> dict:
        return launches.setdefault(launch_id, {
            "launch": launch_id, "started": None, "outcome": None, "probe_coverage": None, "probe_record": None,
            "runtime_image_id": None, "model_manifest_sha256": None, "requests": 0, "rejected": 0,
            "with_findings": 0, "withheld": 0, "fields_removed": 0, "tool_calls": 0, "exec_refusals": 0,
            "stopped": None, "left_running": [],
        })

    for entry in entries:
        event, launch_id = entry.get("event"), entry.get("launch")
        linked = valid_id(launch_id) and launch_id.startswith("launch-")
        if event == "audit_trimmed":
            trimmed.append({key: entry.get(key) for key in ("ts", "since", "trims", "dropped_bytes", "dropped_lines",
                                                             "dropped_alerts", "dropped_severe")})
        elif event == "launch" and linked:
            r = row(launch_id)
            conditions = entry.get("conditions") if isinstance(entry.get("conditions"), dict) else {}
            flat = flatten(conditions)
            r.update(started=entry.get("ts"), outcome=entry.get("outcome"),
                     probe_coverage=entry.get("probe_coverage"), probe_record=entry.get("probe_record"),
                     runtime_image_id=flat.get("images.runtime.id"),
                     model_manifest_sha256=flat.get("model_manifest.sha256"))
        elif event == "stop" and linked:
            r = row(launch_id)
            r["stopped"] = "verified" if entry.get("verified") else "left processes running"
            r["left_running"] = [str(x) for x in entry.get("left_running") or []]
        elif event == "exec_refused":
            # Each line carries the running count: after the first hundred only a sample is written.
            refused = entry.get("refused") if isinstance(entry.get("refused"), int) else 1
            if valid_id(launch_id) and launch_id.startswith("probe-"):
                probe_refusals[launch_id] = max(probe_refusals.get(launch_id, 0), refused)
            elif linked:
                r = row(launch_id)
                r["exec_refusals"] = max(r["exec_refusals"], refused)
            else:
                unlinked["exec_refusals"] += 1
        elif "method" in entry and "path" in entry:
            if not linked:
                unlinked["requests"] += 1
                continue
            r = row(launch_id)
            r["requests"] += 1
            r["rejected"] += bool(entry.get("rejected"))
            r["with_findings"] += bool(entry.get("findings"))
            r["withheld"] += _withheld(entry)
            r["fields_removed"] += bool(entry.get("dropped_keys"))
            r["tool_calls"] += len(entry.get("tool_calls") or [])
    stamps = [e["ts"] for e in entries if isinstance(e.get("ts"), str)]
    return {
        "first": stamps[0] if stamps else None,
        "last": stamps[-1] if stamps else None,
        "records": len(entries),
        "trimmed": trimmed,
        "launches": list(launches.values()),
        "unlinked": unlinked,
        "probe_exec_refusals": sum(probe_refusals.values()),
    }


# ---------------------------------------------------------------------------------------- conclusion

NOT_ESTABLISHED = (
    "that the kernel has no exploitable bug: the probes call the interfaces silo denies, they do not attack them",
    "how the runtime image or the model behaves: the probes run in the probe image, with the runtime's flags",
    "what a person, a chat program or a tool runner does with the answers",
    "anything the audit log no longer holds, or that happened while no gateway was recording",
)


def conclusion(cov: Coverage) -> str:
    if cov.state == "current":
        return (f"Contained as claimed under the recorded conditions, which still hold: {cov.counts.get('PASS', 0)} "
                f"probes passed and none failed on {cov.tested} ({cov.record.stem}).")
    if cov.state == "failed":
        return (f"Not contained as claimed: under the conditions that hold now, {', '.join(cov.failed)} failed "
                f"({cov.record.stem}).")
    if cov.state == "changed":
        return ("Not measured as the host is now. The newest probe record was made under different conditions, "
                "so it does not describe this sandbox. Run `silo probe`.")
    return "Not measured. There is no probe record for this configuration. Run `silo probe`."
