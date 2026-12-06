import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from silo import cli, doctor, evidence, runtime
from silo.config import Config

PROBES = Path(__file__).resolve().parent.parent / "src" / "silo" / "probes" / "escape_probes.py"


def conditions(**changes):
    base = {
        "silo_version": "0.1.0",
        "host": {"kernel": "7.3.5", "arch": "x86_64", "distribution": "fedora 43"},
        "podman": {"version": "5.8.9", "oci_runtime": "crun", "oci_runtime_version": "crun version 1.28",
                   "rootless": True},
        "lsm": "selinux enforcing",
        "sandbox": {"kernel": "host", "gvisor_platform": None, "runsc_sha256": None, "seccomp_action": "kill",
                    "seccomp_base": "/usr/share/containers/seccomp.json", "seccomp_base_sha256": "sha256:aa",
                    "exec_lock": True, "gpu": "none"},
        "images": {"runtime": {"ref": "llama:server", "id": "sha256:11"},
                   "probe": {"ref": "python:3.13-slim", "id": "sha256:22"}},
        "config": {"path": "/home/u/.config/silo/silo.toml", "sha256": "sha256:33"},
        "model_manifest": None,
        "gateway": {"scanner": "enforce", "tools": "refused", "listen": "127.0.0.1:8088", "api_key": True},
    }
    for dotted, value in changes.items():
        *parents, leaf = dotted.split("__")
        target = base
        for key in parents:
            target = target[key]
        target[leaf] = value
    return base


def result(probe, status="PASS", detail="contained"):
    return {"probe": probe, "status": status, "detail": detail}


def record(results, cond=None, run_id=None, baseline=False):
    return evidence.probe_record(run_id=run_id or evidence.new_id("probe"), name="t", baseline=baseline,
                                 started="2026-11-29T10:00:00Z", conditions=cond or conditions(),
                                 results=results, operator={"user": "u", "host": "h"}, refusals_on_host=1)


class ClaimTests(unittest.TestCase):
    def test_every_probe_in_the_suite_belongs_to_a_claim(self):
        source = PROBES.read_text()
        names = set(re.findall(r'(?:record|judge_syscall)\(f?"([a-z_]+\.[A-Za-z0-9_.]*)', source))
        self.assertGreater(len(names), 30)
        for name in sorted(names):
            if name.startswith(evidence.UNCLAIMED_PREFIXES):
                continue
            with self.subTest(probe=name):
                self.assertIsNotNone(evidence.claim_of(name), f"{name} tests no claim")

    def test_a_failure_outweighs_any_number_of_passes(self):
        claims = {c["claim"]: c for c in evidence.claim_results([
            result("net.dns"), result("net.tcp_egress"), result("net.socket.AF_INET", "FAIL", "reached the kernel"),
            result("proc.exec_locked", "WARN", "lock off"), result("proc.cgroup_limits", "SKIP"),
        ])}
        self.assertEqual(claims["network"]["verdict"], "FAIL")
        self.assertEqual(claims["network"]["not_passed"], ["FAIL net.socket.AF_INET"])
        self.assertEqual(claims["exec"]["verdict"], "WARN")
        self.assertEqual(claims["limits"]["verdict"], "NOT TESTED")  # skipped is not passed
        self.assertEqual(claims["host"]["verdict"], "NOT TESTED")    # nothing ran

    def test_exact_names_do_not_match_as_prefixes(self):
        self.assertIsNone(evidence.claim_of("proc.uidx"))
        self.assertEqual(evidence.claim_of("proc.uid").key, "privilege")
        self.assertIsNone(evidence.claim_of("meta.host"))


class ConditionTests(unittest.TestCase):
    def test_same_conditions_have_no_differences(self):
        self.assertEqual(evidence.differences(conditions(), conditions()), [])

    def test_what_the_probes_depend_on_is_a_change(self):
        changed = evidence.differences(conditions(), conditions(host__kernel="7.3.6", sandbox__seccomp_action="errno",
                                                                images__probe__id="sha256:99"))
        self.assertEqual(changed, ["host.kernel: 7.3.5 -> 7.3.6", "images.probe.id: sha256:22 -> sha256:99",
                                   "sandbox.seccomp_action: kill -> errno"])

    def test_what_the_probes_do_not_exercise_is_not(self):
        # The probes never run the runtime image, the model or the gateway.
        now = conditions(images__runtime__id="sha256:98", gateway__scanner="monitor",
                         config__sha256="sha256:44", model_manifest={"sha256": "sha256:55"})
        self.assertEqual(evidence.differences(conditions(), now), [])

    def test_a_value_that_cannot_be_read_is_a_change(self):
        self.assertEqual(evidence.differences(conditions(), conditions(podman__version=None)),
                         ["podman.version: 5.8.9 -> could not be read now"])
        self.assertEqual(evidence.differences(conditions(lsm=None), conditions(lsm=None)),
                         ["lsm: could not be read, then or now"])


class RecordTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name) / "evidence" / "t" / "probes"

    def test_a_record_is_private_and_says_what_it_does_not_show(self):
        path = evidence.write_record(self.dir, record([result("net.dns")]))
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")
        self.assertEqual(oct(os.stat(self.dir).st_mode & 0o777), "0o700")
        saved = json.loads(path.read_text())
        self.assertEqual(saved["result"], "pass")
        self.assertIn("do not show that the kernel has no exploitable bug", saved["scope"])
        self.assertEqual(saved["operator"], {"user": "u", "host": "h"})

    def test_a_baseline_record_is_never_evidence_about_the_sandbox(self):
        evidence.write_record(self.dir, record([result("net.dns", "FAIL")], baseline=True))
        self.assertEqual(evidence.load_records(self.dir), [])
        self.assertEqual(evidence.coverage(evidence.load_records(self.dir), conditions()).state, "none")

    def test_junk_in_the_directory_is_ignored(self):
        good = evidence.write_record(self.dir, record([result("net.dns")]))
        (self.dir / "probe-20990101T000000Z-00000000.json").write_text("{not json")
        (self.dir / "probe-20990101T000001Z-00000000.json").write_text(json.dumps({"version": 1}))
        renamed = record([result("net.dns")])
        (self.dir / "probe-20990101T000002Z-00000000.json").write_text(json.dumps(renamed))  # id != file name
        self.assertEqual([p for p, _ in evidence.load_records(self.dir)], [good])

    def test_pruning_keeps_every_failed_record(self):
        paths = []
        for i in range(6):
            status = "FAIL" if i in (0, 3) else "PASS"
            run_id = f"probe-2026112{i}T100000Z-0000000{i}"
            paths.append(evidence.write_record(self.dir, record([result("net.dns", status)], run_id=run_id)))
        evidence.prune(self.dir, keep=2)
        kept = sorted(p.name for p in self.dir.glob("*.json"))
        self.assertEqual(kept, sorted([paths[0].name, paths[3].name, paths[4].name, paths[5].name]))

    def test_baseline_runs_are_pruned_although_they_fail(self):
        for i in range(4):
            evidence.write_record(self.dir, record([result("net.dns", "FAIL")], baseline=True,
                                                   run_id=f"probe-2026112{i}T100000Z-0000000{i}"))
        evidence.prune(self.dir, keep=2)
        self.assertEqual(sorted(p.name for p in self.dir.glob("*.json")),
                         ["probe-20261122T100000Z-00000002.json", "probe-20261123T100000Z-00000003.json"])


class CoverageTests(unittest.TestCase):
    def records(self, *items):
        return [(Path(f"/x/{r['id']}.json"), r) for r in items]

    def test_no_record(self):
        self.assertEqual(evidence.coverage([], conditions()).state, "none")

    def test_a_passing_record_under_the_same_conditions_is_current(self):
        cov = evidence.coverage(self.records(record([result("net.dns")])), conditions())
        self.assertEqual(cov.state, "current")
        self.assertIn("1 probes passed", cov.summary())

    def test_a_failure_under_the_same_conditions(self):
        cov = evidence.coverage(self.records(record([result("net.dns"), result("proc.lsm", "FAIL")])), conditions())
        self.assertEqual((cov.state, cov.failed), ("failed", ["proc.lsm"]))
        self.assertIn("Not contained as claimed", evidence.conclusion(cov))

    def test_a_record_from_other_conditions_says_nothing_about_these(self):
        newest = record([result("net.dns")], cond=conditions(host__kernel="7.3.4"))
        cov = evidence.coverage(self.records(newest), conditions())
        self.assertEqual(cov.state, "changed")
        self.assertEqual(cov.changes, ["host.kernel: 7.3.4 -> 7.3.5"])
        self.assertIn("Not measured as the host is now", evidence.conclusion(cov))

    def test_the_newest_record_for_these_conditions_decides(self):
        other = record([result("net.dns", "FAIL")], cond=conditions(host__kernel="7.3.4"),
                       run_id="probe-20261129T120000Z-00000002")
        matching = record([result("net.dns")], run_id="probe-20261128T120000Z-00000001")
        self.assertEqual(evidence.coverage(self.records(other, matching), conditions()).state, "current")


class LaunchFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_round_trip(self):
        launch = evidence.new_id("launch")
        evidence.write_launch_file(self.dir, launch)
        self.assertEqual(evidence.read_launch_id(self.dir), launch)
        self.assertEqual(oct(os.stat(self.dir / evidence.LAUNCH_FILE).st_mode & 0o777), "0o600")

    def test_a_missing_symlinked_or_malformed_file_is_no_launch(self):
        self.assertIsNone(evidence.read_launch_id(self.dir))
        target = self.dir / "elsewhere.json"
        target.write_text(json.dumps({"launch": evidence.new_id("launch")}))
        os.symlink(target, self.dir / evidence.LAUNCH_FILE)
        self.assertIsNone(evidence.read_launch_id(self.dir))
        os.unlink(self.dir / evidence.LAUNCH_FILE)
        for value in ({"launch": "launch-x\nfake"}, {"launch": 3}, ["launch"]):
            (self.dir / evidence.LAUNCH_FILE).write_text(json.dumps(value))
            self.assertIsNone(evidence.read_launch_id(self.dir))


class AuditSummaryTests(unittest.TestCase):
    def test_lines_are_counted_under_the_launch_they_belong_to(self):
        a, b = "launch-20261129T100000Z-0000000a", "launch-20261129T110000Z-0000000b"
        probe = "probe-20261129T090000Z-0000000c"
        cond = conditions()
        entries = [
            {"ts": "t0", "event": "exec_refused", "launch": probe, "refused": 1},
            {"ts": "t1", "event": "exec_refused", "launch": probe, "refused": 3},
            {"ts": "t2", "event": "launch", "launch": a, "outcome": "healthy", "probe_coverage": "current",
             "probe_record": probe, "conditions": cond},
            {"ts": "t3", "method": "POST", "path": "/v1/chat/completions", "launch": a, "status": 200},
            {"ts": "t4", "method": "POST", "path": "/v1/chat/completions", "launch": a, "status": 502,
             "rejected": "completion blocked by silo output policy", "findings": [{"rule": "pipe_to_shell"}]},
            {"ts": "t5", "event": "exec_refused", "launch": a, "refused": 1},
            {"ts": "t6", "event": "exec_refused", "launch": a, "refused": 10000},  # a sampled line: the running count
            {"ts": "t7", "event": "stop", "launch": a, "verified": True, "left_running": []},
            {"ts": "t8", "event": "audit_trimmed", "dropped_bytes": 100},
            {"ts": "t9", "event": "launch", "launch": b, "outcome": "failed", "probe_coverage": "changed",
             "conditions": cond},
            {"ts": "t10", "event": "stop", "launch": b, "verified": False, "left_running": ["connector (pid 5)"]},
            {"ts": "t11", "method": "GET", "path": "/health", "status": 503},
            {"ts": "t12", "event": "exec_refused", "refused": 1},
        ]
        summary = evidence.summarize_audit(entries)
        first, second = summary["launches"]
        self.assertEqual((first["launch"], first["requests"], first["rejected"], first["withheld"],
                          first["with_findings"], first["exec_refusals"], first["stopped"]),
                         (a, 2, 1, 1, 1, 10000, "verified"))
        self.assertEqual(first["runtime_image_id"], "sha256:11")
        self.assertEqual((second["outcome"], second["stopped"], second["left_running"]),
                         ("failed", "left processes running", ["connector (pid 5)"]))
        self.assertEqual(summary["probe_exec_refusals"], 3)  # never counted against the model
        self.assertEqual(summary["unlinked"], {"requests": 1, "exec_refusals": 1})
        self.assertEqual(summary["trimmed"], [{"ts": "t8", "since": None, "trims": None, "dropped_bytes": 100,
                                               "dropped_lines": None, "dropped_alerts": None, "dropped_severe": None}])
        self.assertEqual((summary["first"], summary["last"], summary["records"]), ("t0", "t12", len(entries)))

    def test_a_forged_launch_id_is_not_a_launch(self):
        summary = evidence.summarize_audit([{"ts": "t", "method": "GET", "path": "/health", "launch": "../x"}])
        self.assertEqual(summary["launches"], [])
        self.assertEqual(summary["unlinked"]["requests"], 1)


class ExecCorroborationTests(unittest.TestCase):
    def test_the_host_side_record_confirms_the_sandbox_report(self):
        results = [result("proc.exec_locked", detail="execve of /bin/true: refused (EPERM)")]
        runtime.corroborate_exec_lock(results, 2)
        self.assertEqual(results[0]["status"], "PASS")
        self.assertIn("recorded 2 refusal(s)", results[0]["detail"])

    def test_a_pass_the_host_has_no_record_of_is_not_confirmed(self):
        results = [result("proc.exec_locked"), result("net.dns")]
        runtime.corroborate_exec_lock(results, 0)
        self.assertEqual([r["status"] for r in results], ["WARN", "PASS"])
        self.assertIn("does not confirm", results[0]["detail"])

    def test_other_outcomes_are_left_alone(self):
        results = [result("proc.exec_locked", "FAIL", "it ran")]
        runtime.corroborate_exec_lock(results, 0)
        self.assertEqual(results[0], result("proc.exec_locked", "FAIL", "it ran"))


class LaunchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patcher = mock.patch.dict(os.environ, {"XDG_STATE_HOME": f"{self.tmp.name}/state",
                                               "XDG_RUNTIME_DIR": f"{self.tmp.name}/run"})
        patcher.start()
        self.addCleanup(patcher.stop)
        models = Path(self.tmp.name) / "models"
        models.mkdir()
        (models / "m.gguf").write_bytes(b"GGUF")
        self.cfg = Config(name="t")
        self.cfg.model.dir, self.cfg.model.file = models, "m.gguf"

    def audit(self):
        return evidence.read_audit(self.cfg.audit_log)

    def test_a_failed_probe_under_these_conditions_stops_the_launch_and_is_recorded(self):
        cov = evidence.Coverage("failed", Path("/x/probe-20261129T100000Z-00000001.json"), "t", {}, ["proc.lsm"])
        with mock.patch.object(runtime, "container_running", return_value=False), \
                mock.patch.object(runtime, "run", side_effect=AssertionError("nothing may start")):
            with self.assertRaises(runtime.LaunchRefused) as cm:
                runtime.up(self.cfg, now=conditions(), cov=cov)
        self.assertIn("--accept-probe-failures", str(cm.exception))
        (entry,) = self.audit()
        self.assertEqual((entry["event"], entry["outcome"], entry["failed_probes"]), ("launch", "refused", ["proc.lsm"]))
        self.assertEqual(entry["probe_record"], "probe-20261129T100000Z-00000001")

    def test_accepting_the_failures_is_recorded_with_the_launch(self):
        cov = evidence.Coverage("failed", Path("/x/probe-20261129T100000Z-00000001.json"), "t", {}, ["proc.lsm"])
        with mock.patch.object(runtime, "container_running", return_value=False), \
                mock.patch.object(runtime, "_remove"), \
                mock.patch.object(runtime.intake, "verify", return_value=["m.gguf: changed"]):
            with self.assertRaises(runtime.LaunchRefused):
                runtime.up(self.cfg, now=conditions(), cov=cov, accept_probe_failures=True)
        (entry,) = self.audit()
        self.assertEqual(entry["outcome"], "refused")  # by the manifest check this time
        self.assertTrue(entry["accepted_probe_failures"])
        self.assertIn("does not match its manifest", entry["error"])

    def stop(self, exists_rc=1, listening=False):
        def run(cmd, check=True):
            rc = exists_rc if cmd[:3] == ["podman", "container", "exists"] else 0
            return subprocess.CompletedProcess(cmd, rc, stdout="", stderr="")

        with mock.patch.object(runtime, "run", side_effect=run), \
                mock.patch.object(runtime, "container_running", return_value=False), \
                mock.patch.object(runtime, "_listening", return_value=listening):
            return runtime.down(self.cfg)

    def test_a_stop_is_checked_and_recorded_under_its_launch(self):
        runtime.prepare_run_dir(self.cfg)
        launch = evidence.new_id("launch")
        evidence.write_launch_file(self.cfg.socket_dir, launch)
        was_running, left, notes = self.stop()
        self.assertEqual((was_running, left, notes), (False, [], []))
        self.assertFalse(self.cfg.socket_dir.exists())
        (entry,) = self.audit()
        self.assertEqual((entry["event"], entry["launch"], entry["verified"]), ("stop", launch, True))

    def test_what_outlived_the_stop_is_named(self):
        runtime.prepare_run_dir(self.cfg)
        evidence.write_launch_file(self.cfg.socket_dir, evidence.new_id("launch"))
        _was_running, left, notes = self.stop(exists_rc=0, listening=True)
        self.assertEqual(left, [f"container {self.cfg.container_name}"])
        self.assertIn("separate `silo gateway`", notes[0])
        (entry,) = self.audit()
        self.assertFalse(entry["verified"])
        self.assertEqual(entry["left_running"], left)

    def test_stopping_nothing_writes_nothing(self):
        self.assertEqual(self.stop(), (False, [], []))
        self.assertEqual(self.audit(), [])


class ReportingTests(unittest.TestCase):
    def test_doctor_levels(self):
        path = Path("/x/probe-20261129T100000Z-00000001.json")
        self.assertEqual(doctor.evidence_check(evidence.Coverage("current", path, "t", {"PASS": 76})).level, doctor.OK)
        self.assertEqual(doctor.evidence_check(evidence.Coverage("failed", path, "t", {}, ["x"])).level, doctor.BAD)
        changed = doctor.evidence_check(evidence.Coverage("changed", path, "t", {}, changes=[f"c{i}" for i in range(6)]))
        self.assertEqual(changed.level, doctor.WARN)
        self.assertIn("and 2 more", changed.detail)
        self.assertEqual(doctor.evidence_check(evidence.Coverage("none")).fix, "silo probe")

    def test_audit_view_shows_launches_that_need_a_look(self):
        healthy = {"event": "launch", "launch": "launch-1", "outcome": "healthy", "probe_coverage": "current"}
        self.assertFalse(cli.interesting_audit(healthy))
        self.assertTrue(cli.interesting_audit({**healthy, "probe_coverage": "changed"}))
        self.assertTrue(cli.interesting_audit({**healthy, "outcome": "refused"}))
        self.assertFalse(cli.interesting_audit({"event": "stop", "verified": True}))
        stop = {"event": "stop", "launch": "launch-1", "verified": False, "left_running": ["connector (pid 5)"]}
        self.assertTrue(cli.interesting_audit(stop))
        self.assertIn("still running: connector (pid 5)", cli.format_audit(stop))

    def test_a_refused_launch_exits_3_so_that_systemd_does_not_retry_it(self):
        refuse = mock.Mock(side_effect=runtime.LaunchRefused("a probe failed"))
        with mock.patch.dict(cli.COMMANDS, {"up": refuse}), mock.patch.object(cli, "load", return_value=Config()), \
                mock.patch("sys.stderr"):
            self.assertEqual(cli.main(["up"]), 3)
        unit = (PROBES.parents[3] / "examples" / "systemd" / "silo.service").read_text()
        self.assertIn("RestartPreventExitStatus=3", unit)

    def test_the_report_renders_and_its_exit_status_follows_the_coverage(self):
        import argparse
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"XDG_STATE_HOME": tmp}):
            cfg = Config(name="t")
            launch = "launch-20261129T100000Z-0000000a"
            gateway_line = {"ts": "t1", "method": "GET", "path": "/health", "launch": launch, "status": 200}
            evidence.write_record(runtime.probe_records_dir(cfg), record([result("net.dns")]))
            cfg.audit_log.parent.mkdir(parents=True)
            cfg.audit_log.write_text("\n".join(json.dumps(e) for e in (
                {"ts": "t0", "event": "launch", "launch": launch, "outcome": "healthy", "probe_coverage": "current",
                 "conditions": conditions()}, gateway_line,
                {"ts": "t2", "event": "audit_trimmed", "dropped_bytes": 9}, {"ts": "t3", "event": "stop",
                 "launch": launch, "verified": True}))
                + "\n")
            for now, expected in ((conditions(), 0), (conditions(host__kernel="7.4.0"), 1)):
                out = io.StringIO()
                with mock.patch.object(runtime, "conditions", return_value=now), contextlib.redirect_stdout(out):
                    rc = cli.cmd_evidence(cfg, argparse.Namespace(json=False))
                self.assertEqual(rc, expected, out.getvalue())
            self.assertIn("host.kernel: 7.3.5 -> 7.4.0", out.getvalue())
            self.assertIn("alerts among them perhaps", out.getvalue())
            out = io.StringIO()
            with mock.patch.object(runtime, "conditions", return_value=conditions()), contextlib.redirect_stdout(out):
                self.assertEqual(cli.cmd_evidence(cfg, argparse.Namespace(json=True)), 0)
            report = json.loads(out.getvalue())
            self.assertTrue(report["probe_record"]["sha256"].startswith("sha256:"))
            self.assertEqual(report["audit_log"]["launches"][0]["stopped"], "verified")
            self.assertIn("Contained as claimed", report["conclusion"])

    def test_a_trim_note_says_whether_any_alert_was_dropped(self):
        note = {"event": "audit_trimmed", "ts": "t2", "since": "t1", "trims": 3, "dropped_bytes": 900,
                "dropped_lines": 12, "dropped_alerts": 0, "dropped_severe": 0}
        self.assertIn("all routine", cli.format_audit(note))
        self.assertIn("including 2 alert(s) and 1 finding", cli.format_audit({**note, "dropped_alerts": 2,
                                                                               "dropped_severe": 1}))
        self.assertIn("alerts among them perhaps", cli.format_audit({"event": "audit_trimmed", "dropped_bytes": 4}))

    def test_refusals_a_probe_run_provoked_are_labelled(self):
        line = cli.format_audit({"event": "exec_refused", "launch": "probe-20261129T100000Z-00000001", "pid": 3,
                                 "outcome": "refused (EPERM)"})
        self.assertIn("provoked by a probe run", line)


ONE_PER_CLAIM = ("net.dns", "sys.bpf", "proc.uid", "fs.rootfs_readonly", "proc.exec_locked", "host.sockets",
                 "proc.cgroup_limits")


def statuses(**counts):
    return [result(f"net.p{i}_{status}", status) for status, n in counts.items() for i in range(n)]


def run_of(**changes):
    """A probe run with one check under every claim. `net__dns="FAIL"` changes one, a new name adds one."""
    run = {probe: "PASS" for probe in ONE_PER_CLAIM}
    run.update({name.replace("__", "."): status for name, status in changes.items()})
    return [result(probe, status) for probe, status in run.items()]


class PlainSummaryTests(unittest.TestCase):
    def test_every_claim_has_a_sentence_in_plain_words(self):
        sentences = [claim.plain for claim in evidence.CLAIMS]
        self.assertEqual(len(set(sentences)), len(evidence.CLAIMS))
        for claim in evidence.CLAIMS:
            self.assertTrue(claim.plain.endswith("."), claim.key)
            for term in ("runtime", "sandbox", "seccomp", "syscall", "AF_UNIX", "namespace", "UID"):
                self.assertNotIn(term, claim.plain, claim.key)

    def test_a_clean_run_says_the_box_held_on_all_of_them(self):
        lines = evidence.plain_summary(run_of() + statuses(PASS=69))
        self.assertEqual(lines, [
            "In plain words: 76 checks ran in the box the model gets. The box held on all of them.",
            "Run `silo probe --baseline` to see the same checks in an ordinary container."])

    def test_a_claim_that_did_not_hold_is_named_in_plain_words(self):
        lines = evidence.plain_summary(run_of(net__dns="FAIL", net__tcp_egress="FAIL", proc__lsm="WARN"))
        self.assertEqual(lines, [
            "In plain words: 9 checks ran in the box the model gets. The box held on 6. 2 got through: what the "
            "check tried was allowed. 1 was weaker than intended or gave no clear answer.",
            "  did not hold: It has no way to the internet or to your local network. (net.dns, net.tcp_egress)",
            "  needs a look: It runs with no administrator rights and cannot gain any. SELinux or AppArmor confines "
            "it, and it sees no process but its own. (proc.lsm)",
            "`silo up` refuses to start while the newest probe record has a failure."])

    def test_a_claim_with_nothing_that_passed_is_reported_as_not_tested(self):
        lines = evidence.plain_summary(run_of(proc__cgroup_limits="INFO"))
        self.assertEqual(lines[0], "In plain words: 6 checks ran in the box the model gets. The box held on all of them.")
        self.assertEqual(lines[1], "  not tested: Its memory and its number of processes are capped. "
                                   "(no check for it gave a verdict)")
        self.assertEqual(len(lines), 3)

    def test_a_run_with_only_warnings_points_at_them(self):
        lines = evidence.plain_summary(run_of(proc__lsm="WARN"))
        self.assertIn("The box held on 7. 1 was weaker than intended or gave no clear answer.", lines[0])
        self.assertTrue(lines[1].startswith("  needs a look: It runs with no administrator rights"), lines[1])
        self.assertEqual(lines[2], "The WARN lines above say what to look at.")

    def test_a_long_list_of_checks_is_cut_short(self):
        failed = {f"net__socket_{i}": "FAIL" for i in range(6)}
        lines = evidence.plain_summary(run_of(**failed))
        self.assertTrue(lines[1].endswith("(net.socket_0, net.socket_1, net.socket_2, net.socket_3 and 2 more)"), lines[1])

    def test_the_baseline_names_the_container_and_points_back_at_the_box(self):
        lines = evidence.plain_summary(statuses(PASS=27, FAIL=41, WARN=7, SKIP=1), baseline=True)
        self.assertEqual(lines, [
            "In plain words: 75 checks ran in an ordinary container, with none of silo's settings. The container "
            "held on 27. 41 got through: what the check tried was allowed. 7 were weaker than intended or gave no "
            "clear answer. 1 could not be run here.",
            "Run `silo probe` to see the same checks in the box the model gets."])

    def test_skipped_and_informational_lines_are_not_checks(self):
        text = evidence.plain_summary(run_of(fs__models_readonly="SKIP", meta__host="INFO"))[0]
        self.assertEqual(text, "In plain words: 7 checks ran in the box the model gets. The box held on all of them. "
                               "1 could not be run here.")

    def test_one_check_is_singular(self):
        self.assertIn("1 check ran", evidence.plain_summary(statuses(PASS=1))[0])

    def test_a_status_nobody_knows_is_never_counted_as_held(self):
        text = evidence.plain_summary(run_of(net__new="MAYBE"))[0]
        self.assertIn("8 checks ran", text)
        self.assertIn("The box held on 7.", text)
        self.assertIn("1 was weaker than intended or gave no clear answer.", text)

    def test_a_run_with_no_checks_claims_nothing(self):
        self.assertEqual(evidence.plain_summary(statuses(SKIP=5)),
                         ["In plain words: no check ran in the box the model gets, so nothing was measured."])
        self.assertEqual(len(evidence.plain_summary([], baseline=True)), 1)


class ProbeCommandTests(unittest.TestCase):
    def run_probe(self, results, **flags):
        import argparse
        import contextlib
        import io
        args = argparse.Namespace(**{"baseline": False, "json": False, "quiet": False, **flags})
        out, err = io.StringIO(), io.StringIO()
        rc = 1 if any(r["status"] == "FAIL" for r in results) else 0
        with mock.patch.object(runtime, "probe", return_value=(rc, results, None)), \
                mock.patch.object(runtime, "record_probe", return_value=Path("/state/probe-1.json")), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(cli.cmd_probe(Config(name="t"), args), rc)
        return out.getvalue(), err.getvalue()

    def test_the_run_ends_in_plain_words_before_the_record_path(self):
        out, err = self.run_probe(run_of())
        self.assertEqual(out.strip().splitlines()[-5:], [
            "PASS=7  FAIL=0  WARN=0  SKIP=0",
            "",
            "In plain words: 7 checks ran in the box the model gets. The box held on all of them.",
            "Run `silo probe --baseline` to see the same checks in an ordinary container.",
            "record: /state/probe-1.json"])
        self.assertNotIn("--baseline:", err)

    def test_quiet_keeps_the_plain_words(self):
        out, _err = self.run_probe(run_of(net__dns="FAIL"), quiet=True)
        self.assertNotIn("sys.bpf", out)
        self.assertIn(" FAIL net.dns", out)
        self.assertIn("In plain words: 7 checks ran", out)
        self.assertIn("  did not hold: It has no way to the internet or to your local network. (net.dns)", out)

    def test_a_probe_name_cannot_write_to_the_terminal_through_the_summary(self):
        out, _err = self.run_probe(run_of(**{"net__\x1b[2Jx": "FAIL"}))
        self.assertNotIn("\x1b", out)
        self.assertIn("(net.\\x1b[2Jx)", out)

    def test_json_output_is_still_only_the_results(self):
        results = run_of()
        out, _err = self.run_probe(results, json=True)
        self.assertEqual(json.loads(out), results)

    def test_the_baseline_says_that_it_uses_the_network_before_it_does(self):
        out, err = self.run_probe(statuses(PASS=1, FAIL=2), baseline=True)
        self.assertIn("--baseline: an ordinary container has a network", err)
        self.assertIn("ordinary container, with none of silo's settings", out)
        self.assertNotIn("did not hold", out)  # claims are statements about silo's sandbox
        # the note names what the probes reach; keep it true to the probe source
        source = PROBES.read_text()
        for target in ("example.com", "1.1.1.1"):
            self.assertIn(target, err)
            self.assertIn(f'"{target}"', source)
        _out, err = self.run_probe(statuses(PASS=1), baseline=True, json=True)
        self.assertIn("--baseline: an ordinary container has a network", err)

if __name__ == "__main__":
    unittest.main()
