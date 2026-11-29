import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from silo import runtime
from silo.config import Config, ConfigError


def cfg_with(extra=()):
    cfg = Config(name="t")
    cfg.model.dir = Path("/models-src")
    cfg.model.file = "kimi/Kimi-K2-Q2_K-00001-of-00008.gguf"
    cfg.model.extra_args = list(extra)
    return cfg


def stand_in_helper(test, pidfile):
    """A process started with `pidfile` in its arguments, as silo's helpers are."""
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)", "--pidfile", str(pidfile)])
    test.addCleanup(proc.wait)
    test.addCleanup(proc.kill)
    deadline = time.monotonic() + 10
    while os.fsencode(str(pidfile)) not in Path(f"/proc/{proc.pid}/cmdline").read_bytes().split(b"\0"):
        if time.monotonic() > deadline:
            test.fail("the stand-in helper did not start")
        time.sleep(0.01)
    return proc


class ServerCommandTests(unittest.TestCase):
    def test_server_command(self):
        cmd = runtime.server_command(cfg_with(["--n-gpu-layers", "0", "--jinja", "--temp", "-1"]))
        self.assertEqual(cmd[:4], ["--model", "/models/kimi/Kimi-K2-Q2_K-00001-of-00008.gguf",
                                   "--host", "@" + runtime.ABSTRACT_SOCKET])
        for switch in runtime.SAFETY_SWITCHES:
            self.assertIn(switch, cmd)
        self.assertEqual(cmd[-5:], ["--n-gpu-layers", "0", "--jinja", "--temp", "-1"])

    def test_tuning_flags_are_accepted(self):
        for flag in ("--n-gpu-layers", "-ngl", "--batch-size", "--parallel", "--mlock", "--no-mmap", "--flash-attn",
                     "--chat-template", "--reasoning-format", "--mmproj", "--lora", "--cache-reuse", "--numa",
                     "--top-k", "--seed", "--threads-batch", "--device", "--main-gpu", "--tensor-split"):
            with self.subTest(flag=flag):
                runtime.check_extra_args([flag, "1"])

    def test_underscore_spellings_are_the_same_flags(self):
        # llama.cpp reads underscores in long options as dashes
        for flag in ("--mcp_servers_json", "--MCP-servers-json", "--model_url=x", "--hf_repo", "--slot_save_path",
                     "--webui_mcp_proxy", "--connect", "--connect_code", "--api_key"):
            with self.subTest(flag=flag), self.assertRaises(ConfigError):
                runtime.check_extra_args([flag, "1"])
        runtime.check_extra_args(["--n_gpu_layers", "0"])

    def test_dangerous_server_flags_rejected(self):
        for flag in ("--tools=all", "--agent", "-ag", "--rpc", "-hf", "--hf-repo", "--model-url", "-mu", "--host",
                     "--port", "--reuse-port", "--webui-mcp-proxy", "--ui-mcp-proxy", "--mcp-servers-config",
                     "--props", "--slot-save-path", "-m", "--model", "--gpt-oss-20b-default", "--tools-runtime",
                     "--media-path", "--path", "--webui", "--ui", "--slots", "--metrics", "--api-key",
                     "--api-prefix", "--ssl-key-file", "--docker-repo", "-dr", "--mmproj-url", "--models-dir",
                     "--models-preset", "--log-prompts-dir", "--spec-draft-hf", "--hf-token",
                     # families, not just today's spellings: a future flag is refused without a silo release
                     "--web-search-url", "--tool-sandbox", "--remote-agent", "--mcp-anything", "--https-proxy"):
            with self.subTest(flag=flag), self.assertRaises(ConfigError):
                runtime.server_command(cfg_with([flag, "x"]))

    def test_only_exact_content_counts_as_pinned(self):
        digest = "a" * 64
        for ref in (f"ghcr.io/ggml-org/llama.cpp@sha256:{digest}", f"sha256:{digest}", digest):
            self.assertTrue(runtime.is_pinned(ref), ref)
        for ref in ("ghcr.io/ggml-org/llama.cpp:server", "python:3.13-slim", digest[:12], f"sha256:{digest[:12]}",
                    "localhost/llama:sha256", digest.upper()):
            self.assertFalse(runtime.is_pinned(ref), ref)

    def test_model_required(self):
        with self.assertRaises(ConfigError):
            runtime.server_command(Config())

    def test_probe_script_is_packaged(self):
        script = runtime.probe_script()
        self.assertIn("def main()", script)
        compile(script, "escape_probes.py", "exec")


def gvisor_cfg(**model):
    cfg = cfg_with()
    cfg.runtime.runsc = Path("/usr/local/bin/runsc")
    for key, value in model.items():
        setattr(cfg.model, key, value)
    return cfg


class GvisorCommandTests(unittest.TestCase):
    def test_runtime_listens_in_the_mounted_directory(self):
        with mock.patch.object(runtime, "physical_cores", return_value=None):
            cmd = runtime.server_command(gvisor_cfg())
        self.assertEqual(cmd[2:4], ["--host", "/run/silo/llama.sock"])
        self.assertNotIn("--threads", cmd)
        self.assertEqual(runtime.server_command(cfg_with())[2:4], ["--host", "@" + runtime.ABSTRACT_SOCKET])

    def test_threads_default_to_physical_cores_on_gvisor_only(self):
        with mock.patch.object(runtime, "physical_cores", return_value=6):
            cmd = runtime.server_command(gvisor_cfg())
            self.assertEqual(cmd[cmd.index("--threads") + 1], "6")
            cmd = runtime.server_command(gvisor_cfg(threads=2))  # an explicit setting wins
            self.assertEqual(cmd[cmd.index("--threads") + 1], "2")
            self.assertNotIn("--threads", runtime.server_command(cfg_with()))  # llama.cpp decides on the host kernel

    def test_physical_cores(self):
        with tempfile.TemporaryDirectory() as tmp:
            sysfs = Path(tmp)
            layout = {0: ("0", "0"), 1: ("0", "1"), 2: ("0", "0"), 3: ("0", "1"), 4: ("1", "0"), 5: ("1", "0")}
            for cpu, (package, core) in layout.items():
                topology = sysfs / f"cpu{cpu}" / "topology"
                topology.mkdir(parents=True)
                (topology / "physical_package_id").write_text(package + "\n")
                (topology / "core_id").write_text(core + "\n")
            with mock.patch.object(os, "sched_getaffinity", return_value={0, 1, 2, 3, 4, 5}):
                self.assertEqual(runtime.physical_cores(sysfs), 3)   # two hyperthreaded cores and one more package
            with mock.patch.object(os, "sched_getaffinity", return_value={0, 2}):
                self.assertEqual(runtime.physical_cores(sysfs), 1)   # only what this process may run on
            with mock.patch.object(os, "sched_getaffinity", return_value={0, 9}):
                self.assertIsNone(runtime.physical_cores(sysfs))     # topology not readable: do not guess

    def test_scope_carries_the_limits(self):
        cfg = gvisor_cfg()
        cfg.runtime.memory, cfg.runtime.pids_limit, cfg.runtime.cpus = "3g", 100, 1.5
        with mock.patch.object(runtime.shutil, "which", return_value="/usr/bin/systemd-run"):
            args = runtime.scoped(cfg, ["podman", "run"])
            self.assertEqual(args[:3], ["systemd-run", "--user", "--scope"])
            self.assertEqual(args[-2:], ["podman", "run"])
            for prop in (f"MemoryMax={3 << 30}", "MemorySwapMax=0", "TasksMax=712", "CPUQuota=150%"):
                self.assertIn(prop, args)
            self.assertIn(f"MemoryMax={512 << 20}", runtime.scoped(cfg, ["podman"], memory="512m"))
        self.assertEqual(runtime.scoped(cfg_with(), ["podman", "run"]), ["podman", "run"])  # host kernel: no scope

    def test_no_scope_means_no_launch(self):
        with mock.patch.object(runtime.shutil, "which", return_value=None), self.assertRaises(runtime.LaunchError):
            runtime.scoped(gvisor_cfg(), ["podman", "run"])


class GvisorSocketDirTests(unittest.TestCase):
    """On gVisor one directory is shared for the runtime's socket; it is locked once the socket exists."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        patcher = mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": self.tmp.name})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)
        self.cfg = gvisor_cfg()
        runtime.prepare_run_dir(self.cfg)
        self.cfg.gvisor_socket_dir.mkdir(mode=0o700)
        os.chmod(self.cfg.gvisor_socket_dir, 0o777)

    def bind(self, name="llama.sock"):
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(self.cfg.gvisor_socket_dir / name))
        self.addCleanup(listener.close)

    def lock(self):
        lock = runtime.GvisorSocketLock(self.cfg, time.monotonic() + 5)
        lock.start()
        return lock

    def test_locks_as_soon_as_the_socket_appears(self):
        lock = self.lock()
        time.sleep(0.05)
        self.assertFalse(lock.locked.is_set())
        self.assertFalse(runtime.runtime_reachable(self.cfg))  # an open directory is not a usable one
        self.bind()
        self.assertTrue(lock.locked.wait(2))
        self.assertIsNone(lock.error)
        self.assertEqual(oct(os.stat(self.cfg.gvisor_socket_dir).st_mode & 0o777), "0o755")
        self.assertTrue(runtime.runtime_reachable(self.cfg))

    def test_anything_but_the_socket_fails_the_launch(self):
        for plant in ("file", "symlink", "extra"):
            with self.subTest(plant=plant):
                directory = self.cfg.gvisor_socket_dir
                os.chmod(directory, 0o777)
                for entry in directory.iterdir():
                    entry.unlink()
                lock = self.lock()
                if plant == "file":
                    (directory / "llama.sock").write_text("not a socket")
                elif plant == "symlink":
                    os.symlink("/run/user/1000/bus", directory / "llama.sock")
                else:
                    (directory / "dropped").write_text("x")
                self.assertTrue(lock.locked.wait(2))
                self.assertIsInstance(lock.error, runtime.LaunchError)
                self.assertIn("unexpected content", str(lock.error))
                self.assertFalse(runtime.runtime_reachable(self.cfg))

    def test_gives_up_at_the_deadline(self):
        lock = runtime.GvisorSocketLock(self.cfg, time.monotonic() + 0.05)
        lock.start()
        lock.join(2)
        self.assertFalse(lock.is_alive())
        self.assertFalse(lock.locked.is_set())

    def test_health_goes_through_the_locked_socket_only(self):
        self.assertIsNone(runtime.health(self.cfg))            # nothing bound
        self.bind()
        self.assertIsNone(runtime.health(self.cfg, timeout=1))  # bound, but the directory is still open


class RunDirTests(unittest.TestCase):
    """The host-side directory for the connector's control socket, never shared with a sandbox."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        patcher = mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": self.tmp.name})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)
        self.cfg = Config(name="t")

    def mode(self, path):
        return oct(os.stat(path).st_mode & 0o777)

    def test_prepare(self):
        d = runtime.prepare_run_dir(self.cfg)
        self.assertEqual(d, Path(self.tmp.name) / "silo" / "t")
        self.assertEqual(self.mode(d.parent), "0o700")  # no other host user gets near it
        self.assertEqual(self.mode(d), "0o700")
        self.assertEqual(self.cfg.control_path.parent, d)

    def test_prepare_discards_whatever_was_there(self):
        d = runtime.prepare_run_dir(self.cfg)
        (d / "stale").write_text("x")
        os.symlink("/etc/passwd", d / "control.sock")
        d = runtime.prepare_run_dir(self.cfg)
        self.assertEqual(os.listdir(d), [])

    def test_remove_dir_only_touches_silo_runtime_dirs(self):
        victim = Path(self.tmp.name) / "victim"
        victim.mkdir()
        (victim / "keep").write_text("x")
        for path in (victim, Path(self.tmp.name), Path(self.tmp.name) / "silo" / "a" / "b"):
            with self.subTest(path=path), self.assertRaises(runtime.LaunchError):
                runtime._remove_dir(path)
        self.assertTrue((victim / "keep").exists())

    def test_health_of_a_missing_or_fake_control_socket_is_none(self):
        runtime.prepare_run_dir(self.cfg)
        self.assertIsNone(runtime.health(self.cfg))
        self.cfg.control_path.write_text("not a socket")
        self.assertIsNone(runtime.health(self.cfg))

    def test_connector_state(self):
        runtime.prepare_run_dir(self.cfg)
        self.assertIsNone(runtime.connector_pid(self.cfg))
        self.assertFalse(runtime.runtime_reachable(self.cfg))
        # a live process that was not started with this pidfile is not the connector (a stale
        # pidfile whose PID was reused), and must never be signalled as one
        self.cfg.connector_pidfile.write_text(f"{os.getpid()}\n")
        self.assertIsNone(runtime.connector_pid(self.cfg))
        with mock.patch.object(runtime, "run") as run:
            runtime.stop_connector(self.cfg)
        run.assert_not_called()
        helper = stand_in_helper(self, self.cfg.connector_pidfile)
        self.cfg.connector_pidfile.write_text(f"{helper.pid}\n")
        self.assertEqual(runtime.connector_pid(self.cfg), helper.pid)
        self.assertFalse(runtime.runtime_reachable(self.cfg))  # no control socket yet
        for junk in ("", "abc", "1", "-5"):
            self.cfg.connector_pidfile.write_text(junk)
            self.assertIsNone(runtime.connector_pid(self.cfg))

    def test_connector_script_is_packaged_and_standalone(self):
        script = runtime.connector_script()
        compile(script, "connector.py", "exec")
        self.assertFalse(any(line.startswith(("from silo", "import silo")) for line in script.splitlines()))  # runs from source under `podman unshare`, outside the package


class AppArmorRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        patcher = mock.patch.dict(os.environ, {"XDG_STATE_HOME": self.tmp.name})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_wrapper_only_when_the_profile_is_loaded(self):
        with mock.patch.object(runtime.apparmor, "profile_loaded", return_value=False):
            self.assertIsNone(runtime.apparmor_runtime(cfg_with()))
        with mock.patch.object(runtime.apparmor, "profile_loaded", return_value=True), \
                mock.patch.object(runtime, "oci_runtime_path", return_value="/usr/bin/crun"):
            wrapper = runtime.apparmor_runtime(cfg_with())
            self.assertEqual(wrapper, Path(self.tmp.name) / "silo" / "oci" / "silo-oci-runtime")
            self.assertIn("'/usr/bin/crun'", wrapper.read_text())
            self.assertIsNone(runtime.apparmor_runtime(gvisor_cfg()))   # never on gVisor

    def test_default_runtime_must_be_a_real_program(self):
        for stdout, code in (("", 0), ("crun\n", 0), ("/nonexistent/crun\n", 0), ("/usr/bin/true\n", 1)):
            with self.subTest(stdout=stdout, code=code), \
                    mock.patch.object(runtime, "run", return_value=mock.Mock(stdout=stdout, stderr="", returncode=code)), \
                    self.assertRaises(runtime.LaunchError):
                runtime.oci_runtime_path()
        with mock.patch.object(runtime, "run", return_value=mock.Mock(stdout="/usr/bin/true\n", stderr="", returncode=0)):
            self.assertEqual(runtime.oci_runtime_path(), "/usr/bin/true")


class ExecLockTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        patcher = mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": self.tmp.name, "XDG_STATE_HOME": self.tmp.name})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_where_the_lock_applies(self):
        cfg = cfg_with()
        self.assertTrue(runtime.exec_lock(cfg))                 # on by default
        cfg.runtime.exec_lock = False
        self.assertFalse(runtime.exec_lock(cfg))
        gv = gvisor_cfg()
        self.assertTrue(gv.runtime.exec_lock)
        self.assertFalse(runtime.exec_lock(gv))                 # gVisor has no seccomp user notification

    def test_profile_names_the_supervisor_of_this_sandbox(self):
        base = Path(self.tmp.name) / "base.json"
        base.write_text('{"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [{"names": ["read", "execve"], '
                        '"action": "SCMP_ACT_ALLOW"}]}')
        cfg = cfg_with()
        cfg.runtime.seccomp_base = base
        import json
        model = json.loads(runtime.prepare_seccomp(cfg, exec_dir=cfg.socket_dir).read_text())
        self.assertEqual(model["listenerPath"], str(cfg.socket_dir / "exec.sock"))
        scratch = Path(self.tmp.name) / "silo" / "probe-abc"
        probe = json.loads(runtime.prepare_seccomp(cfg, exec_dir=scratch, probe=True).read_text())
        self.assertEqual(probe["listenerPath"], str(scratch / "exec.sock"))
        # a probe run must not rewrite the profile a running model was started with
        self.assertNotEqual(cfg.seccomp_path, cfg.probe_seccomp_path)
        self.assertEqual(json.loads(cfg.seccomp_path.read_text())["listenerPath"], model["listenerPath"])
        self.assertNotIn("listenerPath", json.loads(runtime.prepare_seccomp(cfg).read_text()))

    def test_refusals_are_counted_from_the_supervisor_log(self):
        directory = Path(self.tmp.name)
        self.assertEqual(runtime.execs_refused(directory), 0)  # no log: nothing refused
        (directory / runtime.EXEC_LOG).write_text(
            "execlock: ready, pid 10\nexeclock: supervising, container pid 11, uid 65532, errno mode (no capabilities)\n"
            "execlock: execve #2 by pid 12 (syscall 59): refused (EPERM)\n"
            "execlock: execve #3 by pid 12 (syscall 322): refused (EPERM)\n")
        self.assertEqual(runtime.execs_refused(directory), 2)

    def test_state_shown_by_status(self):
        cfg = cfg_with()
        self.assertEqual(runtime.exec_lock_state(cfg), "on (supervisor not running)")
        cfg.socket_dir.mkdir(parents=True)
        pidfile = cfg.socket_dir / runtime.EXEC_PIDFILE
        pidfile.write_text(f"{os.getpid()}\n")  # some live process, not the supervisor
        self.assertEqual(runtime.exec_lock_state(cfg), "on (supervisor not running)")
        helper = stand_in_helper(self, pidfile)
        pidfile.write_text(f"{helper.pid}\n")
        self.assertEqual(runtime.exec_lock_state(cfg), "on")
        cfg.runtime.exec_lock = False
        self.assertIn("off", runtime.exec_lock_state(cfg))
        self.assertIn("gVisor", runtime.exec_lock_state(gvisor_cfg()))

    def test_supervisor_script_is_packaged_and_standalone(self):
        script = runtime.execlock_script()
        compile(script, "execlock.py", "exec")
        self.assertFalse(any(line.startswith(("from silo", "import silo")) for line in script.splitlines()))

    def test_exit_hint_names_the_lock(self):
        cfg = cfg_with()
        cfg.socket_dir.mkdir(parents=True)
        (cfg.socket_dir / runtime.EXEC_LOG).write_text("execlock: execve #2 by pid 12 (syscall 59): killed\n")
        inspect = mock.Mock(stdout="137 false\n")
        with mock.patch.object(runtime, "run", return_value=inspect):
            self.assertIn("killed by silo's exec lock", runtime._exit_hint(cfg))
            inspect.stdout = "126 false\n"
            self.assertIn("exec lock refused an execve", runtime._exit_hint(cfg))
            self.assertIn("runtime.exec_lock = false", runtime._exit_hint(cfg))
            (cfg.socket_dir / runtime.EXEC_LOG).write_text("execlock: ready, pid 10\n")
            self.assertEqual(runtime._exit_hint(cfg), "exit code 126")   # nothing refused: not the lock's doing


class EarlyExitTests(unittest.TestCase):
    def test_a_runtime_that_died_is_reported_with_its_reason(self):
        cfg = Config(name="t")
        with mock.patch.object(runtime, "container_running", return_value=False), \
                mock.patch.object(runtime, "_exit_hint", return_value="exit code 1"), \
                mock.patch.object(runtime, "_tail_logs", return_value="error: invalid argument: --x"):
            with self.assertRaises(runtime.LaunchError) as cm:
                runtime._raise_if_exited(cfg)
        self.assertIn("exited during startup (exit code 1)", str(cm.exception))
        self.assertIn("invalid argument: --x", str(cm.exception))
        with mock.patch.object(runtime, "container_running", return_value=True):
            runtime._raise_if_exited(cfg)  # still running: nothing to report


def _completed(cmd, returncode=0):
    return subprocess.CompletedProcess(cmd, returncode, stdout="", stderr="")


class ImagePinTests(unittest.TestCase):
    def test_image_id_is_pinned_with_a_single_sha256_prefix(self):
        bare = "ab" * 32

        def run(cmd, check=False):
            image_id = bare if "bare" in cmd[-1] else f"sha256:{bare}"
            return subprocess.CompletedProcess(cmd, 0, stdout=f"{image_id}\t[]\n", stderr="")

        with mock.patch.object(runtime, "run", side_effect=run):
            self.assertEqual(runtime.image_info("localhost/bare:1")["pin_by_id"], f"sha256:{bare}")
            self.assertEqual(runtime.image_info("localhost/prefixed:1")["pin_by_id"], f"sha256:{bare}")
            missing = subprocess.CompletedProcess(["podman"], 1, stdout="", stderr="no such image")
            runtime.run.side_effect = None
            runtime.run.return_value = missing
            self.assertFalse(runtime.image_info("localhost/missing:1")["present"])


class PullUpdateTests(unittest.TestCase):
    REF = "ghcr.io/ggml-org/llama.cpp:server"

    def pull(self, ref, infos, probe):
        cfg = Config(name="t")
        original = cfg.runtime.probe_image
        with mock.patch.object(runtime, "image_info", side_effect=infos) as info, \
                mock.patch.object(runtime.subprocess, "run", side_effect=lambda *a, **k: _completed(a[0])) as run, \
                mock.patch.object(runtime, "probe", side_effect=probe) as probed:
            result = runtime.pull_update(cfg, ref)
        return cfg, original, result, info, run, probed

    def test_a_pinned_reference_is_refused_before_any_pull(self):
        pinned = "sha256:" + "ab" * 32
        with mock.patch.object(runtime.subprocess, "run", side_effect=AssertionError("pulled")):
            for ref in (pinned, "ab" * 32, f"ghcr.io/ggml-org/llama.cpp@{pinned}"):
                with self.subTest(ref=ref), self.assertRaises(ConfigError):
                    runtime.pull_update(Config(), ref)
        with mock.patch.object(runtime.subprocess, "run", side_effect=AssertionError("pulled")):
            for ref in ("Not-a-tag", "has space", "foo@bar", ""):
                with self.subTest(ref=ref), self.assertRaises(ConfigError):
                    runtime.pull_update(Config(), ref)

    def test_a_configured_tag_is_pointed_back_at_the_previous_image(self):
        old, new = "aa" * 32, "bb" * 32
        seen = []

        def probe(cfg, baseline=False, run_id=None):
            seen.append(cfg.runtime.probe_image)
            return 0, [{"probe": "network", "status": "PASS", "detail": "blocked"}], None

        infos = (
            {"present": True, "id": old, "pin_by_id": f"sha256:{old}"},
            {"present": True, "id": new, "pin_by_id": f"sha256:{new}"},
        )
        cfg, original, result, _info, run, _probed = self.pull(self.REF, infos, probe)
        self.assertEqual([c.args[0] for c in run.call_args_list],
                         [["podman", "pull", self.REF], ["podman", "tag", old, self.REF]])
        self.assertEqual(seen, [f"sha256:{new}"])
        self.assertEqual(cfg.runtime.probe_image, original)
        self.assertTrue(result["restored"])
        self.assertFalse(result["adopted"])
        self.assertEqual(result["roles"], ["runtime.image"])
        self.assertEqual(result["pin_by_id"], f"sha256:{new}")
        self.assertEqual(result["probe_note"], "ran inside the new image")
        self.assertEqual(result["rc"], 0)

    def test_an_unconfigured_tag_does_not_move_the_configured_images(self):
        ref = "docker.io/library/alpine:3.20"
        new = "cc" * 32

        def probe(cfg, baseline=False, run_id=None):
            return 0, [{"probe": "network", "status": "PASS", "detail": "blocked"}], None

        infos = ({"present": True, "id": new, "pin_by_id": f"sha256:{new}"},)
        cfg, original, result, info, run, _probed = self.pull(ref, infos, probe)
        self.assertEqual(info.call_count, 1)  # nothing configured used this tag, so nothing to restore
        self.assertEqual([c.args[0] for c in run.call_args_list], [["podman", "pull", ref]])
        self.assertFalse(result["restored"])
        self.assertFalse(result["adopted"])
        self.assertEqual(result["roles"], [])
        self.assertEqual(cfg.runtime.probe_image, original)
        self.assertEqual(cfg.runtime.image, self.REF)

    def test_a_configured_tag_that_was_not_local_is_adopted(self):
        new = "dd" * 32

        def probe(cfg, baseline=False, run_id=None):
            return 1, [{"probe": "network", "status": "FAIL", "detail": "open"}], None

        infos = (
            {"present": False, "pinned": False},
            {"present": True, "id": new, "pin_by_id": f"sha256:{new}"},
        )
        _cfg, _original, result, _info, run, _probed = self.pull(self.REF, infos, probe)
        self.assertEqual([c.args[0] for c in run.call_args_list], [["podman", "pull", self.REF]])
        self.assertTrue(result["adopted"])
        self.assertFalse(result["restored"])
        self.assertEqual(result["rc"], 1)
        self.assertEqual(result["probe_note"], "ran inside the new image")

    def test_a_new_image_that_cannot_run_the_suite_is_not_what_the_probes_tested(self):
        old, new = "ee" * 32, "ff" * 32
        seen = []

        def probe(cfg, baseline=False, run_id=None):
            seen.append(cfg.runtime.probe_image)
            if cfg.runtime.probe_image.startswith("sha256:"):
                raise runtime.LaunchError("the image has no python3")
            return 0, [{"probe": "network", "status": "PASS", "detail": "blocked"}], None

        infos = (
            {"present": True, "id": old, "pin_by_id": f"sha256:{old}"},
            {"present": True, "id": new, "pin_by_id": f"sha256:{new}"},
        )
        cfg, original, result, _info, _run, _probed = self.pull(self.REF, infos, probe)
        self.assertEqual(seen, [f"sha256:{new}", original])
        self.assertEqual(cfg.runtime.probe_image, original)
        self.assertIn("not the contents of the new image", result["probe_note"])
        self.assertEqual(result["rc"], 0)
        self.assertTrue(result["restored"])

    def test_a_failed_retag_says_that_launch_would_use_the_new_image(self):
        old, new = "11" * 32, "22" * 32

        def run(cmd, check=False):
            if cmd[:2] == ["podman", "tag"]:
                raise subprocess.CalledProcessError(1, cmd)
            return _completed(cmd)

        infos = (
            {"present": True, "id": old, "pin_by_id": f"sha256:{old}"},
            {"present": True, "id": new, "pin_by_id": f"sha256:{new}"},
        )
        cfg = Config()
        with mock.patch.object(runtime, "image_info", side_effect=infos), \
                mock.patch.object(runtime.subprocess, "run", side_effect=run), \
                mock.patch.object(runtime, "probe", side_effect=AssertionError("probed before the tag was restored")):
            with self.assertRaises(runtime.LaunchError) as cm:
                runtime.pull_update(cfg, self.REF)
        self.assertIn(f"podman tag {old} {self.REF}", str(cm.exception))
        self.assertIn("launches the new image", str(cm.exception))
        self.assertEqual(cfg.runtime.probe_image, Config().runtime.probe_image)

    def test_probe_image_is_restored_when_the_probe_run_fails(self):
        new = "33" * 32
        cfg = Config()
        original = cfg.runtime.probe_image
        infos = ({"present": True, "id": new, "pin_by_id": f"sha256:{new}"},)

        def probe(c, baseline=False, run_id=None):
            raise RuntimeError("probe crashed")

        with mock.patch.object(runtime, "image_info", side_effect=infos), \
                mock.patch.object(runtime.subprocess, "run", side_effect=lambda *a, **k: _completed(a[0])), \
                mock.patch.object(runtime, "probe", side_effect=probe):
            with self.assertRaises(RuntimeError):
                runtime.pull_update(cfg, "docker.io/library/alpine:3.20")
        self.assertEqual(cfg.runtime.probe_image, original)


if __name__ == "__main__":
    unittest.main()
