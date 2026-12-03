"""Model sandbox lifecycle: prepare, launch, wait, stop, probe."""

from __future__ import annotations

import importlib.resources
import json
import os
import platform
import re
import socket
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from silo import __version__, apparmor, evidence, intake, sandbox, seccomp
from silo.config import Config, ConfigError, memory_bytes, runtime_root, state_root
from silo.gateway import AuditLog, UnixHTTPConnection, runtime_dialer, runtime_path, tools_summary
from silo.util import safe_text

# llama-server listens on this abstract UNIX socket: it exists only in the sandbox's own network
# namespace, so no host directory is shared (see silo.connector).
ABSTRACT_SOCKET = "silo-llama.sock"
CONNECTOR_START_TIMEOUT = 15.0
# The exec supervisor's files, in the sandbox's runtime directory (or a probe run's own).
EXEC_SOCKET, EXEC_PIDFILE, EXEC_LOG = "exec.sock", "execlock.pid", "execlock.log"
# On gVisor (runtime.runsc) abstract sockets live inside gVisor's own kernel, where the connector
# cannot reach them. There the runtime binds a socket in a mounted directory instead, which gVisor
# creates on the host (host-uds=create) and which silo locks as soon as the socket appears.
GVISOR_SOCKET_DIR_IN_CONTAINER = "/run/silo"
# The scope's task limit covers gVisor's own threads too: each sandboxed thread has a host thread
# behind it, and the sentry and gofer need their own.
GVISOR_TASK_HEADROOM = 512
SIGKILL_EXIT = 128 + 9
# Seconds the runtime gets to exit by itself before it is killed. On gVisor llama-server never gets
# there: its HTTP library stops the accept loop with shutdown() on the listening socket, which
# wakes accept() on Linux but, on gVisor, fails with ENOTCONN and leaves accept() blocked. The
# sandbox holds no state, so it is given a short grace period and then killed.
STOP_GRACE = 10
GVISOR_STOP_GRACE = 2

# llama-server flags that would hand the runtime network access, tools, a shell, other models or
# host-facing endpoints. The sandbox contains all of them anyway (no network, read-only root); the
# filter keeps the layers independent. Long flags are matched per dash-separated word so that new
# upstream flags in the same families are refused without a silo release.
FORBIDDEN_SERVER_WORDS = frozenset({
    "url", "hf", "repo", "docker", "download", "default",      # weight downloads
    "tool", "tools", "agent", "mcp", "proxy", "rpc",           # tools, agents, remote backends
    "host", "port", "ssl", "api", "ui", "webui",               # listeners and web UI
    "props", "slot", "slots", "metrics", "media", "models",    # admin/state endpoints, router mode
    "connect",                                                 # llama-connect peer-to-peer tunnel
})
FORBIDDEN_SERVER_FLAGS = frozenset({
    "-m", "--model", "--path", "--log-prompts-dir", "--video-ffmpeg-dir",
    "-mu", "-hf", "-hfr", "-hff", "-hft", "-hfd", "-hfrd", "-dr", "-mmu", "-ag",
})
SAFETY_SWITCHES = ["--offline", "--no-webui", "--no-webui-mcp-proxy", "--no-agent", "--no-slots"]

SIGSYS_EXIT = 128 + 31
_IMAGE_ID_RE = re.compile(r"^(sha256:)?[0-9a-f]{64}$")


class LaunchError(RuntimeError):
    pass


class LaunchRefused(LaunchError):
    """A launch the evidence does not support: a failed probe for these conditions, or model files that
    do not match their manifest. Starting again changes nothing until someone acts, so a service
    manager should not retry it (exit status 3, see examples/systemd/silo.service)."""


def run_detached(cmd: list[str]) -> tuple[int, str]:
    """Run a command that leaves processes behind (podman run --detach), without pipes.

    Under gVisor the sandbox process inherits the launcher's stdout and stderr; a captured pipe would
    then never reach EOF. Output goes to an unnamed temporary file instead.
    """
    with tempfile.TemporaryFile() as err:
        code = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err).returncode
        err.seek(0)
        return code, err.read().decode("utf-8", "replace")


def run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=check, text=True, capture_output=True, errors="replace")


# ------------------------------------------------------------------------------------ llama-server

def physical_cores(sysfs: Path = Path("/sys/devices/system/cpu")) -> int | None:
    """Physical cores this process may run on, from the kernel's CPU topology; None if unknown."""
    cores = set()
    try:
        for cpu in os.sched_getaffinity(0):
            topology = sysfs / f"cpu{cpu}" / "topology"
            cores.add((topology.joinpath("physical_package_id").read_text().strip(),
                       topology.joinpath("core_id").read_text().strip()))
    except OSError:
        return None
    return len(cores) or None


def check_extra_args(extra: list[str]) -> None:
    for arg in extra:
        if not arg.startswith("-"):
            continue
        # llama.cpp reads `--mcp_servers_json` as `--mcp-servers-json`: compare the same way
        flag = arg.split("=", 1)[0]
        if flag.startswith("--"):
            flag = flag.replace("_", "-").lower()
        words = set(flag.lstrip("-").split("-"))
        if flag in FORBIDDEN_SERVER_FLAGS or (flag.startswith("--") and words & FORBIDDEN_SERVER_WORDS):
            raise ConfigError(f"model.extra_args: {flag} is not allowed inside a silo")


def server_command(cfg: Config) -> list[str]:
    _, model_file = cfg.require_model()
    check_extra_args(cfg.model.extra_args)
    host = (f"{GVISOR_SOCKET_DIR_IN_CONTAINER}/{cfg.gvisor_socket_path.name}" if gvisor(cfg)
            else f"@{ABSTRACT_SOCKET}")
    cmd = ["--model", f"/models/{model_file}", "--host", host,
           "--ctx-size", str(cfg.model.ctx_size), *SAFETY_SWITCHES]
    threads = cfg.model.threads
    if threads is None and gvisor(cfg):
        # llama.cpp starts one thread per physical core, which it reads from the CPU topology in
        # sysfs. gVisor does not show the host's topology, so llama.cpp would start one per logical
        # CPU instead, which on a hyperthreaded machine costs about a third of the throughput.
        threads = physical_cores()
    if threads:
        cmd += ["--threads", str(threads)]
    return cmd + list(cfg.model.extra_args)


# --------------------------------------------------------------------------------------- host prep

def oci_runtime_path() -> str:
    """The OCI runtime Podman uses by default (crun, runc), as an absolute path."""
    res = run(["podman", "info", "--format", "{{.Host.OCIRuntime.Path}}"], check=False)
    path = res.stdout.strip()
    if res.returncode != 0 or not path.startswith("/") or not os.access(path, os.X_OK):
        raise LaunchError(f"cannot find Podman's OCI runtime ({safe_text(path or res.stderr.strip())})")
    return path


def apparmor_runtime(cfg: Config) -> Path | None:
    """silo's OCI runtime wrapper, if the sandbox is to be confined by silo's AppArmor profile.

    That is the case when the profile is loaded (root does that once, see host/apparmor) and the
    sandbox runs on the host kernel. On gVisor a host profile does not reach the workload.
    """
    if gvisor(cfg) or not apparmor.profile_loaded():
        return None
    return apparmor.install_wrapper(state_root() / "oci", oci_runtime_path())


def exec_lock(cfg: Config) -> bool:
    """Whether execve is decided by silo's supervisor (silo.execlock) for this sandbox.

    Not on gVisor: its seccomp implementation has no user notification and refuses such a profile.
    """
    return cfg.runtime.exec_lock and not gvisor(cfg)


def prepare_seccomp(cfg: Config, exec_dir: Path | None = None, probe: bool = False) -> Path:
    """Write the hardened profile. `exec_dir` is where this sandbox's exec supervisor listens."""
    if not cfg.runtime.seccomp_base.is_file():
        raise LaunchError(f"base seccomp profile not found: {cfg.runtime.seccomp_base} (install containers-common)")
    return seccomp.write_profile(cfg.runtime.seccomp_base, cfg.probe_seccomp_path if probe else cfg.seccomp_path,
                                 action=cfg.runtime.seccomp_action, cpu_only=cfg.runtime.gpu == "none",
                                 exec_listener=exec_dir / EXEC_SOCKET if exec_dir else None)


def require_image(image: str) -> None:
    if subprocess.run(["podman", "image", "exists", image]).returncode != 0:
        raise LaunchError(f"image {image} is not present locally; silo never pulls at launch. Run `silo pull`.")


def _private_root() -> Path:
    root = runtime_root()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(root, 0o700)  # only this user can reach the connector's control socket
    return root


def _remove_dir(path: Path) -> None:
    """Delete a silo runtime directory (entries the connector made can belong to a subordinate UID)."""
    if path.parent != runtime_root():
        raise LaunchError(f"refusing to delete {path}: not a silo runtime directory")
    if path.is_symlink():
        path.unlink()
        return
    if path.exists():
        shutil.rmtree(path, ignore_errors=True)
    if path.exists():
        run(["podman", "unshare", "rm", "-rf", "--", str(path)], check=False)
    if path.exists():
        raise LaunchError(f"cannot clean up {path}")


def prepare_run_dir(cfg: Config) -> Path:
    """The host-side directory for the connector's control socket. Never mounted into a sandbox."""
    _private_root()
    _remove_dir(cfg.socket_dir)
    cfg.socket_dir.mkdir(mode=0o700)
    return cfg.socket_dir


def gvisor(cfg: Config) -> bool:
    return cfg.runtime.runsc is not None


def scoped(cfg: Config, args: list[str], memory: str | None = None) -> list[str]:
    """On gVisor, run podman inside a systemd user scope that carries the resource limits.

    Rootless runsc cannot configure cgroups, so podman's --memory, --pids-limit and --cpus would be
    silently without effect. Refusing to start is better than starting unlimited.
    """
    if not gvisor(cfg):
        return args
    if not shutil.which("systemd-run"):
        raise LaunchError("runtime.runsc needs systemd-run: under gVisor the memory and task limits are "
                          "enforced by a systemd user scope")
    tasks = 2 * cfg.runtime.pids_limit + GVISOR_TASK_HEADROOM
    return sandbox.gvisor_scope(memory_bytes(memory or cfg.runtime.memory), tasks, cfg.runtime.cpus) + args


class GvisorSocketLock(threading.Thread):
    """Locks the gVisor socket directory the moment anything appears in it, then checks it."""

    INTERVAL = 0.002

    def __init__(self, cfg: Config, deadline: float):
        super().__init__(daemon=True, name="silo-gvisor-socket-lock")
        self.directory, self.deadline = cfg.gvisor_socket_dir, deadline
        self.socket_name = cfg.gvisor_socket_path.name
        self.locked = threading.Event()
        self.error: LaunchError | None = None

    def run(self) -> None:
        while time.monotonic() < self.deadline:
            try:
                entries = os.listdir(self.directory)
            except OSError:
                entries = []
            if entries:
                # The directory belongs to this user, container root inside the sandbox. Once it is 0755
                # the runtime (nobody) can no longer add, rename or remove entries: gVisor's own
                # permission checks refuse it, and its gofer re-reads the mode from the host.
                os.chmod(self.directory, 0o755)
                entries = sorted(os.listdir(self.directory))
                if entries != [self.socket_name] or not _is_socket(self.directory / self.socket_name):
                    self.error = LaunchError(f"unexpected content in the socket directory "
                                             f"({[safe_text(e) for e in entries]}); refusing to connect")
                self.locked.set()
                return
            time.sleep(self.INTERVAL)


def _is_socket(path: Path) -> bool:
    try:
        return stat.S_ISSOCK(os.lstat(path).st_mode)
    except OSError:
        return False


# --------------------------------------------------------------------------------------- connector

def connector_script() -> str:
    return importlib.resources.files("silo").joinpath("connector.py").read_text()


def container_pid(name: str) -> int:
    res = run(["podman", "container", "inspect", "--format", "{{.State.Pid}}", name], check=False)
    pid = res.stdout.strip()
    if res.returncode != 0 or not pid.isdigit() or int(pid) <= 1:
        raise LaunchError(f"cannot find the process of {name}")
    return int(pid)


def connector_pid(cfg: Config) -> int | None:
    return _helper_pid(cfg.connector_pidfile)


def _start_helper(what: str, source: str, args: list[str], log_path: Path, socket_path: Path) -> None:
    """Start one of silo's helpers under `podman unshare`, from source text, and wait until it listens."""
    log = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        proc = subprocess.Popen(["podman", "unshare", sys.executable, "-I", "-", *args],
                                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=log, start_new_session=True)
    finally:
        os.close(log)
    proc.stdin.write(source.encode())
    proc.stdin.close()
    deadline = time.monotonic() + CONNECTOR_START_TIMEOUT
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            break
        if _is_socket(socket_path) and "ready" in _read_log(log_path):
            return
        time.sleep(0.05)
    raise LaunchError(f"{what} did not start:\n{_read_log(log_path)[-800:]}")


def _helper_pid(pidfile: Path) -> int | None:
    try:
        pid = int(pidfile.read_text().strip())
    except (OSError, ValueError):
        return None
    if pid <= 1:
        return None
    # A pidfile outlives its process (a crash, a reboot) and PIDs are reused, by the sandbox too, which
    # can burn through them quickly. Only a process started with this very pidfile is ours.
    try:
        argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    except OSError:
        return None
    return pid if os.fsencode(str(pidfile)) in argv else None


def _stop_helper(pidfile: Path) -> None:
    pid = _helper_pid(pidfile)
    if pid is None:
        return
    deadline = time.monotonic() + 3  # helpers exit by themselves once the sandbox's processes are gone
    while time.monotonic() < deadline and _helper_pid(pidfile) == pid:
        time.sleep(0.1)
    if _helper_pid(pidfile) == pid:  # they may run as a subordinate UID: signal from inside the namespace
        run(["podman", "unshare", "kill", "-KILL", str(pid)], check=False)


def _read_log(path: Path) -> str:
    try:
        return safe_text(path.read_text(errors="replace"))
    except OSError:
        return ""


def start_connector(cfg: Config, pid: int) -> None:
    """Start the connector for the sandbox whose process is `pid` and wait until it serves."""
    _start_helper("connector", connector_script(),
                  ["--pid", str(pid), "--address", ABSTRACT_SOCKET, "--control", str(cfg.control_path),
                   "--pidfile", str(cfg.connector_pidfile)], cfg.connector_log, cfg.control_path)


def stop_connector(cfg: Config) -> None:
    _stop_helper(cfg.connector_pidfile)


# ----------------------------------------------------------------------------------- exec lock

def execlock_script() -> str:
    return importlib.resources.files("silo").joinpath("execlock.py").read_text()


def start_exec_supervisor(cfg: Config, directory: Path, launch: str | None = None) -> None:
    """Start the exec supervisor for a sandbox whose seccomp profile names `directory`'s socket.

    It has to listen before the container is created: the runtime hands it the notification
    descriptor while it sets the container up, and refuses to start the container if nobody answers.
    `launch` is the launch or probe run its refusals are recorded under.
    """
    cfg.audit_log.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    args = ["--listen", str(directory / EXEC_SOCKET), "--pidfile", str(directory / EXEC_PIDFILE),
            "--audit", str(cfg.audit_log), "--name", cfg.name]
    if launch:
        args += ["--launch", launch]
    if cfg.runtime.seccomp_action == "kill":
        args.append("--kill")
    _start_helper("exec supervisor", execlock_script(), args, directory / EXEC_LOG, directory / EXEC_SOCKET)


def execs_refused(directory: Path) -> int:
    """How many execve calls this sandbox's supervisor has refused so far."""
    # Lines carry the running number of the execve (the allowed first one included); after the first
    # hundred refusals the supervisor records only a sample, so the last number is the count.
    numbers = re.findall(r"^execlock: execve #(\d+) ", _read_log(directory / EXEC_LOG), re.M)
    return int(numbers[-1]) - 1 if numbers else 0


# --------------------------------------------------------------------------------------- lifecycle

def container_running(name: str) -> bool:
    res = run(["podman", "container", "inspect", "--format", "{{.State.Running}}", name], check=False)
    return res.returncode == 0 and res.stdout.strip() == "true"


def health(cfg: Config, timeout: float = 5) -> int | None:
    conn = None
    try:
        conn = UnixHTTPConnection(runtime_dialer(cfg), timeout=timeout)
        conn.request("GET", "/health")
        return conn.getresponse().status
    except Exception:  # noqa: BLE001 - a hostile runtime may answer with anything; that is "not healthy"
        return None
    finally:
        if conn is not None:
            conn.close()


def _tail_logs(name: str, lines: int = 30) -> str:
    res = run(["podman", "logs", "--tail", str(lines), name], check=False)
    return safe_text((res.stdout + res.stderr).strip())


def _exit_hint(cfg: Config) -> str:
    name = cfg.container_name
    res = run(["podman", "container", "inspect", "--format", "{{.State.ExitCode}} {{.State.OOMKilled}}", name],
              check=False)
    code, _, oom = res.stdout.strip().partition(" ")
    if oom == "true":
        return "killed by the kernel OOM killer: the model does not fit in runtime.memory"
    if code == str(SIGSYS_EXIT):
        return ("killed by seccomp (SIGSYS): the runtime used a syscall the profile denies. "
                'Set runtime.seccomp_action = "errno" to keep it running and find out which')
    if code == str(SIGKILL_EXIT) and exec_lock(cfg) and execs_refused(cfg.socket_dir):
        return ("killed by silo's exec lock: the runtime tried to execute another program. If the image's "
                "entrypoint is a wrapper that starts the real server, set runtime.exec_lock = false")
    if exec_lock(cfg) and execs_refused(cfg.socket_dir):
        return (f"exit code {code or 'unknown'}, after silo's exec lock refused an execve. If the image's "
                "entrypoint is a wrapper that starts the real server, set runtime.exec_lock = false")
    if code == str(SIGKILL_EXIT) and gvisor(cfg):
        return ("killed (SIGKILL): under gVisor that is what running out of runtime.memory looks like, "
                "because the limit covers the whole gVisor sandbox")
    return f"exit code {code or 'unknown'}"


def _remove(name: str) -> None:
    run(["podman", "rm", "--force", "--ignore", name], check=False)


def up(cfg: Config, verify: bool = True, full_verify: bool = False, now: dict | None = None,
       cov: evidence.Coverage | None = None, accept_probe_failures: bool = False) -> str:
    """Start the sandbox and return the launch ID that its audit lines carry.

    `now` and `cov` are the conditions and the probe coverage, if the caller already worked them out.
    A launch is refused when the newest probe record made under these exact conditions has a failed
    probe, unless `accept_probe_failures`. Every launch, refused and failed ones too, is recorded.
    """
    models_dir, model_file = cfg.require_model()
    if not (models_dir / model_file).is_file():
        raise LaunchError(f"model file not found: {models_dir / model_file}")
    if container_running(cfg.container_name):
        raise LaunchError(f"{cfg.container_name} is already running")
    now = now if now is not None else conditions(cfg)
    cov = cov if cov is not None else probe_coverage(cfg, now)
    launch_id = evidence.new_id("launch")

    def record(outcome: str, error: str | None = None) -> None:
        AuditLog(cfg.audit_log).write(evidence.launch_entry(
            name=cfg.name, launch_id=launch_id, conditions=now, cov=cov, outcome=outcome,
            accepted_failures=accept_probe_failures and cov.state == "failed", error=error))

    if cov.state == "failed" and not accept_probe_failures:
        record("refused", cov.summary())
        raise LaunchRefused(f"{cov.summary()}.\nThe sandbox would not be contained as claimed. Fix the cause and run "
                          "`silo probe` again, or start it anyway with `silo up --accept-probe-failures`, which "
                          "the audit log records.")
    _remove(cfg.container_name)  # a stopped container kept from the last run (for its logs)
    try:
        if verify:
            problems = intake.verify(models_dir, cfg.manifest_path, full=full_verify)
            if problems:
                shown = "\n  ".join(safe_text(p) for p in problems[:20])
                raise LaunchRefused(f"model directory does not match its manifest:\n  {shown}")
        require_image(cfg.runtime.image)
    except LaunchError as exc:
        record("refused", str(exc))
        raise
    prepare_run_dir(cfg)
    evidence.write_launch_file(cfg.socket_dir, launch_id)
    profile = prepare_seccomp(cfg, exec_dir=cfg.socket_dir if exec_lock(cfg) else None)
    mounts = [sandbox.Mount(models_dir, "/models", shared_label=True)]
    if gvisor(cfg):
        cfg.gvisor_socket_dir.mkdir(mode=0o700)
        os.chmod(cfg.gvisor_socket_dir, 0o777)  # until the runtime has bound its socket; then locked
        mounts.append(sandbox.Mount(cfg.gvisor_socket_dir, GVISOR_SOCKET_DIR_IN_CONTAINER, writable=True))
    args = sandbox.podman_run_args(
        cfg,
        name=cfg.container_name,
        image=cfg.runtime.image,
        command=server_command(cfg),
        seccomp_profile=profile,
        mounts=mounts,
        detach=True,
        gpu=cfg.runtime.gpu,
        umask="0000" if gvisor(cfg) else "0022",  # the host-side socket must be connectable by this user
        remove=False,  # keep logs of a failed start; `silo down` / the next `silo up` removes it
        oci_runtime=apparmor_runtime(cfg),
    )
    deadline = time.monotonic() + cfg.runtime.startup_timeout
    lock = GvisorSocketLock(cfg, deadline) if gvisor(cfg) else None
    if lock:
        lock.start()  # before the container exists, so it is already watching when the socket appears
    try:
        if exec_lock(cfg):
            start_exec_supervisor(cfg, cfg.socket_dir, launch_id)  # before the container: the runtime reports to it
        code, err = run_detached(scoped(cfg, args))
        if code != 0:
            raise LaunchError(f"podman run failed:\n{safe_text(err.strip())}")
        if not lock:
            try:
                start_connector(cfg, container_pid(cfg.container_name))
            except LaunchError:
                _raise_if_exited(cfg)  # a runtime that died at once is the news, not the connector missing it
                raise
        _wait_until_healthy(cfg, deadline, lock)
        record("healthy")  # inside the try: a launch that cannot be recorded is stopped
    except BaseException as exc:
        try:
            record("failed", f"{type(exc).__name__}: {safe_text(str(exc))}")
        except OSError:
            pass  # the audit log is what failed; stopping the sandbox matters more
        down(cfg)  # fail closed: nothing half-started is left behind
        raise
    return launch_id


def _raise_if_exited(cfg: Config) -> None:
    name = cfg.container_name
    if not container_running(name):
        raise LaunchError(f"{name} exited during startup ({_exit_hint(cfg)}):\n{_tail_logs(name)}") from None


def _wait_until_healthy(cfg: Config, deadline: float, lock: GvisorSocketLock | None = None) -> None:
    name = cfg.container_name
    last = None
    while time.monotonic() < deadline:
        _raise_if_exited(cfg)
        if lock and lock.error:
            raise lock.error
        if lock and not lock.locked.is_set():  # never talk to the socket before it is locked and checked
            lock.locked.wait(0.5)
            continue
        last = health(cfg)
        if last == 200:
            return
        time.sleep(0.5)
    raise LaunchError(f"model not healthy within {cfg.runtime.startup_timeout:.0f}s (last status {last}):\n"
                      f"{_tail_logs(name)}")


def _still_ours(pid: int | None, pidfile: Path) -> bool:
    """Whether the helper that was `pid` is still alive (its pidfile may already be gone)."""
    if pid is None:
        return False
    try:
        return os.fsencode(str(pidfile)) in Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    except OSError:
        return False


def _listening(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return True
    except OSError:
        return False


def down(cfg: Config) -> tuple[bool, list[str], list[str]]:
    """Stop the sandbox, then check that it stopped. Returns (was running, still running, notes).

    "Still running" lists every part of the sandbox that outlived the stop. The notes name what is
    not part of the sandbox but still holds a door open: a separate `silo gateway`, a probe run.
    The stop is recorded in the audit log under the launch it ends.
    """
    launch_id = evidence.read_launch_id(cfg.socket_dir)
    was_running = container_running(cfg.container_name)
    helpers = [("connector", cfg.connector_pidfile), ("exec supervisor", cfg.socket_dir / EXEC_PIDFILE)]
    pids = [(what, _helper_pid(pidfile), pidfile) for what, pidfile in helpers]
    if was_running:
        grace = GVISOR_STOP_GRACE if gvisor(cfg) else STOP_GRACE
        run(["podman", "stop", "--time", str(grace), cfg.container_name], check=False)
    _remove(cfg.container_name)
    stop_connector(cfg)
    _stop_helper(cfg.socket_dir / EXEC_PIDFILE)
    if cfg.socket_dir.exists() or cfg.socket_dir.is_symlink():
        _remove_dir(cfg.socket_dir)

    left = []
    if run(["podman", "container", "exists", cfg.container_name], check=False).returncode == 0:
        left.append(f"container {cfg.container_name}")
    left += [f"{what} (pid {pid})" for what, pid, pidfile in pids if _still_ours(pid, pidfile)]
    if cfg.socket_dir.exists() or cfg.socket_dir.is_symlink():
        left.append(f"runtime directory {cfg.socket_dir}")
    notes = []
    if container_running(f"{cfg.container_name}-probe"):
        notes.append(f"a probe sandbox, {cfg.container_name}-probe, is running: a `silo probe` in progress")
    if _listening(cfg.gateway.listen, cfg.gateway.port):
        notes.append(f"something still listens on {cfg.gateway.listen}:{cfg.gateway.port}. If it is a separate "
                     "`silo gateway`, it has no sandbox behind it and answers 503: stop that process too")
    if launch_id or was_running or left:
        entry = evidence.stop_entry(name=cfg.name, launch_id=launch_id, was_running=was_running, left=left)
        if notes:
            entry["notes"] = notes
        try:
            AuditLog(cfg.audit_log).write(entry)
        except OSError as exc:
            notes.append(f"the stop could not be recorded in {cfg.audit_log}: {exc}")
    return was_running, left, notes


def runtime_reachable(cfg: Config) -> bool:
    """Whether the runtime can be reached: the connector, or on gVisor the locked host-side socket."""
    if gvisor(cfg):
        try:
            st = os.lstat(cfg.gvisor_socket_dir)
        except OSError:
            return False
        locked = stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not st.st_mode & 0o022
        return locked and _is_socket(cfg.gvisor_socket_path)
    return connector_pid(cfg) is not None and _is_socket(cfg.control_path)


def exec_lock_state(cfg: Config) -> str:
    if gvisor(cfg):
        return "not available on gVisor"
    if not cfg.runtime.exec_lock:
        return "off (runtime.exec_lock = false)"
    return "on" if _helper_pid(cfg.socket_dir / EXEC_PIDFILE) else "on (supervisor not running)"


def status(cfg: Config) -> dict:
    running = container_running(cfg.container_name)
    reachable = runtime_reachable(cfg)
    return {
        "name": cfg.name,
        "container": cfg.container_name,
        "running": running,
        "kernel": f"gvisor ({cfg.runtime.gvisor_platform})" if gvisor(cfg) else "host",
        "socket": str(runtime_path(cfg)),
        "reached_through": "locked socket directory" if gvisor(cfg) else "connector",
        "reachable": reachable,
        "health": health(cfg) if running and reachable else None,
        "apparmor_profile": apparmor.PROFILE if not gvisor(cfg) and apparmor.profile_loaded() else None,
        "exec_lock": exec_lock_state(cfg),
        "execs_refused": execs_refused(cfg.socket_dir) if exec_lock(cfg) else None,
        "image": cfg.runtime.image,
        "seccomp_action": cfg.runtime.seccomp_action,
        "gateway": f"http://{cfg.gateway.listen}:{cfg.gateway.port}/v1",
        "scanner": cfg.gateway.scanner,
        "allow_tools": cfg.gateway.allow_tools,
        "tools": list(cfg.gateway.tools),
        "audit_log": str(cfg.audit_log),
    }


def logs(cfg: Config, follow: bool = False) -> int:
    """Print runtime logs with control characters escaped: GGUF metadata and prompts end up in them."""
    cmd = ["podman", "logs"] + (["--follow"] if follow else []) + [cfg.container_name]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        for raw in proc.stdout:
            sys.stdout.write(safe_text(raw.decode("utf-8", "replace")))
            sys.stdout.flush()
    except KeyboardInterrupt:
        proc.terminate()
    return proc.wait()


# ------------------------------------------------------------------------------------------ probes

def probe_script() -> str:
    return importlib.resources.files("silo.probes").joinpath("escape_probes.py").read_text()


def corroborate_exec_lock(results: list[dict], refusals: int) -> None:
    """Check the sandbox's own report of the exec lock against the supervisor's record on the host.

    The probe inside the sandbox says an execve was stopped. The supervisor outside it is the one
    that refuses, and it writes each refusal down. A PASS that the supervisor has no record of is
    not confirmed, so it becomes a WARN.
    """
    for item in results:
        if item["probe"] != "proc.exec_locked" or item["status"] != "PASS":
            continue
        if refusals > 0:
            item["detail"] += f"; silo's supervisor on the host recorded {refusals} refusal(s)"
        else:
            item["status"] = "WARN"
            item["detail"] += ("; but silo's supervisor on the host recorded no refusal, so the host side does "
                               "not confirm what the sandbox reported")


def probe(cfg: Config, baseline: bool = False, run_id: str | None = None) -> tuple[int, list[dict], int | None]:
    """Run the escape probes in a sandbox built exactly like the model runtime (or a stock container).

    Returns the exit status, the results, and how many execve calls the host-side supervisor
    refused (None when there is no supervisor). `run_id` tags those refusals in the audit log.
    """
    image = cfg.runtime.probe_image
    require_image(image)
    scratch = None
    if baseline:
        args = ["podman", "run", "--rm", "--interactive", "--pull=never", image, "python3", "-I", "-"]
    else:
        # The probe run's own runtime directory: its exec supervisor's files, never mounted anywhere.
        scratch = Path(tempfile.mkdtemp(prefix="probe-", dir=_private_root()))
        mounts = []
        if cfg.model.dir and cfg.model.dir.is_dir():
            mounts.append(sandbox.Mount(cfg.model.dir, "/models", shared_label=True))
        if gvisor(cfg):  # the steady state of the runtime's socket directory: shared, and locked
            shared = scratch / "sock"
            shared.mkdir()
            os.chmod(shared, 0o755)
            mounts.append(sandbox.Mount(shared, GVISOR_SOCKET_DIR_IN_CONTAINER, writable=True))
        locked = exec_lock(cfg)
        profile = prepare_seccomp(cfg, exec_dir=scratch if locked else None, probe=True)
        flags = [*(["--gpu"] if cfg.runtime.gpu != "none" else []), *(["--gvisor"] if gvisor(cfg) else []),
                 *([] if locked else ["--no-exec-lock"])]
        args = scoped(cfg, sandbox.podman_run_args(
            cfg, name=f"{cfg.container_name}-probe", image=image, command=["python3", "-I", "-", *flags],
            seccomp_profile=profile, mounts=mounts, interactive=True, memory="512m", gpu=cfg.runtime.gpu,
            oci_runtime=apparmor_runtime(cfg),
        ), memory="512m")
    refusals = None
    try:
        if scratch and exec_lock(cfg):
            start_exec_supervisor(cfg, scratch, run_id)
        res = subprocess.run(args, input=probe_script(), text=True, capture_output=True, timeout=300,
                             errors="replace")
    finally:
        if scratch:
            _stop_helper(scratch / EXEC_PIDFILE)
            if exec_lock(cfg):
                refusals = execs_refused(scratch)
            _remove_dir(scratch)
    results, summary = [], None
    for line in res.stdout.splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict):
            continue
        if "summary" in item:
            summary = item["summary"]
        elif {"probe", "status", "detail"} <= set(item):
            results.append({k: str(item[k]) for k in ("probe", "status", "detail")})
    if not isinstance(summary, dict):
        hint = ""
        if res.returncode == SIGSYS_EXIT:
            hint = " - the probe runner itself was killed by seccomp (SIGSYS)"
        elif res.returncode == 125:
            hint = " - podman could not start the container"
        raise LaunchError(f"probe run did not complete (exit {res.returncode}{hint}); "
                          f"{len(results)} results before it stopped\n{safe_text(res.stderr.strip()[-800:])}")
    if refusals is not None:
        corroborate_exec_lock(results, refusals)
    # Never trust the sandbox's own tally: count what was actually reported.
    return (1 if any(r["status"] == "FAIL" for r in results) else 0), results, refusals


# -------------------------------------------------------------------------------------- evidence

def _podman_info() -> dict:
    try:
        res = subprocess.run(["podman", "info", "--format", "json"], capture_output=True, text=True, timeout=30)
        info = json.loads(res.stdout) if res.returncode == 0 else {}
    except (OSError, subprocess.TimeoutExpired, ValueError):
        info = {}
    return info if isinstance(info, dict) else {}


def file_sha256(path: Path | None) -> str | None:
    if path is None:
        return None
    try:
        return "sha256:" + intake.sha256_file(path)
    except OSError:
        return None


def _lsm_state(security: dict) -> str:
    try:
        enforcing = Path("/sys/fs/selinux/enforce").read_text().strip() == "1"
    except OSError:
        enforcing = False
    if security.get("selinuxEnabled"):
        return "selinux enforcing" if enforcing else "selinux permissive"
    if apparmor.enabled():
        return f"apparmor {apparmor.PROFILE}" if apparmor.profile_loaded() else "apparmor without silo's profile"
    return "none"


def conditions(cfg: Config, probe_image: str | None = None) -> dict:
    """The conditions a probe result or a launch holds under, as this host reports them now.

    Values that cannot be read are None, and a None counts as a change (silo.evidence.differences).
    """
    info = _podman_info()
    host = info.get("host") if isinstance(info.get("host"), dict) else {}
    oci = host.get("ociRuntime") if isinstance(host.get("ociRuntime"), dict) else {}
    dist = host.get("distribution") if isinstance(host.get("distribution"), dict) else {}
    security = host.get("security") if isinstance(host.get("security"), dict) else {}
    version = info.get("version") if isinstance(info.get("version"), dict) else {}
    oci_version = oci.get("version")
    probe_ref = probe_image or cfg.runtime.probe_image
    manifest = None
    if cfg.manifest_path.is_file():
        try:
            created = json.loads(cfg.manifest_path.read_text()).get("created")
        except (OSError, ValueError, AttributeError):
            created = None
        manifest = {"path": str(cfg.manifest_path), "sha256": file_sha256(cfg.manifest_path), "created": created}
    return {
        "silo_version": __version__,
        "host": {
            "kernel": platform.release(),
            "arch": platform.machine(),
            "distribution": " ".join(str(dist[k]) for k in ("distribution", "version") if dist.get(k)) or None,
        },
        "podman": {
            "version": version.get("Version"),
            "oci_runtime": oci.get("name"),
            "oci_runtime_version": oci_version.splitlines()[0] if isinstance(oci_version, str) and oci_version else None,
            "rootless": security.get("rootless"),
        },
        "lsm": _lsm_state(security) if info else None,
        "sandbox": {
            "kernel": "gvisor" if gvisor(cfg) else "host",
            "gvisor_platform": cfg.runtime.gvisor_platform if gvisor(cfg) else None,
            "runsc_sha256": file_sha256(cfg.runtime.runsc) if gvisor(cfg) else None,
            "seccomp_action": cfg.runtime.seccomp_action,
            "seccomp_base": str(cfg.runtime.seccomp_base),
            "seccomp_base_sha256": file_sha256(cfg.runtime.seccomp_base),
            "exec_lock": exec_lock(cfg),
            "gpu": cfg.runtime.gpu,
        },
        "images": {
            "runtime": {"ref": cfg.runtime.image, "id": image_info(cfg.runtime.image).get("pin_by_id")},
            "probe": {"ref": probe_ref, "id": image_info(probe_ref).get("pin_by_id")},
        },
        "config": {"path": str(cfg.source) if cfg.source else None, "sha256": file_sha256(cfg.source)},
        "model_manifest": manifest,
        "gateway": {"scanner": cfg.gateway.scanner, "tools": tools_summary(cfg),
                    "listen": f"{cfg.gateway.listen}:{cfg.gateway.port}", "api_key": cfg.gateway.api_key_env is not None},
    }


def probe_records_dir(cfg: Config) -> Path:
    return evidence.records_dir(state_root(), cfg.name)


def probe_coverage(cfg: Config, now: dict) -> evidence.Coverage:
    return evidence.coverage(evidence.load_records(probe_records_dir(cfg)), now)


def _operator() -> dict:
    try:
        import pwd
        user = pwd.getpwuid(os.getuid()).pw_name
    except (ImportError, KeyError):
        user = str(os.getuid())
    return {"user": user, "host": socket.gethostname()}


def record_probe(cfg: Config, *, run_id: str, started: str, baseline: bool, results: list[dict],
                 refusals: int | None, probe_image: str | None = None, note: str | None = None) -> Path:
    """Keep a probe run as evidence: its results, and the conditions they were measured under."""
    record = evidence.probe_record(
        run_id=run_id, name=cfg.name, baseline=baseline, started=started,
        conditions=conditions(cfg, probe_image), results=results, operator=_operator(),
        refusals_on_host=refusals, note=note)
    return evidence.write_record(probe_records_dir(cfg), record)


def is_pinned(image: str) -> bool:
    """True if the reference names exact content: a registry digest or a full image ID."""
    return "@sha256:" in image or bool(_IMAGE_ID_RE.match(image))


def image_info(image: str) -> dict:
    """What the local store holds for a reference, and the two ways to pin it.

    A registry digest (`repo@sha256:...`) only exists for images that were pulled; `podman load`
    assigns a different one. The image ID is the hash of the image's own configuration, layer
    hashes included, and is the same wherever the image goes, so it is the pin that also works on a
    host that received its images as archives.
    """
    res = run(["podman", "image", "inspect", "--format", "{{.Id}}\t{{json .RepoDigests}}", image], check=False)
    if res.returncode != 0:
        return {"image": image, "present": False, "pinned": is_pinned(image)}
    image_id, _, digests = res.stdout.strip().partition("\t")
    try:
        digests = [d for d in json.loads(digests) or [] if isinstance(d, str)]
    except json.JSONDecodeError:
        digests = []
    pin = image_id if image_id.startswith("sha256:") else f"sha256:{image_id}"
    return {"image": image, "present": True, "pinned": is_pinned(image), "id": image_id,
            "pin_by_id": pin, "registry_digests": digests}


def images(cfg: Config) -> list[dict]:
    return [image_info(image) for image in dict.fromkeys([cfg.runtime.image, cfg.runtime.probe_image])]


def pull(cfg: Config, only: list[str] | None = None) -> list[dict]:
    """podman pull the runtime and probe images, or those of the two that `only` names."""
    for image in dict.fromkeys([cfg.runtime.image, cfg.runtime.probe_image]):
        if only is None or image in only:
            subprocess.run(["podman", "pull", image], check=True)
    return images(cfg)


_TAG_RE = re.compile(r"^[a-z0-9][A-Za-z0-9._/:@-]{0,254}$")


def pull_update(cfg: Config, ref: str) -> dict:
    """Pull a tag, run the escape probes, and leave `silo up` on the image it already launches.

    The tag is a side reference. When it is the tag named in silo.toml, it is pointed back at the
    previous image after the pull, and the new image is addressed only by the ID this returns.
    Launch never pulls: `--pull=never` is unchanged.
    """
    if is_pinned(ref):
        raise ConfigError("silo pull --update takes a tag. A pinned image does not move; "
                          "this command prints the new ID to paste into silo.toml.")
    if "@" in ref or not _TAG_RE.fullmatch(ref):
        raise ConfigError(f"silo pull --update: {ref!r} is not an image tag")
    roles = [name for name, image in (("runtime.image", cfg.runtime.image),
                                      ("runtime.probe_image", cfg.runtime.probe_image)) if image == ref]
    previous = None
    if roles:
        current = image_info(ref)
        previous = current["id"] if current.get("present") else None
    subprocess.run(["podman", "pull", ref], check=True)
    pulled = image_info(ref)
    if not pulled.get("present") or not pulled.get("id"):
        raise LaunchError(f"podman pull {ref} did not leave an image to inspect")
    restored = False
    if previous and previous != pulled["id"]:
        # Point the configured tag back before anything else launches it. The new image stays
        # addressable by its ID. If this fails, the pull has already moved the tag.
        try:
            subprocess.run(["podman", "tag", previous, ref], check=True)
        except subprocess.CalledProcessError as exc:
            raise LaunchError(
                f"podman pull moved {ref} onto a new image, and pointing the tag back at {previous} "
                f"failed ({exc.returncode}). Until `podman tag {previous} {ref}` succeeds, `silo up` "
                "launches the new image."
            ) from exc
        restored = True
    original = cfg.runtime.probe_image
    note = "ran inside the new image"
    run_id, started = evidence.new_id("probe"), evidence.now_utc()
    try:
        cfg.runtime.probe_image = pulled["pin_by_id"]
        try:
            rc, results, refusals = probe(cfg, run_id=run_id)
        except LaunchError:
            cfg.runtime.probe_image = original
            note = ("the new image cannot run the probe suite, so the probes ran in the configured "
                    "probe image. That checks the sandbox, not the contents of the new image.")
            rc, results, refusals = probe(cfg, run_id=run_id)
        used = cfg.runtime.probe_image
    finally:
        cfg.runtime.probe_image = original
    return {"ref": ref, "pin_by_id": pulled["pin_by_id"], "restored": restored,
            "roles": roles, "adopted": bool(roles) and not restored and not previous,
            "probe_note": note, "rc": rc, "results": results, "refusals": refusals,
            "run_id": run_id, "started": started, "probe_image": used}
