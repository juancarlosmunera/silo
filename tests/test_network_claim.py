"""silo's own code reaches outside the machine in three places, and each is a command you ask for.

  * `silo pull` (and `silo pull --update`) has Podman download the container images, and so does
    `silo setup` for an image that is not here yet;
  * `silo doctor --sealed` sends connection attempts to public addresses, to prove they fail;
  * `silo probe --baseline` runs the probes in a stock container, which has a network and uses it.

There is no telemetry and no update check, and the README says so. These tests read the source and
fail when it gains another way out, so that sentence cannot quietly become false. A change that
trips them belongs in the README first, and then here.

This is a tripwire for honest changes, not a proof: code that wanted to hide a connection could
reach libc through ctypes, or start a program this file does not know about.
"""

import ast
import unittest
from pathlib import Path
from unittest import mock

from silo import cli, doctor

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "silo"

# Standard-library modules that can open a connection. `urllib.parse` and `ipaddress` only handle
# text, so they are not listed.
NETWORK_MODULES = ("socket", "ssl", "http", "urllib.request", "urllib.error", "urllib.robotparser", "ftplib",
                   "smtplib", "poplib", "imaplib", "telnetlib", "nntplib", "xmlrpc", "socketserver", "asyncio",
                   "webbrowser", "wsgiref", "multiprocessing.connection")

# Every module that may import one of them, and why.
EXPECTED_IMPORTS = {
    "connector.py": {"socket"},  # AF_UNIX only: the runtime's socket, inside the sandbox's namespace
    "execlock.py": {"socket"},  # AF_UNIX only: the exec supervisor's listener
    "gateway.py": {"http.client", "http.server", "socket"},  # listens where the config says, dials a UNIX socket
    "doctor.py": {"socket"},  # the egress attempts of `silo doctor --sealed`
    "runtime.py": {"socket"},  # is the gateway port still open after `silo down`; the hostname in a probe record
    "probes/escape_probes.py": {"socket"},  # runs inside the sandbox, or in the baseline container
}

# Functions that open a socket that is not AF_UNIX, resolve a name, or connect by address.
EXPECTED_OUTBOUND = {
    ("doctor.py", "_tcp"), ("doctor.py", "_udp_dns"), ("doctor.py", "_icmp"), ("doctor.py", "_system_resolver"),
    ("runtime.py", "_listening"),  # the gateway's own listen address
}
EGRESS_HELPERS = {"_tcp", "_udp_dns", "_icmp", "_system_resolver"}

# Programs that fetch things. None of them may appear as an argument-vector word.
FETCHERS = {"curl", "wget", "git", "ssh", "scp", "sftp", "rsync", "nc", "ncat", "pip", "pip3", "dnf", "yum",
            "apt", "apt-get", "skopeo", "buildah", "docker"}


def _modules() -> dict[str, ast.Module]:
    return {str(path.relative_to(SRC)): ast.parse(path.read_text(), filename=str(path))
            for path in sorted(SRC.rglob("*.py"))}


PACKAGES = ("urllib", "multiprocessing")  # harmless themselves, with a submodule that is not


def _is_network(module: str) -> bool:
    return any(module == name or module.startswith(name + ".") for name in NETWORK_MODULES)


def _imports(tree: ast.Module) -> set[str]:
    """The network-capable modules a file imports, at any depth, spelled as the module's name."""
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            # `import urllib` alone is reported too: nothing in silo needs the bare package
            names = [alias.name for alias in node.names]
            found.update(name for name in names if name in PACKAGES)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            # `from http.server import X` names http.server; `from urllib import request` names urllib.request
            names = [node.module] if _is_network(node.module) else \
                [f"{node.module}.{alias.name}" for alias in node.names]
        else:
            continue
        found.update(name for name in names if _is_network(name))
    return found


def _enclosing(tree: ast.Module) -> dict[int, str]:
    """id(node) -> the outermost function that contains it ('<module>' at top level).

    A helper nested in a function, such as a thread body, counts as part of that function.
    """
    owner: dict[int, str] = {}

    def visit(node: ast.AST, name: str) -> None:
        for child in ast.iter_child_nodes(node):
            inner = name
            if name == "<module>" and isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                inner = child.name
            owner[id(child)] = inner
            visit(child, inner)

    visit(tree, "<module>")
    return owner


def _socket_attr(node: ast.AST) -> str | None:
    """'socket.X' as written in the source -> 'X'."""
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "socket":
        return node.attr
    return None


def _is_unix_socket_call(call: ast.Call) -> bool:
    """socket.socket(socket.AF_UNIX, ...), or a socket built around a descriptor that already exists."""
    if any(keyword.arg == "fileno" for keyword in call.keywords):
        return True
    return bool(call.args) and _socket_attr(call.args[0]) == "AF_UNIX"


def _outbound_sites(tree: ast.Module) -> set[str]:
    owner = _enclosing(tree)
    sites = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _socket_attr(node.func)
        if name in ("create_connection", "create_server", "getaddrinfo", "gethostbyname", "gethostbyname_ex"):
            sites.add(owner[id(node)])
        elif name == "socket" and not _is_unix_socket_call(node):
            sites.add(owner[id(node)])
    return sites


def _argv_lists(tree: ast.Module):
    """Every list literal that starts with a string constant: how silo writes an argument vector."""
    owner = _enclosing(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.List) and node.elts and isinstance(node.elts[0], ast.Constant) \
                and isinstance(node.elts[0].value, str):
            words = [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            yield owner[id(node)], words


class NetworkClaimTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.modules = _modules()

    def test_only_the_known_modules_import_networking(self):
        found = {name: _imports(tree) for name, tree in self.modules.items()}
        self.assertEqual({name: mods for name, mods in found.items() if mods}, EXPECTED_IMPORTS)

    def test_the_connector_and_the_exec_supervisor_open_unix_sockets_only(self):
        for name in ("connector.py", "execlock.py"):
            self.assertEqual(_outbound_sites(self.modules[name]), set(), name)

    def test_the_gateway_opens_no_socket_of_its_own(self):
        # It listens through http.server, on gateway.listen, and reaches the runtime through the
        # connector's dial function. A socket.socket() here would be a new path in or out.
        calls = [node for node in ast.walk(self.modules["gateway.py"])
                 if isinstance(node, ast.Call) and _socket_attr(node.func) is not None]
        self.assertEqual(calls, [])

    def test_outbound_calls_are_where_the_readme_says(self):
        found = {(name, site) for name, tree in self.modules.items() if name != "probes/escape_probes.py"
                 for site in _outbound_sites(tree)}
        self.assertEqual(found, EXPECTED_OUTBOUND)

    def test_egress_helpers_are_used_by_the_sealed_checks_only(self):
        tree = self.modules["doctor.py"]
        owner = _enclosing(tree)
        users = {owner[id(node)] for node in ast.walk(tree)
                 if isinstance(node, ast.Name) and node.id in EGRESS_HELPERS}
        self.assertEqual(users, {"sealed_checks"})
        elsewhere = [name for name, other in self.modules.items() if name != "doctor.py"
                     for node in ast.walk(other)
                     if isinstance(node, ast.Attribute) and node.attr in EGRESS_HELPERS]
        self.assertEqual(elsewhere, [])

    def test_sealed_checks_are_referenced_from_the_doctor_command_only(self):
        users = {(name, _enclosing(tree)[id(node)]) for name, tree in self.modules.items()
                 for node in ast.walk(tree)
                 if (isinstance(node, ast.Attribute) and node.attr == "sealed_checks")
                 or (isinstance(node, ast.Name) and node.id == "sealed_checks")}
        self.assertEqual(users, {("cli.py", "cmd_doctor")})

    def test_plain_doctor_sends_nothing(self):
        podman = doctor.Check("podman", doctor.BAD, "not installed")  # ends the command before any probe lookup
        for argv, expected in ((["doctor"], 0), (["doctor", "--sealed"], 1)):
            with mock.patch.object(doctor, "run_checks", return_value=[podman]), \
                    mock.patch.object(doctor, "sealed_checks", return_value=[]) as sealed, \
                    mock.patch("builtins.print"):
                self.assertEqual(cli.main(argv), 1)
            self.assertEqual(sealed.call_count, expected, argv)

    def test_podman_pulls_only_in_the_pull_command(self):
        pulls = {(name, site) for name, tree in self.modules.items()
                 for site, words in _argv_lists(tree) if words[:2] == ["podman", "pull"]}
        self.assertEqual(pulls, {("runtime.py", "pull"), ("runtime.py", "pull_update")})

    def test_image_downloads_are_started_by_the_pull_and_setup_commands_only(self):
        users = {(name, _enclosing(tree)[id(node)], node.attr) for name, tree in self.modules.items()
                 for node in ast.walk(tree)
                 if isinstance(node, ast.Attribute) and node.attr in ("pull", "pull_update")
                 and isinstance(node.value, ast.Name) and node.value.id == "runtime"}
        self.assertEqual(users, {("cli.py", "cmd_pull", "pull"), ("cli.py", "cmd_pull_update", "pull_update"),
                                 ("cli.py", "_setup_images", "pull")})

    def test_every_podman_run_forbids_pulling(self):
        runs = [(name, site, words) for name, tree in self.modules.items()
                for site, words in _argv_lists(tree) if words[:2] == ["podman", "run"]]
        self.assertTrue(runs)
        for name, site, words in runs:
            self.assertIn("--pull=never", words, f"{name}:{site}")

    def test_no_program_that_fetches_is_started(self):
        started = {(name, site, words[0]) for name, tree in self.modules.items()
                   for site, words in _argv_lists(tree) if words[0] in FETCHERS}
        self.assertEqual(started, set())

    def test_the_vm_script_downloads_nothing(self):
        # `silo-vm create` takes an image the user already has. Comments may mention tools by name.
        code = [line.split("#", 1)[0] for line in (ROOT / "bin" / "silo-vm").read_text().splitlines()]
        for tool in ("curl", "wget"):
            self.assertFalse(any(tool in line.split() for line in code), tool)


if __name__ == "__main__":
    unittest.main()
