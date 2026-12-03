"""silo setup: a config for one model file, then the checks `silo up` relies on, in order."""

import contextlib
import io
import json
import os
import stat
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

from silo import cli, config, doctor, runtime
from silo.config import ConfigError

GGUF = b"GGUF" + (3).to_bytes(4, "little") + b"\0" * 32  # a valid, empty GGUF v3
MODEL = "tiny-Q8_0.gguf"


class SetupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.home = self.tmp / "home"
        self.folder = self.home / "models" / "tiny"
        self.folder.mkdir(parents=True)
        (self.folder / MODEL).write_bytes(GGUF)
        env = {"HOME": str(self.home), "XDG_CONFIG_HOME": str(self.home / ".config"),
               "XDG_STATE_HOME": str(self.tmp / "state")}
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("SILO_CONFIG", None)
        self.default = self.home / ".config" / "silo" / "silo.toml"
        # The steps that need podman are stood in for. What each one is given is recorded.
        self.calls = []
        self.doctor = [doctor.Check("podman rootless", doctor.OK, "rootless"),
                       doctor.Check("model image", doctor.BAD, "not present"),
                       doctor.Check("model manifest", doctor.WARN, "no manifest yet"),
                       doctor.Check("cpu cap", doctor.WARN, "unset"),
                       doctor.Check("sysctl kernel.kptr_restrict", doctor.WARN, "= 0"),
                       doctor.Check("sysctl vm.memfd_noexec", doctor.WARN, "= 0")]
        self.present = {"ghcr.io/ggml-org/llama.cpp:server": False, "docker.io/library/python:3.13-slim": True}
        self.probe_rc = 0
        for target, fake in ((doctor, {"run_checks": self.fake_doctor}),
                             (runtime, {"images": self.fake_images, "pull": self.fake_pull}),
                             (cli, {"_probe": self.fake_probe})):
            for name, function in fake.items():
                patcher = mock.patch.object(target, name, side_effect=function)
                patcher.start()
                self.addCleanup(patcher.stop)

    def fake_doctor(self, cfg, sealed=None):
        self.calls.append(("doctor", cfg.name))
        return list(self.doctor)

    def fake_images(self, cfg):
        return [{"image": image, "present": present} for image, present in self.present.items()]

    def fake_pull(self, cfg, only=None):
        self.calls.append(("pull", tuple(only or ())))
        for image in only or self.present:
            self.present[image] = True
        return self.fake_images(cfg)

    def fake_probe(self, cfg, args):
        self.calls.append(("probe", cfg.name, args.baseline, args.quiet))
        return self.probe_rc

    def setup(self, *argv, model=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main([*argv, "setup", str(model or self.folder / MODEL)])
        return rc, out.getvalue(), err.getvalue()

    def steps(self):
        return [call[0] for call in self.calls]

    # ------------------------------------------------------------------------------------ the happy path

    def test_a_first_run_writes_the_config_and_runs_every_step_in_order(self):
        rc, out, err = self.setup()
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self.steps(), ["doctor", "pull", "probe"])
        self.assertEqual(self.calls[1], ("pull", ("ghcr.io/ggml-org/llama.cpp:server",)))  # only what is missing
        self.assertEqual(self.calls[2], ("probe", "default", False, True))
        cfg = config.load()
        self.assertEqual((cfg.name, cfg.model.dir, cfg.model.file), ("default", self.folder.resolve(), MODEL))
        self.assertEqual(stat.S_IMODE(self.default.stat().st_mode), 0o600)
        manifest = json.loads(cfg.manifest_path.read_text())
        self.assertEqual((manifest["root"], list(manifest["files"])), (str(self.folder.resolve()), [MODEL]))
        self.assertIn("downloading 1 container image(s) with podman pull", err)
        self.assertIn("docker.io/library/python:3.13-slim is already here", out)
        self.assertTrue(out.rstrip().endswith("Ctrl-C stops it."), out)
        self.assertIn("\n    silo up\n", out)

    def test_doctor_warnings_are_one_line_and_the_later_steps_own_their_checks(self):
        rc, out, _err = self.setup()
        self.assertEqual(rc, 0)
        self.assertIn("for later, to make it stricter: cpu cap, 2 kernel settings (sysctl). `silo doctor`", out)
        self.assertNotIn("not present", out)  # step 3 downloads it
        self.assertNotIn("no manifest yet", out)  # step 4 records it
        self.assertIn("1 check passed", out)

    def test_nothing_is_downloaded_when_both_images_are_here(self):
        self.present = dict.fromkeys(self.present, True)
        rc, out, err = self.setup()
        self.assertEqual(rc, 0)
        self.assertNotIn("pull", self.steps())
        self.assertNotIn("downloading", err)

    def test_a_second_run_changes_nothing_and_checks_the_recorded_fingerprint(self):
        self.assertEqual(self.setup()[0], 0)
        written = self.default.read_bytes()
        manifest = config.load().manifest_path
        recorded = manifest.read_bytes()
        rc, out, _err = self.setup()
        self.assertEqual(rc, 0, out)
        self.assertIn("already names this model. It is left as it is.", out)
        self.assertIn("matches the fingerprint recorded", out)
        self.assertEqual((self.default.read_bytes(), manifest.read_bytes()), (written, recorded))

    def test_a_folder_that_changed_after_it_was_recorded_is_not_recorded_again(self):
        self.assertEqual(self.setup()[0], 0)
        recorded = config.load().manifest_path.read_bytes()
        (self.folder / "extra.json").write_text("{}")
        self.calls.clear()
        rc, out, _err = self.setup()
        self.assertEqual(rc, 1)
        self.assertIn("unmanifested file: extra.json", out)
        self.assertIn("record it again with `silo intake`", out)
        self.assertIn("stopped at step 4 of 5 (the model folder)", out)
        self.assertEqual(config.load().manifest_path.read_bytes(), recorded)
        self.assertNotIn("probe", self.steps())

    # ---------------------------------------------------------------------------- stopping at a failure

    def test_a_host_problem_stops_before_anything_is_downloaded(self):
        self.doctor.append(doctor.Check("SELinux", doctor.BAD, "enabled but permissive", "sudo setenforce 1"))
        rc, out, _err = self.setup()
        self.assertEqual(rc, 1)
        self.assertEqual(self.steps(), ["doctor"])
        self.assertIn("enabled but permissive", out)
        self.assertIn("sudo setenforce 1", out)
        self.assertIn("stopped at step 2 of 5 (this computer)", out)
        self.assertIn(f"\n    silo setup ~/models/tiny/{MODEL}\n", out)
        self.assertTrue(self.default.is_file())  # the config stays; the next run finds it

    def test_a_failed_download_stops_with_status_2(self):
        def broken(cfg, only=None):
            raise subprocess.CalledProcessError(125, ["podman", "pull", "x"])
        runtime.pull.side_effect = broken
        rc, _out, err = self.setup()
        self.assertEqual(rc, 2)
        self.assertIn("command failed (125): podman pull", err)
        self.assertFalse(config.load().manifest_path.exists())

    def test_a_failed_probe_stops_and_says_so(self):
        self.probe_rc = 1
        rc, out, _err = self.setup()
        self.assertEqual(rc, 1)
        self.assertIn("stopped at step 5 of 5 (the escape probes)", out)
        self.assertNotIn("Ready.", out)

    # -------------------------------------------------------------------------------- what is refused

    def test_a_folder_with_other_files_is_refused_before_anything_is_written(self):
        downloads = self.home / "Downloads"
        downloads.mkdir()
        (downloads / MODEL).write_bytes(GGUF)
        (downloads / "receipt.pdf").write_bytes(b"%PDF-1.7")
        (downloads / "install.sh").write_text("echo hi\n")
        rc, out, _err = self.setup(model=downloads / MODEL)
        self.assertEqual(rc, 1)
        self.assertIn("holds other files as well (2 that silo would refuse)", out)
        self.assertIn("install.sh", out)
        self.assertIn("mkdir -p ~/models/tiny-Q8_0\n", out)
        self.assertIn(f"mv ~/Downloads/{MODEL} ~/models/tiny-Q8_0/\n", out)
        self.assertIn(f"silo setup ~/models/tiny-Q8_0/{MODEL}\n", out)
        self.assertEqual(self.calls, [])
        self.assertFalse(self.default.exists())

    def test_the_home_folder_is_never_the_model_folder(self):
        (self.home / MODEL).write_bytes(GGUF)
        rc, out, _err = self.setup(model=self.home / MODEL)
        self.assertEqual(rc, 1)
        self.assertIn("too broad", out)
        self.assertIn("silo never mounts your home folder", out)
        self.assertFalse(self.default.exists())

    def test_links_other_formats_and_missing_files_are_refused(self):
        link = self.folder / "link.gguf"
        link.symlink_to(self.folder / MODEL)
        (self.folder / "notes.txt").write_text("x")
        for model, words in ((link, "symbolic link"), (self.folder / "notes.txt", "takes a .gguf file"),
                             (self.folder / "absent.gguf", "no such file"), (self.folder, "not a file")):
            with self.subTest(model=model.name):
                rc, _out, err = self.setup(model=model)
                self.assertEqual(rc, 2)
                self.assertIn(words, err)
        self.assertFalse(self.default.exists())

    def test_a_model_that_fails_the_check_is_refused(self):
        (self.folder / MODEL).write_bytes(b"GGUF" + (99).to_bytes(4, "little") + b"\0" * 32)
        rc, out, _err = self.setup()
        self.assertEqual(rc, 1)
        self.assertIn("did not pass the model check, so nothing was written", out)
        self.assertFalse(self.default.exists())

    def test_an_existing_config_for_another_model_is_never_changed(self):
        self.default.parent.mkdir(parents=True)
        other = self.home / "models" / "other"
        other.mkdir()
        text = f'[model]\ndir = "{other}"\nfile = "o.gguf"\n'
        self.default.write_text(text)
        rc, out, _err = self.setup()
        self.assertEqual(rc, 1)
        self.assertEqual(self.default.read_text(), text)
        self.assertIn(f"already exists and names {other / 'o.gguf'}", out)
        self.assertIn(f'    dir = "{self.folder.resolve()}"\n    file = "{MODEL}"', out)
        self.assertIn(f"silo --config ~/.config/silo/tiny-q8_0.toml setup ~/models/tiny/{MODEL}", out)
        self.assertEqual(self.calls, [])

    def test_a_link_where_the_config_would_go_is_not_followed(self):
        self.default.parent.mkdir(parents=True)
        elsewhere = self.tmp / "elsewhere.toml"
        self.default.symlink_to(elsewhere)  # points nowhere yet
        rc, _out, err = self.setup()
        self.assertEqual(rc, 2, err)
        self.assertFalse(elsewhere.exists())

    # ------------------------------------------------------------------------ other configs, other names

    def test_a_named_config_gets_a_name_of_its_own(self):
        target = self.tmp / "conf" / "My Qwen.toml"
        rc, out, _err = self.setup("--config", str(target))
        self.assertEqual(rc, 0, out)
        cfg = config.load(target)
        self.assertEqual(cfg.name, "my-qwen")
        self.assertEqual(self.calls[-1], ("probe", "my-qwen", False, True))
        self.assertIn(f"silo --config '{target}' up", out)
        self.assertFalse(self.default.exists())

    def test_silo_config_in_the_environment_is_where_the_config_goes(self):
        target = self.tmp / "env.toml"
        with mock.patch.dict(os.environ, {"SILO_CONFIG": str(target)}):
            rc, out, _err = self.setup()
        self.assertEqual(rc, 0, out)
        self.assertEqual(config.load(target).name, "env")
        self.assertIn("\n    silo up\n", out)  # $SILO_CONFIG is still set when they run it

    def test_names(self):
        self.assertEqual(config.name_for(self.default), "default")
        for stem, name in (("qwen", "qwen"), ("My Model!", "my-model-"), ("--x", "x"), ("日本", "model"),
                           ("a" * 80, "a" * 63)):
            with self.subTest(stem=stem):
                self.assertEqual(config.name_for(self.tmp / f"{stem}.toml"), name)
                config.validate(config.Config(name=config.name_for(self.tmp / f"{stem}.toml")))

    def test_any_folder_name_is_written_so_that_it_reads_back(self):
        for name in ('quote " and \\ back', "tab\there", "é 日本 👨‍👩‍👧", "dollar $HOME `x`"):
            with self.subTest(name=name):
                target = self.tmp / "rt" / f"{abs(hash(name))}.toml"
                cfg = config.Config(name="rt", model=config.ModelConfig(dir=self.tmp / name, file=MODEL))
                config.write_new(target, cfg)
                data = tomllib.loads(target.read_text())
                self.assertEqual((data["model"]["dir"], data["model"]["file"]), (str(self.tmp / name), MODEL))
                with self.assertRaises(FileExistsError):
                    config.write_new(target, cfg)

    def test_a_control_character_in_the_path_is_refused(self):
        with self.assertRaises(ConfigError):
            cli._setup_model_path(str(self.folder / "a\nb.gguf"))


if __name__ == "__main__":
    unittest.main()
