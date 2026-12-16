import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import atlasec  # noqa: E402


class AtlasecCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.prefix = Path(self.tmp.name) / "opt" / "atlasec"
        self.conf = self.prefix / "conf" / "atlasec.conf"
        self.app_dir = Path(__file__).resolve().parents[1]

    def tearDown(self):
        self.tmp.cleanup()

    def test_layout_and_config_test_flag(self):
        atlasec.ensure_layout(self.prefix, self.conf)
        self.assertTrue(self.conf.is_file())
        self.assertTrue((self.prefix / "conf" / "allow.txt").is_file())
        self.assertTrue((self.prefix / "data").is_dir())
        with patch.object(atlasec, "APP_DIR", self.app_dir):
            rc = atlasec.main(["-p", str(self.prefix), "-t"])
        self.assertEqual(rc, 0)

    def test_invalid_config_rejected(self):
        atlasec.ensure_layout(self.prefix, self.conf)
        # Invalid port
        self.conf.write_text("[server]\nbind = 127.0.0.1:99999\n", encoding="utf-8")
        with patch.object(atlasec, "APP_DIR", self.app_dir):
            self.assertEqual(atlasec.main(["-p", str(self.prefix), "-t"]), 1)
        # Unknown key
        self.conf.write_text("unknown_key = 1\n", encoding="utf-8")
        with patch.object(atlasec, "APP_DIR", self.app_dir):
            self.assertEqual(atlasec.main(["-p", str(self.prefix), "-t"]), 1)
        # Invalid allow.txt line
        self.conf.write_text(atlasec.default_conf_text(self.prefix), encoding="utf-8")
        (self.prefix / "conf" / "allow.txt").write_text("ftp example.org\n", encoding="utf-8")
        with patch.object(atlasec, "APP_DIR", self.app_dir):
            self.assertEqual(atlasec.main(["-p", str(self.prefix), "-t"]), 1)

    def test_parse_conf_values_and_env(self):
        atlasec.ensure_layout(self.prefix, self.conf)
        self.conf.write_text(
            '[server]\nbind = "0.0.0.0:5000"\nlocal_login = true\natlas_secure = off\n[checks]\natlas_checks = yes\n',
            encoding="utf-8",
        )
        cfg = atlasec.parse_conf(self.conf, self.prefix)
        self.assertEqual(cfg["bind"], "0.0.0.0:5000")
        self.assertEqual(cfg["local_login"], "1")
        self.assertEqual(cfg["atlas_secure"], "0")
        self.assertEqual(cfg["atlas_checks"], "1")
        env = atlasec.build_env(cfg, self.app_dir)
        self.assertEqual(env["ATLAS_STATE"], str(self.prefix / "data"))
        self.assertEqual(env["LOCAL_LOGIN"], "1")
        self.assertEqual(env["ATLAS_CHECKS"], "1")

    def test_cli_start_reload_stop_lifecycle(self):
        atlasec.ensure_layout(self.prefix, self.conf)
        # Pick an ephemeral free port for test
        import socket
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        text = atlasec.default_conf_text(self.prefix).replace("127.0.0.1:4186", f"127.0.0.1:{port}")
        self.conf.write_text(text, encoding="utf-8")
        env = os.environ.copy()
        env["ATLAS_INITIAL_PASSWORD"] = "TestInitPass1234"
        env["ATLASEC_HOME"] = str(self.prefix)
        env["ATLASEC_APP_DIR"] = str(self.app_dir)
        cli = [sys.executable, str(self.app_dir / "atlasec.py"), "-p", str(self.prefix)]
        try:
            start_res = subprocess.run([*cli, "start"], env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(start_res.returncode, 0, start_res.stdout + start_res.stderr)
            status_res = subprocess.run([*cli, "status"], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(status_res.returncode, 0, status_res.stdout + status_res.stderr)
            self.assertIn("HTTP 200", status_res.stdout)
            reload_res = subprocess.run([*cli, "-s", "reload"], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(reload_res.returncode, 0, reload_res.stdout + reload_res.stderr)
            status_after = subprocess.run([*cli, "status"], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(status_after.returncode, 0, status_after.stdout + status_after.stderr)
        finally:
            subprocess.run([*cli, "-s", "stop"], env=env, capture_output=True, text=True, timeout=15)


if __name__ == "__main__":
    unittest.main()
