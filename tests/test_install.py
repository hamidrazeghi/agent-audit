import glob
import json
import os
import tempfile
import unittest

from agent_audit import install

EXISTING = {
    "hooks": {
        "PreToolUse": [{"matcher": "Grep|Glob|Bash",
                        "hooks": [{"type": "command", "command": "C:/other/tool.exe", "timeout": 5}]}],
        "SessionStart": [{"matcher": "startup",
                          "hooks": [{"type": "command", "command": "C:/other/tool.exe"}]}],
    },
    "enabledPlugins": {"x@y": True},
}


class InstallTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "settings.json")
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(EXISTING, f)
        os.environ["AGENT_AUDIT_SETTINGS"] = self.path

    def tearDown(self):
        os.environ.pop("AGENT_AUDIT_SETTINGS", None)
        self.tmp.cleanup()

    def load(self):
        with open(self.path, encoding="utf-8") as f:
            return json.load(f)

    def test_install_keeps_existing_and_is_idempotent(self):
        install.install()
        install.install()
        s = self.load()
        self.assertEqual(s["enabledPlugins"], {"x@y": True})
        self.assertEqual(s["hooks"]["PreToolUse"][0], EXISTING["hooks"]["PreToolUse"][0])
        ours = [g for g in s["hooks"]["PreToolUse"] if any(install._is_ours(h) for h in g["hooks"])]
        self.assertEqual(len(ours), 1)
        for event in install.EVENTS:
            self.assertIn(event, s["hooks"])
        self.assertTrue(install.is_installed())
        self.assertTrue(glob.glob(self.path + ".bak-*"))

    def test_uninstall_restores(self):
        install.install()
        install.uninstall()
        self.assertEqual(self.load(), EXISTING)
        self.assertFalse(install.is_installed())


if __name__ == "__main__":
    unittest.main()
