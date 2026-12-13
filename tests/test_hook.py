import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOK = os.path.join(ROOT, "agent_audit", "hook.py")


def run_hook(stdin_bytes, home):
    env = {**os.environ, "AGENT_AUDIT_HOME": home}
    start = time.perf_counter()
    p = subprocess.run([sys.executable, "-I", HOOK], input=stdin_bytes,
                       capture_output=True, env=env, cwd=tempfile.gettempdir())
    return p, time.perf_counter() - start


class HookTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def rows(self):
        conn = sqlite3.connect(os.path.join(self.home, "audit.db"))
        try:
            return conn.execute("SELECT event, tool_name, agent_id, payload FROM events").fetchall()
        finally:
            conn.close()

    def test_records_event_silently(self):
        event = {
            "session_id": "s1", "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": {"command": "echo سلام"}, "agent_id": "a1", "agent_type": "Explore",
            "cwd": "C:/x", "transcript_path": "C:/x/s1.jsonl",
        }
        p, _ = run_hook(json.dumps(event, ensure_ascii=False).encode("utf-8"), self.home)
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout, b"")
        self.assertEqual(p.stderr, b"")
        rows = self.rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][:3], ("PreToolUse", "Bash", "a1"))
        self.assertIn("سلام", rows[0][3])

    def test_bad_input_never_fails(self):
        p, _ = run_hook(b"this is not json", self.home)
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout, b"")
        self.assertEqual(p.stderr, b"")
        self.assertTrue(os.path.exists(os.path.join(self.home, "errors.log")))

    def test_large_output_is_clipped(self):
        event = {"session_id": "s1", "hook_event_name": "PostToolUse", "tool_name": "Read",
                 "tool_response": "x" * 50000}
        p, _ = run_hook(json.dumps(event).encode(), self.home)
        self.assertEqual(p.returncode, 0)
        payload = json.loads(self.rows()[0][3])
        self.assertLess(len(payload["tool_response"]), 4200)
        self.assertIn("clipped", payload["tool_response"])


if __name__ == "__main__":
    unittest.main()
