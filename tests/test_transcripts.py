import json
import os
import tempfile
import unittest

from agent_audit import transcripts

PROJECT = "C--demo"
SESSION = "11111111-2222-3333-4444-555555555555"


def rec(kind, content, ts, **extra):
    return {"type": kind, "timestamp": ts, "cwd": "C:/demo", "sessionId": SESSION,
            "message": {"role": kind, "content": content}, **extra}


def tool_use(tid, name, inp):
    return {"type": "tool_use", "id": tid, "name": name, "input": inp}


def tool_result(tid, text, err=False):
    return {"type": "tool_result", "tool_use_id": tid, "content": [{"type": "text", "text": text}],
            "is_error": err}


def write_jsonl(path, records):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


class TranscriptTest(unittest.TestCase):
    """Main agent spawns A and B; A spawns C (nested)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["AGENT_AUDIT_PROJECTS_DIR"] = self.tmp.name
        base = os.path.join(self.tmp.name, PROJECT)
        sub = os.path.join(base, SESSION, "subagents")
        write_jsonl(os.path.join(base, SESSION + ".jsonl"), [
            {"type": "custom-title", "customTitle": "بررسی لاگین", "sessionId": SESSION},
            rec("user", "fix the login bug", "2026-12-12T10:00:00Z"),
            rec("assistant", [tool_use("tA", "Agent", {"description": "find auth code", "prompt": "look"}),
                              tool_use("tB", "Task", {"description": "run tests", "prompt": "test"})],
                "2026-12-12T10:00:05Z"),
            # the same tool_use written twice must count once
            rec("assistant", [tool_use("tA", "Agent", {"description": "find auth code"})], "2026-12-12T10:00:05Z"),
            {"type": "api-request-blob", "message": {"role": "assistant",
                                                     "content": [tool_use("tZ", "Bash", {})]}},
            rec("user", [tool_result("tA", "auth is in login.py"), tool_result("tB", "2 failed", True)],
                "2026-12-12T10:02:00Z"),
            rec("assistant", [{"type": "text", "text": "Done."}], "2026-12-12T10:03:00Z"),
        ])
        write_jsonl(os.path.join(sub, "agent-aaa.jsonl"), [
            rec("user", "look", "2026-12-12T10:00:06Z", agentId="aaa", isSidechain=True),
            rec("assistant", [tool_use("r1", "Read", {"file_path": "login.py"}),
                              tool_use("tC", "Agent", {"description": "deep dive"})], "2026-12-12T10:00:07Z"),
            rec("user", [tool_result("r1", "code"), tool_result("tC", "found it")], "2026-12-12T10:01:00Z"),
            rec("assistant", [{"type": "text", "text": "auth is in login.py"}], "2026-12-12T10:01:30Z"),
        ])
        write_jsonl(os.path.join(sub, "agent-bbb.jsonl"), [
            rec("user", "test", "2026-12-12T10:00:06Z"),
        ])
        write_jsonl(os.path.join(sub, "agent-ccc.jsonl"), [
            rec("user", "deep dive", "2026-12-12T10:00:08Z"),
            rec("assistant", [tool_use("h1", "SubagentHandback", {"message": "found it via handback"})],
                "2026-12-12T10:00:50Z"),
        ])
        for aid, tid, depth in (("aaa", "tA", 1), ("bbb", "tB", 1), ("ccc", "tC", 2)):
            with open(os.path.join(sub, f"agent-{aid}.meta.json"), "w", encoding="utf-8") as f:
                json.dump({"agentType": "Explore", "description": f"agent {aid}",
                           "toolUseId": tid, "spawnDepth": depth}, f)

    def tearDown(self):
        os.environ.pop("AGENT_AUDIT_PROJECTS_DIR", None)
        self.tmp.cleanup()

    def test_tree(self):
        s = transcripts.load_session(PROJECT, SESSION)
        by_id = {a["id"]: a for a in s["agents"]}
        self.assertEqual(s["title"], "بررسی لاگین")
        self.assertEqual(by_id["aaa"]["parent"], "main")
        self.assertEqual(by_id["bbb"]["parent"], "main")
        self.assertEqual(by_id["ccc"]["parent"], "aaa")
        self.assertTrue(all(a.get("parent_known", True) for a in s["agents"]))

    def test_actions(self):
        s = transcripts.load_session(PROJECT, SESSION)
        main = s["agents"][0]
        tools = [i for i in main["items"] if i["kind"] == "tool"]
        self.assertEqual([t["id"] for t in tools], ["tA", "tB"])  # no duplicate, no api-request-blob
        self.assertEqual(tools[0]["spawned_agent"], "aaa")
        self.assertTrue(tools[1]["is_error"])
        self.assertEqual(main["error_count"], 1)
        aaa = next(a for a in s["agents"] if a["id"] == "aaa")
        self.assertEqual(aaa["prompt"], "look")
        self.assertEqual(aaa["result"], "auth is in login.py")
        self.assertEqual(aaa["tool_count"], 2)
        ccc = next(a for a in s["agents"] if a["id"] == "ccc")
        self.assertEqual(ccc["result"], "found it via handback")

    def test_list_and_path_safety(self):
        rows = transcripts.list_sessions()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["subagents"], 3)
        with self.assertRaises(ValueError):
            transcripts.load_session("..", SESSION)
        with self.assertRaises(ValueError):
            transcripts.load_session(PROJECT, "../../etc")


if __name__ == "__main__":
    unittest.main()
