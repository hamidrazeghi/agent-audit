"""Local read-only web viewer. Listens on 127.0.0.1 only."""

import json
import os
import socket
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from agent_audit import classify, db, transcripts

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

_cache = {}
_cache_lock = threading.Lock()


def _session(project, session_id):
    """Parsed session, cached until its transcript files change."""
    main_path, sub_dir = transcripts._session_paths(project, session_id)
    stamp = [os.path.getmtime(main_path), classify.rules_stamp()]  # re-label when rules change
    if os.path.isdir(sub_dir):
        stamp += sorted((e.name, e.stat().st_mtime) for e in os.scandir(sub_dir))
    key = (project, session_id)
    with _cache_lock:
        hit = _cache.get(key)
        if hit and hit[0] == stamp:
            return hit[1]
    data = transcripts.load_session(project, session_id)
    with _cache_lock:
        if len(_cache) > 20:
            _cache.clear()
        _cache[key] = (stamp, data)
    return data


def _hook_counts():
    try:
        conn = db.connect()
    except Exception:
        return {}
    try:
        return {r["session_id"]: r["n"] for r in db.session_ids(conn)}
    finally:
        conn.close()


class Handler(BaseHTTPRequestHandler):
    server_version = "agent-audit"

    def log_message(self, fmt, *args):  # keep the console quiet
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        if not isinstance(body, bytes):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        try:
            if url.path in ("/", "/index.html"):
                with open(os.path.join(STATIC, "index.html"), "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")
            if url.path == "/api/sessions":
                counts = _hook_counts()
                rows = transcripts.list_sessions()
                for r in rows:
                    r["hook_events"] = counts.get(r["session_id"], 0)
                return self._send(200, rows)
            if url.path == "/api/session":
                s = _session(q.get("project", ""), q.get("id", ""))
                agents = [{k: v for k, v in a.items() if k != "items"} for a in s["agents"]]
                return self._send(200, {**s, "agents": agents})
            if url.path == "/api/agent":
                s = _session(q.get("project", ""), q.get("session", ""))
                for a in s["agents"]:
                    if a["id"] == q.get("id"):
                        return self._send(200, a)
                return self._send(404, {"error": "agent not found"})
            if url.path == "/api/rules":
                return self._send(200, classify.rules_status())
            if url.path == "/api/events":
                conn = db.connect()
                try:
                    return self._send(200, db.events_for_session(conn, q.get("session", "")))
                finally:
                    conn.close()
            return self._send(404, {"error": "not found"})
        except (ValueError, FileNotFoundError) as e:
            return self._send(404, {"error": str(e)})
        except Exception as e:  # pragma: no cover
            return self._send(500, {"error": repr(e)})


class _Server(ThreadingHTTPServer):
    # On Windows SO_REUSEADDR lets a second server bind a port that is already
    # in use, silently splitting requests between them. Fail loudly instead.
    allow_reuse_address = os.name != "nt"
    daemon_threads = True

    def server_bind(self):
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def serve(port=8777, open_browser=True):
    try:
        httpd = _Server(("127.0.0.1", port), Handler)
    except OSError:
        print(f"Port {port} is already in use (is the viewer already running?). "
              f"Open http://127.0.0.1:{port}/ or start with --port <other>.", flush=True)
        raise SystemExit(1)
    url = f"http://127.0.0.1:{port}/"
    print(f"agent-audit viewer: {url}  (Ctrl+C to stop)", flush=True)
    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
