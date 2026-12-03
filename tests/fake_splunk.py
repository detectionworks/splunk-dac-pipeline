"""A tiny HTTP server that imitates the Splunk saved-search REST endpoints."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

TOKEN = "test-token"


class FakeSplunk:
    def __init__(self):
        # name -> {"app": str, "content": dict}
        self.searches: dict[str, dict] = {}
        self.requests: list[tuple[str, str]] = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # keep test output quiet
                pass

            def _send(self, status, body):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _route(self):
                fake.requests.append((self.command, self.path))
                if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                    self._send(
                        401,
                        {"messages": [{"type": "WARN", "text": "call not properly authenticated"}]},
                    )
                    return None
                url = urlparse(self.path)
                parts = url.path.strip("/").split("/")
                # servicesNS/<owner>/<app>/saved/searches[/<name>]
                if parts[:1] != ["servicesNS"] or parts[3:5] != ["saved", "searches"]:
                    self._send(404, {"messages": [{"type": "ERROR", "text": "not found"}]})
                    return None
                app = parts[2]
                name = unquote(parts[5]) if len(parts) > 5 else None
                return app, name, parse_qs(url.query)

            def _form(self):
                length = int(self.headers.get("Content-Length") or 0)
                return {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}

            def do_GET(self):
                routed = self._route()
                if routed is None:
                    return
                _app, _name, query = routed
                if query.get("output_mode") != ["json"]:
                    self._send(400, {"messages": [{"type": "ERROR", "text": "want json"}]})
                    return
                entries = [
                    {"name": n, "acl": {"app": s["app"]}, "content": s["content"]}
                    for n, s in fake.searches.items()
                ]
                self._send(200, {"entry": entries})

            def do_POST(self):
                routed = self._route()
                if routed is None:
                    return
                app, name, _ = routed
                form = self._form()
                form.pop("output_mode", None)
                if name is None:
                    new_name = form.pop("name")
                    if new_name in fake.searches:
                        self._send(409, {"messages": [{"type": "ERROR", "text": "already exists"}]})
                        return
                    fake.searches[new_name] = {"app": app, "content": form}
                    self._send(201, {"entry": [{"name": new_name}]})
                elif name in fake.searches:
                    if "name" in form:
                        self._send(
                            400, {"messages": [{"type": "ERROR", "text": "name not allowed"}]}
                        )
                        return
                    fake.searches[name]["content"].update(form)
                    self._send(200, {"entry": [{"name": name}]})
                else:
                    self._send(
                        404, {"messages": [{"type": "ERROR", "text": "Could not find object"}]}
                    )

            def do_DELETE(self):
                routed = self._route()
                if routed is None:
                    return
                _app, name, _ = routed
                if name in fake.searches:
                    del fake.searches[name]
                    self._send(200, {"entry": []})
                else:
                    self._send(
                        404, {"messages": [{"type": "ERROR", "text": "Could not find object"}]}
                    )

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
