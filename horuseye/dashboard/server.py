"""The dashboard's web server: standard library, this computer only.

Security model
  * Listens on 127.0.0.1 and nothing else; there is no option to change that.
    To use it from another computer, forward the port over SSH.
  * Every run has a random key. The link printed at start carries it once and it
    becomes an HttpOnly, SameSite=Strict cookie, so other local users and other
    websites can't read the data.
  * The Host header must be a loopback name (stops DNS rebinding), and changes
    need a JSON or upload request from our own page.
  * The page loads nothing from outside, enforced by its Content-Security-Policy.
"""
from __future__ import annotations

import gzip
import hmac
import json
import os
import secrets
import socket
import tempfile
import time
import traceback
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List
from urllib.parse import parse_qs, quote, urlsplit

from horuseye import __version__
from horuseye.core import status as status_mod
from horuseye.core.principals import norm
from horuseye.dashboard import queries
from horuseye.dashboard.store import Store, StoreError, _Quiet

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
FILES = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"),
         "/app.css": ("app.css", "text/css; charset=utf-8")}
MAX_UPLOAD = 2 * 1024 ** 3
MAX_JSON = 2 * 1024 ** 2
CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
       "connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")


class Api:
    """The requests the page can make. Each method returns something JSON can hold."""

    def __init__(self, store: Store):
        self.store = store

    # ── Reading ──────────────────────────────────────────────────────────────
    def get_state(self, q):
        return {"version": __version__, "collections": self.store.list(), "queries": queries.catalog(),
                "filters": queries.filters(), "folder": self.store.root}

    def get_meta(self, q):
        return self.store.meta(q.get("c", ""))

    def _w(self, q):
        return self.store.workspace(q.get("c", ""))

    def get_overview(self, q):
        w = self._w(q)
        return dict(w.overview(), history=self.store.history(w.data["domain"]))

    def get_search(self, q):
        return self._w(q).search(q.get("q", ""), q.get("kind", ""))

    def get_node(self, q):
        d = self._w(q).details(q.get("id", ""))
        if d is None:
            raise StoreError("This object isn't in the collection.")
        return d

    def get_section(self, q):
        return self._w(q).section(q.get("id", ""), q.get("key", ""), max(0, int(q.get("offset", 0) or 0)), 100, q.get("q", ""))

    def get_expand(self, q):
        return self._w(q).expand(q.get("id", ""))

    def get_edge(self, q):
        d = self._w(q).relationship(q.get("id", ""))
        if d is None:
            raise StoreError("This relationship isn't in the collection.")
        return d

    def get_path(self, q):
        r = self._w(q).path(q.get("from", ""), q.get("to", ""), [s for s in q.get("skip", "").split(",") if s],
                            q.get("remote") == "1")
        if r.get("error"):
            raise StoreError(r["error"])
        return r

    def get_query(self, q):
        r = queries.run(self._w(q), q.get("id", ""))
        if r is None:
            raise StoreError("Unknown question.")
        return r

    def get_directory(self, q):
        kind = q.get("kind", "user")
        if kind not in ("user", "group"):
            raise StoreError("Choose users or groups.")
        return {"kind": kind, "rows": self._w(q).directory(kind)}

    def get_findings(self, q):
        w = self._w(q)
        return {"findings": w.findings_view(), "status": w.status_summary}

    def get_finding(self, q):
        f = self._w(q).finding(q.get("id", ""))
        if f is None:
            raise StoreError("This finding is no longer in the collection.")
        return f

    def get_plans(self, q):
        w = self._w(q)
        return {"plans": w.plans([w.obj[n]["name"] for n in sorted(w.owned) if n in w.obj]), "owned": len(w.owned)}

    def get_marks(self, q):
        w = self._w(q)
        m = self.store.marks(w.data["domain"])
        return {"owned": [w.node(norm(n)) for n in m["owned"]], "tier0": [w.node(norm(n)) for n in m["tier0"]],
                "keep": m["keep"], "searches": m["searches"]}

    def get_compare(self, q):
        from horuseye.core.diff import diff_exposure, diff_findings, diff_routes
        new, old = self._w(q), self.store.workspace(q.get("with", ""))
        if new.data["domain"] != old.data["domain"]:
            raise StoreError("The two collections are from different domains.")
        f = diff_findings(old.findings, new.findings)
        routes = [[w.g.describe(p) for p in w.g.shortest_paths(max_paths=20)] for w in (old, new)]
        r = diff_routes(*routes)
        have, had = set(new._rel), set(old._rel)
        return {"old": {"name": self.store.meta(q["with"])["name"], "date": old.collected},
                "new": {"name": self.store.meta(q["c"])["name"], "date": new.collected},
                "exposure": diff_exposure(old.exposure, new.exposure),
                "findings": {k: [new._finding_row(x) for x in v] for k, v in f.items()},
                "routes": {k: [{"label": p.get("label"), "hops": p.get("hops")} for p in v] for k, v in r.items()
                           if isinstance(v, list)},
                "relationships": {"added": len(have - had), "removed": len(had - have)}}

    # ── Changing ─────────────────────────────────────────────────────────────
    def post_find(self, b):
        try:
            return queries.find(self._w(b), b)
        except ValueError as e:
            raise StoreError(str(e))

    def post_whatif(self, b):
        return self._w(b).whatif([str(x) for x in b.get("cuts") or []], [str(x) for x in b.get("cracked") or []])

    def post_create(self, b):
        return {"id": self.store.create(b.get("name", ""))}

    def post_analyze(self, b):
        self.store.meta(b.get("c", ""))
        self.store.forget(b["c"])
        self.store.analyze(b["c"])
        return {"ok": True}

    def post_update(self, b):
        self.store.update(b.get("c", ""), b.get("name"), b.get("collected"), b.get("domain"))
        return {"ok": True}

    def post_delete(self, b):
        self.store.delete(b.get("c", ""))
        return {"ok": True}

    def post_sample(self, b):
        from horuseye.dashboard.sample import load_sample
        return {"id": load_sample(self.store)}

    def post_mark(self, b):
        """Add or remove one mark: owned, tier0 or keep. The numbers are then
        recomputed, since Tier-0 and required access change them."""
        w, kind = self._w(b), b.get("kind")
        if kind not in ("owned", "tier0", "keep"):
            raise StoreError("Unknown mark.")
        value = str(b.get("value") or "").strip()
        if kind == "keep":
            pairs = w.g.parse_keep([value])
            if not pairs or w.g.unmatched_keep([value]):
                raise StoreError("That access isn't in the collection.")
        else:
            if norm(value) not in w.obj:
                raise StoreError("This object isn't in the collection.")
            value = w.obj[norm(value)]["name"]
        domain = w.data["domain"]
        cur = self.store.marks(domain)[kind]
        same = (lambda x: w.g.parse_keep([x]) == w.g.parse_keep([value])) if kind == "keep" else (
            lambda x: norm(x) == norm(value))
        items = [x for x in cur if not same(x)] + ([value] if b.get("on") else [])
        m = self.store.set_marks(domain, **{kind: items})
        if kind == "owned":
            w.owned = {norm(x) for x in items}
            for other in list(self.store._spaces.values()):
                if other.data["domain"] == domain:
                    other.owned = set(w.owned)
        else:
            self.store.forget()
        return {kind: m[kind]}

    def post_status(self, b):
        w = self._w(b)
        entries = b.get("entries")
        doc = {"schema": status_mod.SCHEMA, "findings": entries} if "schema" not in b else b
        clean = status_mod.clean(doc)
        merged = dict(self.store.marks(w.data["domain"])["status"], **clean)
        self.store.set_marks(w.data["domain"], status=merged)
        w.apply_status(merged)
        return {"saved": len(clean), "status": w.status_summary}

    def post_searches(self, b):
        w = self._w(b)
        items = [{"name": str(s.get("name") or "")[:80], "kind": str(s.get("kind") or "user"),
                  "where": [{"field": str(c.get("field")), "value": c.get("value")} for c in s.get("where") or []
                            if isinstance(c, dict)][:20]}
                 for s in b.get("searches") or [] if isinstance(s, dict)][:50]
        return {"searches": self.store.set_marks(w.data["domain"], searches=items)["searches"]}

    # ── Downloads ────────────────────────────────────────────────────────────
    EXPORTS = {"html": ("report.html", "text/html"), "explorer": ("explorer.html", "text/html"),
               "markdown": ("report.md", "text/markdown"), "json": ("report.json", "application/json"),
               "csv": ("findings.csv", "text/csv"), "fixes": ("fixes.ps1", "text/plain"),
               "status": ("horuseye-status.json", "application/json")}

    def export(self, q) -> tuple:
        from horuseye.core.graph import AttackGraph
        from horuseye.reports.fix_script import build_script
        from horuseye.reports.report_generator import ReportGenerator
        kind = q.get("kind", "")
        if kind not in self.EXPORTS:
            raise StoreError("Unknown report.")
        w = self._w(q)
        name, mime = self.EXPORTS[kind]
        name = f"{queries.safe_name(w.data['domain'].lower())}-{w.collected}-{name}"
        if kind == "status":
            doc = status_mod.export(self.store.marks(w.data["domain"])["status"])
            return name, mime, json.dumps(doc, indent=2).encode("utf-8")
        if kind == "fixes":
            return name, mime, build_script(w.data, w.g, w.exposure, w.wins, w.collected, f"v{__version__}").encode("utf-8")
        r = ReportGenerator(w.findings, w.data, console=_Quiet())
        r.quick_wins, r.exposure, r.keep, r.cracked = w.wins, w.exposure, w.keep, w.cracked
        r.history, r.status_summary = self.store.history(w.data["domain"]), w.status_summary
        owned = [w.obj[n]["name"] for n in sorted(w.owned) if n in w.obj] or None
        g = AttackGraph(w.data)                       # its own graph: a foothold search adds steps to it
        r.attack_paths = [g.describe(p) for p in g.shortest_paths(owned=owned)]
        r.remediation = g.remediation_impact(owned=owned, keep=w.keep)
        r.remediation_plans = w.plans(owned)
        fd, tmp = tempfile.mkstemp(suffix=".tmp")
        os.close(fd)
        try:
            getattr(r, f"export_{kind}")(tmp)
            with open(tmp, "rb") as fh:
                return name, mime, fh.read()
        finally:
            os.remove(tmp)


class Handler(BaseHTTPRequestHandler):
    server_version = "HorusEye"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 120

    def log_message(self, *a):                        # names in the data stay out of the terminal
        pass

    # ── Replies ──────────────────────────────────────────────────────────────
    def _send(self, code: int, body: bytes, mime: str, headers: Dict = None):
        if len(body) > 2048 and "gzip" in (self.headers.get("Accept-Encoding") or "") and not mime.startswith("image/"):
            body = gzip.compress(body, 5)
            headers = dict(headers or {}, **{"Content-Encoding": "gzip"})
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code: int, doc, headers: Dict = None):
        self._send(code, json.dumps(doc, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", headers)

    def _refuse(self, code: int, why: str):
        self.close_connection = True                  # an unread body must not become the next request
        self._json(code, {"error": why}, {"Connection": "close"})
        if self.command == "POST":
            self._drain()

    def _drain(self, seconds: float = 10):
        """Read and drop what the browser is still sending. Closing with unread
        data makes Windows throw away the reply, and with it the reason."""
        end = time.monotonic() + seconds
        try:
            self.connection.shutdown(socket.SHUT_WR)
            self.connection.settimeout(1)
            while time.monotonic() < end and self.rfile.read1(1 << 16):
                pass
        except (OSError, ValueError):
            pass

    # ── Checks ───────────────────────────────────────────────────────────────
    def _host_ok(self) -> bool:
        port = self.server.server_address[1]
        return (self.headers.get("Host") or "").lower() in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _cookie_name(self) -> str:
        return f"horuseye_{self.server.server_address[1]}"

    def _signed_in(self) -> bool:
        try:
            c = SimpleCookie(self.headers.get("Cookie") or "").get(self._cookie_name())
        except Exception:
            return False
        return bool(c) and hmac.compare_digest(c.value.encode(), self.server.key.encode())

    def _same_origin(self) -> bool:
        origin = self.headers.get("Origin")
        return (self.headers.get("X-HorusEye") == "1"
                and (origin is None or origin == f"http://{self.headers.get('Host')}"))

    # ── Requests ─────────────────────────────────────────────────────────────
    def do_GET(self):
        if not self._host_ok():
            return self._refuse(403, "Open the dashboard at the address printed in the terminal.")
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path == "/open":
            if not hmac.compare_digest(q.get("key", "").encode(), self.server.key.encode()):
                return self._refuse(403, "This link is from an earlier run. Use the one printed in the terminal.")
            return self._send(303, b"", "text/plain", {"Location": "/", "Set-Cookie":
                              f"{self._cookie_name()}={self.server.key}; HttpOnly; SameSite=Strict; Path=/"})
        if not self._signed_in():
            return self._send(403, "Open the dashboard with the link printed in the terminal.".encode(), "text/plain")
        if url.path in FILES:
            name, mime = FILES[url.path]
            with open(os.path.join(STATIC, name), "rb") as fh:
                return self._send(200, fh.read(), mime)
        if url.path == "/export":
            return self._run(lambda: self._download(q))
        if url.path.startswith("/api/"):
            fn = getattr(self.server.api, "get_" + url.path[5:], None)
            if fn:
                return self._run(lambda: self._json(200, fn(q)))
        self._refuse(404, "Not found.")

    def do_POST(self):
        if not self._host_ok() or not self._signed_in() or not self._same_origin():
            return self._refuse(403, "Open the dashboard with the link printed in the terminal.")
        url = urlsplit(self.path)
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._refuse(411, "The request has no length.")
        if url.path == "/api/upload":
            if not 0 < size <= MAX_UPLOAD:
                return self._refuse(413, "Files up to 2 GB can be uploaded.")
            q = {k: v[0] for k, v in parse_qs(url.query).items()}
            try:
                out = self.server.api.store.add_file(q.get("c", ""), q.get("name", ""), self.rfile, size)
            except StoreError as e:
                return self._refuse(400, str(e))
            return self._json(200, out)
        fn = getattr(self.server.api, "post_" + url.path[5:], None) if url.path.startswith("/api/") else None
        if not fn or not 0 <= size <= MAX_JSON:
            return self._refuse(404 if not fn else 413, "Not found." if not fn else "The request is too large.")
        try:
            body = json.loads(self.rfile.read(size) or b"{}")
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return self._refuse(400, "The request isn't valid.")
        self._run(lambda: self._json(200, fn(body)))

    def _download(self, q):
        name, mime, body = self.server.api.export(q)
        self._send(200, body, mime + "; charset=utf-8",
                   {"Content-Disposition": f"attachment; filename*=UTF-8''{quote(name)}"})

    def _run(self, fn):
        try:
            fn()
        except (BrokenPipeError, ConnectionError):
            self.close_connection = True
        except (StoreError, status_mod.StatusFileError) as e:
            self._refuse(400, str(e))
        except Exception as e:
            if getattr(self.server, "debug", False):
                traceback.print_exc()
            self._refuse(500, f"Something went wrong: {type(e).__name__}: {e}")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"             # on Windows this would let two programs share the port

    def __init__(self, store: Store, port: int = 8765, debug: bool = False):
        self.api, self.key, self.debug = Api(store), secrets.token_urlsafe(24), debug
        super().__init__(("127.0.0.1", port), Handler)

    def handle_error(self, request, client_address):
        """A browser closing its connections is normal, not an error to print."""
        import sys
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)

    @property
    def link(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}/open?key={self.key}"


def add_files(store: Store, files: List[str]) -> str:
    """Analyze files given on the command line as one collection."""
    cid = store.create()
    try:
        for f in files:
            with open(f, "rb") as fh:
                store.add_file(cid, os.path.basename(f), fh, os.path.getsize(f))
        w = store.workspace(cid)
    except StoreError:
        store.delete(cid)
        raise
    x = w.exposure
    print(f"  {w.data['domain']}: {x['users_exposed']:,} of {x['users_total']:,} users can reach Tier-0.\n", flush=True)
    return cid


def main(argv: List[str] = None) -> int:
    import argparse
    import shutil
    import webbrowser
    ap = argparse.ArgumentParser(prog="horuseye dashboard", description="Open the HorusEye dashboard in your browser. "
                                 "It runs on this computer only and sends nothing anywhere.")
    ap.add_argument("files", nargs="*", metavar="FILE", help="SharpHound zip or JSON files to open right away (optional)")
    ap.add_argument("--port", type=int, default=8765, help="port on this computer (default 8765)")
    ap.add_argument("--data", metavar="DIR", default=os.path.join(os.path.expanduser("~"), ".horuseye", "dashboard"),
                    help="folder for collections and marks (default ~/.horuseye/dashboard)")
    ap.add_argument("--no-save", action="store_true", help="use a temporary folder and delete it when the dashboard stops")
    ap.add_argument("--no-browser", action="store_true", help="only print the link")
    ap.add_argument("--debug", action="store_true", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    missing = [f for f in a.files if not os.path.isfile(f)]
    if missing:
        ap.error(f"no such file: {missing[0]}")
    folder = tempfile.mkdtemp(prefix="horuseye-") if a.no_save else a.data
    try:
        try:
            server = Server(Store(folder), a.port, a.debug)
        except OSError:
            server = Server(Store(folder), 0, a.debug)          # port in use: take a free one
        print(f"\n  HorusEye dashboard {__version__}\n\n  {server.link}\n\n  Only this computer can open it. "
              + ("Nothing is kept after it stops." if a.no_save else f"Data is kept in {folder}")
              + "\n  Press Ctrl+C to stop.\n", flush=True)
        if a.files:
            try:
                add_files(server.api.store, a.files)
            except StoreError as e:
                print(f"  {e}\n", flush=True)
        if not a.no_browser:
            webbrowser.open(server.link)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("  Stopped.")
        finally:
            server.server_close()
    finally:
        if a.no_save:
            shutil.rmtree(folder, ignore_errors=True)
    return 0
