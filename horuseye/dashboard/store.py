"""What the dashboard keeps on disk, and the analyzed collections in memory.

    <data dir>/collections/<id>/meta.json     name, domain, date, counts, exposure
    <data dir>/collections/<id>/files/        the uploaded files, unchanged
    <data dir>/domains/<domain>.json          owned, Tier-0, required access, status, searches

Marks belong to the domain, not to one collection, so progress carries over to
the next export.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import threading
import time
import zipfile
from collections import OrderedDict
from types import SimpleNamespace
from typing import Dict, List, Optional

from horuseye.core import status as status_mod
from horuseye.dashboard.engine import Workspace, domains_in, select_domain
from horuseye.dashboard.queries import safe_name

MAX_UNPACKED = 6 * 1024 ** 3        # a zip that unpacks to more than this is refused
_ID = re.compile(r"^[0-9a-f]{12}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class StoreError(ValueError):
    """A problem to show to the user as it is."""


class _Quiet:
    def print(self, *a, **k):
        pass


_IO = threading.Lock()              # a file is never read while this process replaces it


def _unlocked(action, tries: int = 20, wait: float = 0.05):
    """Run a file action. Windows refuses it for a moment while another thread
    or a virus scanner has the file open, so wait up to a second and try again."""
    for n in range(tries):
        try:
            with _IO:
                return action()
        except PermissionError:
            if n == tries - 1:
                raise
        time.sleep(wait)


def _write_json(path: str, doc) -> None:
    tmp = f"{path}.{secrets.token_hex(4)}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=1)
    try:
        _unlocked(lambda: os.replace(tmp, path))
    except PermissionError:
        os.remove(tmp)
        raise StoreError(f"Couldn't save {os.path.basename(path)}: another program has it open. Try again.")


def _read_json(path: str) -> Optional[Dict]:
    """The document, or None if it is missing or damaged. A file that stays
    locked is an error, not "missing": saving over it would lose what it holds."""
    def read():
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    try:
        doc = _unlocked(read)
        return doc if isinstance(doc, dict) else None
    except PermissionError:
        raise StoreError(f"Couldn't read {os.path.basename(path)}: another program has it open. Try again.")
    except (OSError, ValueError):
        return None


def identify(path: str) -> str:
    """"bloodhound" or "certipy", from the file's content."""
    if path.lower().endswith(".zip"):
        try:
            with zipfile.ZipFile(path) as z:
                infos = [i for i in z.infolist() if i.filename.lower().endswith(".json")]
                if not infos:
                    raise StoreError("The zip has no JSON files. Upload the zip SharpHound or bloodhound-python wrote.")
                if sum(i.file_size for i in infos) > MAX_UNPACKED:
                    raise StoreError("The zip unpacks to more than 6 GB, so it was refused.")
                if any(i.flag_bits & 1 for i in infos):
                    raise StoreError("The zip has a password. Unzip it and upload the JSON files.")
        except zipfile.BadZipFile:
            raise StoreError("This zip is damaged or isn't a zip file.")
        return "bloodhound"
    try:
        with open(path, encoding="utf-8-sig", errors="ignore") as fh:
            head = fh.read(4096)
            if '"Certificate' in head or '"Certificate' in fh.read(2_000_000):
                fh.seek(0)
                doc = json.load(fh)
                if isinstance(doc, dict) and ("Certificate Templates" in doc or "Certificate Authorities" in doc):
                    return "certipy"
            fh.seek(0)
            doc = json.load(fh)
    except ValueError:
        raise StoreError("This file isn't valid JSON.")
    if isinstance(doc, dict) and "data" in doc:
        return "bloodhound"
    raise StoreError("This isn't a SharpHound, bloodhound-python or Certipy file.")


class Store:
    def __init__(self, root: str):
        self.root = os.path.abspath(root)
        for d in ("collections", "domains"):
            os.makedirs(os.path.join(self.root, d), mode=0o700, exist_ok=True)
        self._lock = threading.RLock()           # files and marks
        self._build = threading.Lock()           # one analysis at a time
        self._spaces: "OrderedDict[str, Workspace]" = OrderedDict()
        self._progress: Dict[str, Dict] = {}

    # ── Collections ──────────────────────────────────────────────────────────
    def _dir(self, cid: str) -> str:
        if not _ID.match(cid or ""):
            raise StoreError("Unknown collection.")
        return os.path.join(self.root, "collections", cid)

    def meta(self, cid: str) -> Dict:
        m = _read_json(os.path.join(self._dir(cid), "meta.json"))
        if not m:
            raise StoreError("This collection no longer exists.")
        return dict(m, **self._progress.get(cid, {}))

    def list(self) -> List[Dict]:
        out = []
        base = os.path.join(self.root, "collections")
        for cid in os.listdir(base):
            if _ID.match(cid):
                try:
                    out.append(self.meta(cid))
                except StoreError:
                    continue
        out.sort(key=lambda m: (m.get("collected") or "", m.get("created") or 0), reverse=True)
        return out

    def create(self, name: str = "") -> str:
        cid = secrets.token_hex(6)
        os.makedirs(os.path.join(self._dir(cid), "files"), mode=0o700)
        self._save(cid, {"id": cid, "name": str(name or "")[:120], "created": int(time.time()), "state": "new",
                         "files": [], "domain": "", "domains": [], "collected": ""})
        return cid

    def _save(self, cid: str, m: Dict) -> None:
        with self._lock:
            _write_json(os.path.join(self._dir(cid), "meta.json"), m)

    def add_file(self, cid: str, filename: str, stream, size: int) -> Dict:
        """Store one uploaded file (streamed), after checking what it is."""
        m = self.meta(cid)
        name = safe_name(os.path.basename(str(filename).replace("\\", "/")))
        if not name.lower().endswith((".zip", ".json")):
            raise StoreError("Upload a .zip or .json file from SharpHound, bloodhound-python or Certipy.")
        path = os.path.join(self._dir(cid), "files", name)
        tmp = path + ".part"
        try:
            with open(tmp, "wb") as fh:
                left = size
                while left > 0:
                    chunk = stream.read(min(1 << 20, left))
                    if not chunk:
                        raise StoreError("The upload was interrupted. Try again.")
                    fh.write(chunk)
                    left -= len(chunk)
            final = os.path.join(os.path.dirname(path), name)
            os.replace(tmp, final)
            try:
                kind = identify(final)
            except StoreError:
                os.remove(final)
                raise
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
        m["files"] = [f for f in m["files"] if f["name"] != name] + [{"name": name, "kind": kind, "size": size}]
        stamp = re.match(r"^(20\d{2})(\d{2})(\d{2})\d{6}", name)       # SharpHound's timestamp prefix
        if stamp and not m.get("collected"):
            day = "-".join(stamp.groups())
            m["collected"] = day if _valid_date(day) else ""
        self._save(cid, m)
        return {"name": name, "kind": kind}

    def update(self, cid: str, name: Optional[str] = None, collected: Optional[str] = None,
               domain: Optional[str] = None) -> None:
        m = self.meta(cid)
        if name is not None:
            m["name"] = str(name).strip()[:120]
        if collected is not None:
            if not _valid_date(collected):
                raise StoreError("Enter the date as YYYY-MM-DD.")
            m["collected"] = collected
        if domain is not None:
            if domain.upper() not in {d["name"] for d in m.get("domains") or []}:
                raise StoreError("That domain isn't in this collection.")
            m["domain"] = domain.upper()
        m.pop("error", None)
        self._save(cid, m)
        if collected is not None or domain is not None:
            self.forget(cid)

    def delete(self, cid: str) -> None:
        self.meta(cid)
        self.forget(cid)
        shutil.rmtree(self._dir(cid))
        self._progress.pop(cid, None)

    def forget(self, cid: str = "") -> None:
        with self._lock:
            if cid:
                self._spaces.pop(cid, None)
            else:
                self._spaces.clear()

    # ── Marks (per domain) ───────────────────────────────────────────────────
    def _marks_path(self, domain: str) -> str:
        return os.path.join(self.root, "domains", safe_name(domain.upper()) + ".json")

    def marks(self, domain: str) -> Dict:
        m = _read_json(self._marks_path(domain)) or {}
        return {"owned": [str(x) for x in m.get("owned") or []], "tier0": [str(x) for x in m.get("tier0") or []],
                "keep": [str(x) for x in m.get("keep") or []], "status": status_mod.clean(m["status"])
                if isinstance(m.get("status"), dict) else {}, "searches": [s for s in m.get("searches") or []
                                                                           if isinstance(s, dict)]}

    def set_marks(self, domain: str, **changes) -> Dict:
        with self._lock:
            m = self.marks(domain)
            m.update(changes)
            _write_json(self._marks_path(domain), dict(m, domain=domain.upper(), status=status_mod.export(m["status"])))
        return m

    # ── Analysis ─────────────────────────────────────────────────────────────
    def _stage(self, cid: str, text: str) -> None:
        self._progress[cid] = {"state": "working", "stage": text}

    def analyze(self, cid: str) -> None:
        """Analyze in the background; the page polls ``meta`` for the result."""
        self._stage(cid, "Waiting")
        threading.Thread(target=self._analyze, args=(cid,), daemon=True).start()

    def _analyze(self, cid: str) -> None:
        try:
            self.workspace(cid)
        except StoreError as e:
            self._fail(cid, str(e))
        except MemoryError:
            self._fail(cid, "This computer ran out of memory while reading the collection.")
        except Exception as e:                    # never leave the page waiting
            self._fail(cid, f"The analysis stopped: {type(e).__name__}: {e}")

    def _fail(self, cid: str, why: str) -> None:
        self._progress.pop(cid, None)
        try:
            m = self.meta(cid)
            m.update(state="failed", error=why)
            self._save(cid, m)
        except (StoreError, OSError):
            pass

    def workspace(self, cid: str) -> Workspace:
        """The analyzed collection, from memory or built now."""
        with self._lock:
            if cid in self._spaces:
                self._spaces.move_to_end(cid)
                return self._spaces[cid]
        with self._build:
            with self._lock:
                if cid in self._spaces:
                    return self._spaces[cid]
            try:
                w = self._load(cid)
            finally:
                self._progress.pop(cid, None)
            with self._lock:
                self._spaces[cid] = w
                while len(self._spaces) > 2:           # the open one and one to compare with
                    self._spaces.popitem(last=False)
            return w

    def _load(self, cid: str) -> Workspace:
        from horuseye.parsers.all_parsers import build_parse_report, parse_all_sources
        started = time.time()
        m = _read_json(os.path.join(self._dir(cid), "meta.json"))
        if not m:
            raise StoreError("This collection no longer exists.")
        files = os.path.join(self._dir(cid), "files")
        paths = {k: [os.path.join(files, f["name"]) for f in m["files"] if f["kind"] == k]
                 for k in ("bloodhound", "certipy")}
        if not paths["bloodhound"]:
            raise StoreError("Add a SharpHound or bloodhound-python export. Certipy data alone has no users or groups.")
        self._stage(cid, "Reading the files")
        source = _Bundle(paths["bloodhound"])
        args = SimpleNamespace(bloodhound=source, certipy=(paths["certipy"] or [None])[-1], domain=m.get("domain") or None,
                               dc=None, keep_objects=True)
        data = parse_all_sources(args, _Quiet(), lambda *a, **k: None)
        found = domains_in(data)
        if not data["users"] and not data["groups"] and not data["computers"]:
            raise StoreError("No users, groups or computers were found in these files.")
        domain = m.get("domain") or (found[0]["name"] if found else "DOMAIN")
        self._stage(cid, "Building the graph")
        crossed = select_domain(data, domain)
        data["domain_sid"] = (data.get("domain_sids") or {}).get(domain, "")
        data["parse_report"] = build_parse_report(args, data)
        if crossed:
            data["parse_report"]["warnings"].append(
                f"{crossed:,} relationships cross into another domain and are not analyzed yet.")
        marks = self.marks(domain)
        self._stage(cid, "Finding routes and fixes")
        w = Workspace(data, m.get("collected") or time.strftime("%Y-%m-%d", time.localtime(m["created"])),
                      marks["owned"], marks["tier0"], marks["keep"], marks["status"])
        m.update(state="ready", domain=domain, domains=found, collected=w.collected, summary=w.summary(),
                 counts={k: len(data[k]) for k in ("users", "groups", "computers")},
                 seconds=round(time.time() - started, 1))
        m["name"] = m.get("name") or f"{domain} {w.collected}"
        m.pop("error", None)
        m.pop("stage", None)
        self._save(cid, m)
        return w

    def history(self, domain: str) -> List[Dict]:
        """One point per collection of this domain, oldest first."""
        runs = [dict(m["summary"], id=m["id"], name=m["name"]) for m in self.list()
                if m.get("domain") == domain and m.get("summary")]
        return sorted(runs, key=lambda r: r["date"])


class _Bundle(str):
    """Several uploaded files read as one export."""
    def __new__(cls, paths):
        self = super().__new__(cls, paths[0])
        self.paths = list(paths)
        return self


def _valid_date(text: str) -> bool:
    if not _DATE.match(str(text or "")):
        return False
    try:
        time.strptime(text, "%Y-%m-%d")
        return True
    except ValueError:
        return False
