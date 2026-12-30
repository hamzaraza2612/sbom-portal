"""Safely extracts uploaded files and runs Syft + Grype.

Uploaded code is never executed. Syft/Grype only read it to build the package list.
"""
import json
import os
import shutil
import subprocess
import tarfile
import zipfile
from pathlib import Path

from . import db, gitutil

MAX_EXTRACT_BYTES = int(os.environ.get("MAX_EXTRACT_MB", "4096")) * 1024 * 1024
MAX_FILES = int(os.environ.get("MAX_EXTRACT_FILES", "200000"))
SCAN_TIMEOUT = int(os.environ.get("SCAN_TIMEOUT_SEC", "1800"))

SEV_ORDER = ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"]


class ScanError(Exception):
    pass


def scan_dir(sid: str) -> Path:
    return db.DATA_DIR / "scans" / sid


# ---------------- safe extraction ----------------
def _safe_target(root: Path, name: str) -> Path:
    target = (root / name).resolve()
    if root.resolve() not in target.parents and target != root.resolve():
        raise ScanError(f"Archive contains an unsafe path: {name}")
    return target


def extract_zip(src: Path, dest: Path):
    total = 0
    with zipfile.ZipFile(src) as z:
        infos = z.infolist()
        if len(infos) > MAX_FILES:
            raise ScanError("The archive contains too many files.")
        for i in infos:
            total += i.file_size
            if total > MAX_EXTRACT_BYTES:
                raise ScanError("The archive is too large once extracted (possible zip bomb).")
        for i in infos:
            # skip symlinks
            if (i.external_attr >> 16) & 0o170000 == 0o120000:
                continue
            target = _safe_target(dest, i.filename)
            if i.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(i) as r, open(target, "wb") as w:
                shutil.copyfileobj(r, w)


def extract_tar(src: Path, dest: Path):
    total = 0
    count = 0
    with tarfile.open(src) as t:
        for m in t:
            count += 1
            total += max(m.size, 0)
            if count > MAX_FILES or total > MAX_EXTRACT_BYTES:
                raise ScanError("The archive is too large.")
            if not (m.isfile() or m.isdir()):
                continue  # skip symlinks/devices
            target = _safe_target(dest, m.name)
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with t.extractfile(m) as r, open(target, "wb") as w:
                shutil.copyfileobj(r, w)


def extract_any(src: Path, dest: Path):
    dest.mkdir(parents=True, exist_ok=True)
    if zipfile.is_zipfile(src):
        extract_zip(src, dest)
    elif tarfile.is_tarfile(src):
        extract_tar(src, dest)
    else:
        raise ScanError("The file must be a .zip or .tar/.tar.gz archive.")
    # if the archive has a single top-level folder, treat it as the root
    items = list(dest.iterdir())
    return items[0] if len(items) == 1 and items[0].is_dir() else dest


# ---------------- tools ----------------
def _run(cmd, cwd=None):
    env = dict(os.environ)
    env.update({"SYFT_CHECK_FOR_APP_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false"})
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=SCAN_TIMEOUT, env=env, cwd=cwd)
    except subprocess.TimeoutExpired:
        raise ScanError("The scan timed out.")
    except FileNotFoundError:
        raise ScanError(f"{cmd[0]} is not installed on the server.")
    return p


def run_syft(source: str, out: Path, name: str):
    p = _run(["syft", "scan", source, "-o", f"spdx-json={out}", "--source-name", name])
    if p.returncode != 0 or not out.exists():
        raise ScanError("Syft failed:\n" + (p.stderr or p.stdout)[-1500:])


def run_grype(sbom: Path, out: Path):
    p = _run(["grype", f"sbom:{sbom}", "-o", "json"])
    if p.returncode != 0 or not p.stdout.strip():
        raise ScanError("Grype failed:\n" + (p.stderr or "")[-1500:])
    out.write_text(p.stdout, encoding="utf-8")


# ---------------- parse ----------------
def _cve_aliases(v, m):
    """CVE ids related to a GHSA (or other) advisory, if Grype knows them."""
    own = v.get("id", "")
    ids = []
    for r in (m.get("relatedVulnerabilities") or []):
        rid = str(r.get("id", ""))
        if rid.startswith("CVE-") and rid != own and rid not in ids:
            ids.append(rid)
    return ids[:3]


def parse_grype(path: Path):
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = []
    for m in data.get("matches", []):
        v, a = m.get("vulnerability", {}), m.get("artifact", {})
        fix = v.get("fix") or {}
        epss = (v.get("epss") or [{}])[0] or {}
        # Prefer the CVE id; keep the GHSA id only when the advisory has no CVE
        cves = _cve_aliases(v, m)
        vid = cves[0] if cves else v.get("id", "")
        rows.append({
            "sev": v.get("severity") or "Unknown",
            "id": vid,
            "pkg": a.get("name", ""),
            "ver": a.get("version", ""),
            "type": a.get("type", ""),
            "state": fix.get("state", ""),
            "fix": ", ".join(fix.get("versions") or []),
            "epss": round((epss.get("epss") or 0) * 100, 2),
            "risk": round(float(v.get("risk") or 0), 2),
            "url": f"https://nvd.nist.gov/vuln/detail/{vid}" if vid.startswith("CVE-") else v.get("dataSource", ""),
            "desc": (v.get("description") or "")[:400],
        })
    return rows


def sbom_pkg_count(path: Path) -> int:
    try:
        return len(json.loads(path.read_text(encoding="utf-8")).get("packages", []))
    except Exception:
        return 0


FIX_HINTS = {
    "deb": "Use a newer base image tag, or run `apt-get update && apt-get upgrade -y` in the Dockerfile, then rebuild (--no-cache --pull).",
    "apk": "Update the base image or run `apk upgrade --no-cache`, then rebuild.",
    "rpm": "Update the base image or run `dnf upgrade -y`, then rebuild.",
    "python": "Upgrade the version in requirements.txt / pyproject.toml (e.g. `pip install -U <pkg>`), then pin it.",
    "dotnet": "Update the NuGet package: `dotnet add package <name> --version <fixed>` or change the PackageReference version in the .csproj, then rebuild/publish.",
    "npm": "Run `npm install <pkg>@<fixed>` or `npm audit fix`, then commit the lock file.",
    "java-archive": "Upgrade the dependency version in pom.xml / build.gradle.",
    "go-module": "Run `go get <module>@<fixed>` then `go mod tidy`.",
    "gem": "Upgrade the version in the Gemfile and run `bundle update <gem>`.",
}


def fix_first(rows):
    """Group findings that have a fix available by package."""
    groups = {}
    for r in rows:
        if r["state"] != "fixed" or not r["fix"]:
            continue
        k = (r["pkg"], r["ver"], r["type"])
        g = groups.setdefault(k, {"pkg": r["pkg"], "ver": r["ver"], "type": r["type"],
                                  "fixes": set(), "ids": [], "top": "Unknown"})
        g["fixes"].update(x.strip() for x in r["fix"].split(","))
        g["ids"].append(r["id"])
        if SEV_ORDER.index(r["sev"] if r["sev"] in SEV_ORDER else "Unknown") < SEV_ORDER.index(g["top"]) \
                or g["top"] == "Unknown":
            g["top"] = r["sev"]
    out = []
    for g in groups.values():
        t = g["type"]
        key = "dotnet" if t in ("dotnet", "nuget") else t
        out.append({**g, "fixes": sorted(g["fixes"]), "count": len(g["ids"]),
                    "ids": g["ids"][:6], "hint": FIX_HINTS.get(key, "Upgrade the package to the fixed version and rebuild.")})
    out.sort(key=lambda g: (SEV_ORDER.index(g["top"]) if g["top"] in SEV_ORDER else 5, -g["count"]))
    return out


# ---------------- main job ----------------
def run_scan(sid: str):
    sd = scan_dir(sid)
    try:
        s = db.get_scan(sid)
        db.update_scan(sid, status="running")
        upload = next(sd.glob("upload.*"), None)
        sbom, vulns = sd / "sbom.spdx.json", sd / "vulns.json"

        if s["kind"] == "git":
            root = sd / "src"
            subf = s["subfolder"] or ""
            try:
                sha = gitutil.clone(s["repo_url"], s["branch"] or "", root, subf)
                scan_root = gitutil.resolve_subfolder(root, subf) if subf else root
            except gitutil.GitError as e:
                raise ScanError(str(e))
            db.update_scan(sid, commit_sha=sha)
            run_syft(f"dir:{scan_root}", sbom, s["name"])
            shutil.rmtree(sd / "src", ignore_errors=True)
        elif s["kind"] == "image":
            if not tarfile.is_tarfile(upload):
                raise ScanError("The image file must be a .tar created with `docker save`.")
            try:
                run_syft(f"docker-archive:{upload}", sbom, s["name"])
            except ScanError:
                sbom.unlink(missing_ok=True)
                run_syft(f"oci-archive:{upload}", sbom, s["name"])
        else:
            root = extract_any(upload, sd / "src")
            run_syft(f"dir:{root}", sbom, s["name"])
            shutil.rmtree(sd / "src", ignore_errors=True)

        run_grype(sbom, vulns)
        rows = parse_grype(vulns)
        cnt = {k: 0 for k in SEV_ORDER}
        for r in rows:
            cnt[r["sev"] if r["sev"] in cnt else "Unknown"] += 1
        db.update_scan(
            sid, status="done", pkg_count=sbom_pkg_count(sbom), total=len(rows),
            critical=cnt["Critical"], high=cnt["High"], medium=cnt["Medium"], low=cnt["Low"],
            other=cnt["Negligible"] + cnt["Unknown"],
            fixable=sum(1 for r in rows if r["state"] == "fixed"),
            finished_at=_now())
    except Exception as e:  # noqa
        shutil.rmtree(sd / "src", ignore_errors=True)
        msg = str(e) if isinstance(e, ScanError) else f"Internal error: {type(e).__name__}"
        db.update_scan(sid, status="failed", error=msg[:2000], finished_at=_now())
    finally:
        for f in sd.glob("upload.*"):  # the original upload is not kept after scanning
            f.unlink(missing_ok=True)


def _now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
