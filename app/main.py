import json
import os
import re
import secrets
import shutil
import time
import uuid
from urllib.parse import quote_plus
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from . import db, gitutil, scanner

BASE = Path(__file__).parent
MAX_UPLOAD = int(os.environ.get("MAX_UPLOAD_MB", "2048")) * 1024 * 1024
KINDS = {"source": "Source code (zip)", "publish": "Publish/build folder (zip)", "image": "Docker image (.tar)",
         "git": "Git repository"}
ALLOWED_EXT = {
    "source": (".zip", ".tar", ".tar.gz", ".tgz"),
    "publish": (".zip", ".tar", ".tar.gz", ".tgz"),
    "image": (".tar",),
}

db.init()
db.fail_stuck_scans()


def _secret() -> str:
    s = os.environ.get("SECRET_KEY")
    if s:
        return s
    f = db.DATA_DIR / "secret.key"
    if not f.exists():
        f.write_text(secrets.token_hex(32))
        f.chmod(0o600)
    return f.read_text().strip()


def _bootstrap_admin():
    if db.count_admins() == 0:
        name = os.environ.get("ADMIN_USER", "admin")
        pw = os.environ.get("ADMIN_PASSWORD")
        if not pw:
            pw = secrets.token_urlsafe(12)
            print(f"\n*** First admin created: user={name} password={pw}  (change it after logging in) ***\n", flush=True)
        if not db.get_user_by_name(name):
            db.create_user(name, pw, admin=True)


_bootstrap_admin()

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(SessionMiddleware, secret_key=_secret(), same_site="strict",
                   https_only=os.environ.get("COOKIE_SECURE", "false").lower() == "true",
                   max_age=60 * 60 * 12, session_cookie="sbomportal")
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")
pool = ThreadPoolExecutor(max_workers=int(os.environ.get("SCAN_WORKERS", "2")))

_fails: dict = {}  # (ip,user) -> [timestamps]


# ---------------- helpers ----------------
@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; frame-ancestors 'none'")
    return resp


def me(request: Request):
    uid = request.session.get("uid")
    return db.get_user(uid) if uid else None


def csrf(request: Request) -> str:
    if "csrf" not in request.session:
        request.session["csrf"] = secrets.token_urlsafe(24)
    return request.session["csrf"]


def check_csrf(request: Request, token: str) -> bool:
    return bool(token) and secrets.compare_digest(token, request.session.get("csrf", ""))


def render(request, name, user=None, status=200, **ctx):
    ctx.update(user=user, csrf=csrf(request), request=request, kinds=KINDS)
    return templates.TemplateResponse(request, name, ctx, status_code=status)


def can_access(user, scan) -> bool:
    return bool(scan) and (user["is_admin"] or scan["user_id"] == user["id"])


def clean_name(s: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._ -]", "", s or "").strip()
    return s[:80] or "unnamed"


def deny(request):
    return RedirectResponse("/login", 303)


# ---------------- auth ----------------
@app.get("/")
def index(request: Request):
    return RedirectResponse("/scans" if me(request) else "/login", 303)


@app.get("/login")
def login_page(request: Request):
    return render(request, "login.html", error=None)


@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...), token: str = Form("")):
    key = (request.client.host if request.client else "?", username.lower())
    now = time.time()
    recent = [t for t in _fails.get(key, []) if now - t < 300]
    if len(recent) >= 5:
        return render(request, "login.html", status=429, error="Too many failed attempts. Try again in 5 minutes.")
    if not check_csrf(request, token):
        return render(request, "login.html", status=400, error="Your session expired. Please try again.")
    u = db.get_user_by_name(username.strip())
    ok = db.check_pw(password, u["pw_hash"]) if u else db.check_pw(password, "scrypt$00$00")
    if not (u and ok):
        _fails[key] = recent + [now]
        return render(request, "login.html", status=401, error="Incorrect username or password.")
    _fails.pop(key, None)
    request.session.clear()
    request.session["uid"] = u["id"]
    return RedirectResponse("/scans", 303)


@app.post("/logout")
def logout(request: Request, token: str = Form("")):
    if check_csrf(request, token):
        request.session.clear()
    return RedirectResponse("/login", 303)


@app.get("/account")
def account_page(request: Request):
    u = me(request)
    return render(request, "account.html", u, msg=None) if u else deny(request)


@app.post("/account")
def account_change(request: Request, old: str = Form(...), new: str = Form(...), token: str = Form("")):
    u = me(request)
    if not u:
        return deny(request)
    if not check_csrf(request, token):
        return render(request, "account.html", u, status=400, msg="Session expired. Please try again.")
    if not db.check_pw(old, u["pw_hash"]):
        return render(request, "account.html", u, status=400, msg="Current password is incorrect.")
    if len(new) < 10:
        return render(request, "account.html", u, status=400, msg="New password must be at least 10 characters.")
    db.set_password(u["id"], new)
    return render(request, "account.html", u, msg="Password changed.")


# ---------------- scans ----------------
@app.get("/scans")
def scans_page(request: Request):
    u = me(request)
    if not u:
        return deny(request)
    scans = db.list_scans(None if u["is_admin"] else u["id"])
    return render(request, "scans.html", u, scans=scans, msg=request.query_params.get("msg"),
                  git_enabled=gitutil.enabled(), git_hosts=sorted(gitutil.allowed_hosts()))


@app.post("/upload")
async def upload(request: Request, name: str = Form(""), kind: str = Form(...),
                 token: str = Form(""), file: UploadFile = File(...)):
    u = me(request)
    if not u:
        return deny(request)
    if not check_csrf(request, token):
        return RedirectResponse("/scans?msg=Session+expired.+Please+try+again", 303)
    if kind not in KINDS or kind == "git":
        return RedirectResponse("/scans?msg=Invalid+upload+type", 303)
    fname = (file.filename or "").lower()
    ext = next((e for e in sorted(ALLOWED_EXT[kind], key=len, reverse=True) if fname.endswith(e)), None)
    if not ext:
        return RedirectResponse("/scans?msg=" + "Wrong+file+type.+Allowed:+" + "+".join(ALLOWED_EXT[kind]), 303)

    sid = uuid.uuid4().hex
    sd = scanner.scan_dir(sid)
    sd.mkdir(parents=True, exist_ok=True)
    dest = sd / f"upload{ext}"
    size = 0
    try:
        with open(dest, "wb") as w:
            while chunk := await file.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_UPLOAD:
                    raise ValueError("too big")
                w.write(chunk)
    except ValueError:
        shutil.rmtree(sd, ignore_errors=True)
        return RedirectResponse(f"/scans?msg=File+is+larger+than+{MAX_UPLOAD // 1048576}MB", 303)
    if size == 0:
        shutil.rmtree(sd, ignore_errors=True)
        return RedirectResponse("/scans?msg=The+file+is+empty", 303)

    display = clean_name(name) if name.strip() else clean_name(Path(file.filename).stem)
    db.add_scan(sid, u["id"], display, kind, clean_name(file.filename or "upload"))
    pool.submit(scanner.run_scan, sid)
    return RedirectResponse(f"/scans/{sid}", 303)


@app.post("/scan-git")
def scan_git(request: Request, name: str = Form(""), repo_url: str = Form(...), branch: str = Form(""),
             subfolder: str = Form(""), token: str = Form("")):
    u = me(request)
    if not u:
        return deny(request)
    if not check_csrf(request, token):
        return RedirectResponse("/scans?msg=Session+expired.+Please+try+again", 303)
    try:
        url, br = gitutil.validate(repo_url, branch)
        sub = gitutil.validate_subfolder(subfolder)
    except gitutil.GitError as e:
        return RedirectResponse("/scans?msg=" + quote_plus(str(e)), 303)
    label = gitutil.repo_label(url)
    sid = uuid.uuid4().hex
    scanner.scan_dir(sid).mkdir(parents=True, exist_ok=True)
    default_name = clean_name((label + " " + sub).replace("/", "-"))
    db.add_scan(sid, u["id"], clean_name(name) if name.strip() else default_name,
                "git", (label + (" / " + sub if sub else ""))[:160], repo_url=url, branch=br, subfolder=sub)
    pool.submit(scanner.run_scan, sid)
    return RedirectResponse(f"/scans/{sid}", 303)


def _changed_app_folders(payload) -> list:
    """Top-level folders (= applications) that have added/modified files in this push."""
    allow = {x.strip() for x in os.environ.get("WEBHOOK_APP_FOLDERS", "").split(",") if x.strip()}
    found = set()
    for c in payload.get("commits") or []:
        for key in ("added", "modified"):
            for path in c.get(key) or []:
                if "/" in path:
                    top = path.split("/", 1)[0]
                    if (not allow or top in allow) and gitutil.SUB_RE.match(top):
                        found.add(top)
    return sorted(found)


@app.post("/hooks/gitlab")
async def gitlab_webhook(request: Request):
    """GitLab push webhook. Auth: X-Gitlab-Token header must equal GITLAB_WEBHOOK_SECRET."""
    secret = os.environ.get("GITLAB_WEBHOOK_SECRET", "")
    if not secret or not gitutil.enabled():
        return JSONResponse({"error": "Webhook is not configured"}, status_code=503)
    if not secrets.compare_digest(request.headers.get("X-Gitlab-Token", ""), secret):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    try:
        p = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)
    if p.get("object_kind") != "push":
        return {"skipped": "not a push event"}
    ref = p.get("ref") or ""
    sha = p.get("checkout_sha") or ""
    if not ref.startswith("refs/heads/") or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha) or set(sha) == {"0"}:
        return {"skipped": "not a branch push with a commit"}
    branch = ref[len("refs/heads/"):]
    proj = p.get("project") or {}
    wanted = [b.strip() for b in os.environ.get("WEBHOOK_BRANCHES", "").split(",") if b.strip()] \
        or [proj.get("default_branch") or ""]
    if "*" not in wanted and branch not in wanted:
        return {"skipped": f"branch '{branch}' is not scanned (WEBHOOK_BRANCHES)"}
    try:
        url, br = gitutil.validate(proj.get("git_http_url") or "", branch)
    except gitutil.GitError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
    folders = _changed_app_folders(p)
    if not folders:
        return {"skipped": "no application folder changed in this push"}
    owner = db.get_user_by_name(os.environ.get("WEBHOOK_USER") or os.environ.get("ADMIN_USER", "admin"))
    if not owner:
        return JSONResponse({"error": "WEBHOOK_USER does not exist"}, status_code=500)
    label = gitutil.repo_label(url)
    created, already = [], []
    for f in folders:
        if db.find_git_scan(url, br, sha, f):
            already.append(f)
            continue
        sid = uuid.uuid4().hex
        scanner.scan_dir(sid).mkdir(parents=True, exist_ok=True)
        db.add_scan(sid, owner["id"], clean_name(f"{label} {br} {f}".replace("/", "-")), "git",
                    f"{label} / {f}"[:160], repo_url=url, branch=br, commit_sha=sha, subfolder=f)
        pool.submit(scanner.run_scan, sid)
        created.append({"folder": f, "scan_id": sid})
    return {"scans": created, "already_scanned": already}


def _load(request, sid):
    u = me(request)
    if not u:
        return None, None
    if not re.fullmatch(r"[0-9a-f]{32}", sid):
        return u, None
    s = db.get_scan(sid)
    return u, (s if can_access(u, s) else None)


@app.get("/scans/{sid}")
def scan_detail(request: Request, sid: str, standalone: bool = False):
    u, s = _load(request, sid)
    if not u:
        return deny(request)
    if not s:
        return Response("Scan not found", 404)
    rows, fixes = [], []
    if s["status"] == "done":
        rows = scanner.parse_grype(scanner.scan_dir(sid) / "vulns.json")
        fixes = scanner.fix_first(rows)
    return render(request, "scan.html", u, scan=s, rows=rows, fixes=fixes, standalone=False, css=None)


@app.get("/scans/{sid}/report.html")
def scan_report(request: Request, sid: str):
    u, s = _load(request, sid)
    if not u:
        return deny(request)
    if not s or s["status"] != "done":
        return Response("Report not available", 404)
    rows = scanner.parse_grype(scanner.scan_dir(sid) / "vulns.json")
    css = (BASE / "static" / "style.css").read_text()
    resp = templates.TemplateResponse(
        request, "scan.html",
        dict(scan=s, rows=rows, fixes=scanner.fix_first(rows), standalone=True, css=css,
             user=None, csrf="", kinds=KINDS))
    resp.headers["Content-Disposition"] = f'attachment; filename="report-{clean_name(s["name"]).replace(" ", "_")}.html"'
    return resp


@app.get("/scans/{sid}/{what}")
def scan_file(request: Request, sid: str, what: str):
    files = {"sbom.json": "sbom.spdx.json", "vulns.json": "vulns.json"}
    u, s = _load(request, sid)
    if not u:
        return deny(request)
    if not s or what not in files or s["status"] != "done":
        return Response("File not found", 404)
    p = scanner.scan_dir(sid) / files[what]
    return FileResponse(p, media_type="application/json",
                        filename=f"{clean_name(s['name']).replace(' ', '_')}-{files[what]}")


@app.post("/scans/{sid}/delete")
def scan_delete(request: Request, sid: str, token: str = Form("")):
    u, s = _load(request, sid)
    if not u:
        return deny(request)
    if s and check_csrf(request, token):
        db.delete_scan(sid)
        shutil.rmtree(scanner.scan_dir(sid), ignore_errors=True)
    return RedirectResponse("/scans?msg=Scan+deleted", 303)


# ---------------- admin ----------------
def admin_only(request):
    u = me(request)
    return u if u and u["is_admin"] else None


@app.get("/admin/users")
def users_page(request: Request):
    u = admin_only(request)
    if not u:
        return deny(request)
    return render(request, "users.html", u, users=db.list_users(), msg=request.query_params.get("msg"))


@app.post("/admin/users")
def users_create(request: Request, username: str = Form(...), password: str = Form(...),
                 is_admin: str = Form(""), token: str = Form("")):
    u = admin_only(request)
    if not u:
        return deny(request)
    if not check_csrf(request, token):
        return RedirectResponse("/admin/users?msg=Session+expired", 303)
    username = username.strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]{3,40}", username):
        return RedirectResponse("/admin/users?msg=Username+must+be+3-40+characters+(letters,+digits,+._-)", 303)
    if len(password) < 10:
        return RedirectResponse("/admin/users?msg=Password+must+be+at+least+10+characters", 303)
    if db.get_user_by_name(username):
        return RedirectResponse("/admin/users?msg=That+username+already+exists", 303)
    db.create_user(username, password, admin=bool(is_admin))
    return RedirectResponse("/admin/users?msg=User+created", 303)


@app.post("/admin/users/{uid}/delete")
def users_delete(request: Request, uid: int, token: str = Form("")):
    u = admin_only(request)
    if not u:
        return deny(request)
    if check_csrf(request, token) and uid != u["id"]:
        for s in db.list_scans(uid):
            shutil.rmtree(scanner.scan_dir(s["id"]), ignore_errors=True)
            db.delete_scan(s["id"])
        db.delete_user(uid)
    return RedirectResponse("/admin/users?msg=User+deleted", 303)


@app.get("/healthz")
def health():
    return {"ok": True}
