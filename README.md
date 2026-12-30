# SBOM Portal

Developers upload their code or a Docker image. The portal builds an SPDX SBOM with Syft, scans it for vulnerabilities with Grype,
and shows a report with a "fix these first" list. Uploaded code is never executed.

## Run

```bash
cp .env.example .env
nano .env            # set ADMIN_PASSWORD and SECRET_KEY
docker compose up -d --build
```

Open `http://<server-ip>:8088`, log in as admin, and create developer accounts on the **Users** page.

## Upload types

| Type | What to upload | Note |
|---|---|---|
| Source code | zip of the project | Include lock files (requirements.txt, packages.lock.json, package-lock.json). A .csproj alone does not reveal all NuGet packages |
| Publish/build | zip of the .NET publish folder | `*.deps.json` is required |
| Docker image | `docker save app:1.0 -o app.tar` | OS packages are scanned too |

## Git integration (GitLab)

Developers can paste a repository URL (and optionally a branch) on the **Scans** page instead of uploading a zip.
GitLab can also trigger a scan automatically on every push.

1. In `.env` set `GIT_ALLOWED_HOSTS` to your GitLab host (for example `gitlab.example.com`).
2. Create a read-only token in GitLab (group or project **Settings > Access tokens**, role *Reporter*, scope `read_repository`)
   and put it in `GITLAB_TOKEN`. For several projects, use a group access token.
3. For auto scan on push, set `GITLAB_WEBHOOK_SECRET` to a random string, then in each GitLab project go to
   **Settings > Webhooks** and add:
   - URL: `http://<portal-host>:8088/hooks/gitlab`
   - Secret token: the same value
   - Trigger: **Push events** (you can limit it to the branch you care about)
   - If the portal is on a private IP, an admin must enable *Allow requests to the local network from webhooks* in GitLab
     (Admin > Settings > Network > Outbound requests).
4. `docker compose up -d --build`

### Repos with several applications (one folder per app)

- **Manual scan:** enter the repo URL, the **branch**, and the **App folder** (for example `CMSPortal`). Only that folder is
  downloaded and scanned. Leave the folder empty to scan the whole branch.
- **Auto scan on push:** the webhook looks at the files changed in the push and scans each top-level folder that changed
  (one scan per application). Pushes that only touch files in the repo root are skipped. To limit it to certain apps,
  set `WEBHOOK_APP_FOLDERS=CMSPortal,PFIP`. Set `WEBHOOK_BRANCHES` to choose which branches are scanned.

By default only a project's default branch is scanned on push (change with `WEBHOOK_BRANCHES`). A commit that was already
scanned is skipped. Webhook scans belong to `WEBHOOK_USER` and are visible to admins.

Safety: only hosts in `GIT_ALLOWED_HOSTS` can be cloned, credentials in URLs are rejected, the token is never shown in logs,
git hooks, submodules and LFS are disabled, and the cloned code is only read, never executed.

## Security notes

- Keep it on an internal network, or behind nginx/HTTPS (then set `COOKIE_SECURE=true`).
- Passwords are hashed with scrypt; CSRF tokens and login rate limiting are enabled.
- Each developer sees only their own scans; admins see everything.
- The original upload is deleted after scanning. Only the SBOM and scan result are kept.
- The container runs as non-root. The Docker socket is **not** mounted, so images are scanned only from a `.tar` file.

## Grype database

On the first scan Grype downloads its vulnerability database from the internet (cached in `/data/grype-db`).
For an offline server, prepare the DB on another machine, import it with `grype db import`, place it in that folder,
and set `GRYPE_DB_AUTO_UPDATE=false`.

## Backup

Everything lives in the `sbom-data` volume (users, scans, results).
