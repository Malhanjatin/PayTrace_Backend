# Docker, CI and CD

How a change gets from your computer to production, and what stops it on the way. The frontend works in
the same way, so a step you know from there is the same here.

**A build that failed cannot be released.** Going live is always a separate step that you start and
approve. Putting the image on a server is not automatic yet, because the hosting has not been chosen. See
[What is missing for a live site](#what-is-missing-for-a-live-site).

## The path of a change

```text
git commit      Hook: secrets, lint
git push        Hook: secrets, packages, types
GitHub          security       Secrets in the whole history, known problems in packages
                code-security  Semgrep looks for unsafe code
                code           Types, lint, tests with a real database, migrations back and forth
                image          Build the image, test it in production mode, vulnerability scan
                codeql         Scan our own code for security mistakes
                gate           "Ready for main": passes only if all five passed
main only       publish        Sends the tested image to GitHub's registry and signs it
------------------------------------------------------------------ not live until here
you start it    Release        Checks everything again, asks for approval, then moves "production"
every day       Monitor        Scans the packages and the live image for new problems
```

The jobs are in `.github/workflows/`: `checks.yml`, `release.yml` and `monitor.yml`. The image that goes
live is the same file that was tested. It is never built a second time.

## What stops a bad build

| If this happens | Then |
| --- | --- |
| A test, type check, lint, build or scan fails | `gate` fails, `publish` does not run, so there is no image to release |
| A job is cancelled or skipped | `gate` counts it as failed |
| Someone wants to merge a failing change | GitHub refuses, once the rule for `main` is on |
| Someone releases a commit whose checks failed, or that is not on `main` | `check-release.sh` refuses |
| Someone replaces the image in the registry | The signature does not match, so it is refused |
| A problem became known after the image was built | The release scans again and stops |
| The image does not start, or a login does not work | `tests_image/` stops the release before anyone is asked |
| Nobody is set up to approve | Refused, because GitHub would skip the approval |
| Two releases start at once | The second one waits |

`tests/test_pipeline.py` tests these refusals, so a later change cannot remove one unnoticed.

## Set this once on GitHub

**Until you do this, a direct push or merge to `main` is not blocked, and every release is refused.**

1. **Protect `main`.** Wait for one green run. Then open **Settings → Rules → Rulesets → New ruleset →
   Import a ruleset** and choose `.github/rulesets/main.json`. From then on `git push` to `main` is
   refused. Work on a branch and open a pull request:

   ```sh
   git switch -c my-change
   git push -u origin my-change
   ```

2. **Protect production.** Open **Settings → Environments → New environment** and name it `production`.
   Turn on **Required reviewers** and add yourself. Under **Deployment branches and tags** choose
   **Selected branches and tags** and add `main`.
3. **Protect against secrets.** Under **Settings → Advanced Security**, turn on secret scanning and push
   protection.

In a private repository, GitHub's free plan offers neither rulesets nor required reviewers, and it
cannot sign the image, so `publish` fails there.

## Release a version

1. Wait until **Checks** is green on `main`, and copy the full commit id.
2. **Change the database first**, if the version has a new migration. See the next section.
3. On GitHub open **Actions → Release → Run workflow**. Keep the branch `main` and paste the id.
4. When the checks have passed, GitHub asks for approval. Look at the commit, then approve.

The image name `production` now points to that version. The summary of the run shows the version before.

To go back, run **Release** with the commit id that worked, and tick **rollback**. Nothing is built again.
New findings of the scan do not stop it, because the old version may be the safer one. The database is not
changed back, so write migrations that the version before can still work with: first add, and remove only
in a later release.

## Change the database

The image runs the migrations too. This is a separate step, because the API must never have the owner's
password:

```sh
docker run --rm --env DATABASE_OWNER_URL <image> alembic upgrade head
```

The address needs `?ssl=verify-full` or `?ssl=require`, or the command stops. The admin script works in
the same way. `create-user` asks for the password, so it needs `-it`:

```sh
docker run --rm -it --env DATABASE_OWNER_URL <image> python -m app.cli create-user --company-id <id> --email <email>
```

Make a backup first, and try the migration on a copy of the real data.

## Settings of the container

| Name | Value in production |
| --- | --- |
| `APP_ENV` | `production` |
| `DATABASE_URL` | Address with the user `paytrace_app`, ending in `?ssl=verify-full` or `?ssl=require` |
| `FRONTEND_PROXY_SECRET` | Same value as in the frontend, at least 32 characters |

README.md lists the optional ones. Give them when the container starts, from the secret store of your
hosting. Never write them in the Dockerfile, in `docker-compose.yml` or in a GitHub workflow. If one is
missing or unsafe, the container stops at once and says which.

The API listens on port 8010. Give the container these limits, which the tests use too, and at least 10
seconds to stop:

```text
--read-only --cap-drop ALL --security-opt no-new-privileges:true --memory 512m --pids-limit 200
```

## Try the image on your computer

Stop `python -m app` first, because both use port 8010. Then run:

```sh
docker compose --profile api up --build
```

It uses your development database and runs in development mode, because production mode refuses a database
connection without encryption. The tests run the image in production mode, with a new database that they
delete afterwards:

```sh
docker build -t paytrace-backend .
uv run pytest tests_image
```

## The published image

```text
ghcr.io/malhanjatin/paytrace_backend:<full commit id>   one tested version
ghcr.io/malhanjatin/paytrace_backend:main               the newest tested version, not live
ghcr.io/malhanjatin/paytrace_backend:production         the version that was released
```

It holds our code and no secrets. Check on GitHub under **Packages** whether it is private or public. It
is built for normal Intel and AMD servers (amd64).

## How it is kept safe

| Risk | Protection |
| --- | --- |
| A secret ends up in the image | `.dockerignore` keeps out everything that is not listed. Settings are given only at start. A test and the scan both look for secrets. |
| Someone breaks into the server process | It is not root and cannot change its own code. The image has no pip, uv, compiler or tests. |
| Known holes in Linux or packages | Linux updates are installed in each build. Trivy fails the build for a high or critical problem that has a fix. pip-audit fails it for any known problem in a package. |
| A tool or base image is replaced by a harmful one | Actions and images are pinned to exact versions. Packages come from the lockfile and cannot run code while the image is built. |
| A pull request misuses the workflow | Every job may only read. Only `publish` and the last step of a release may write. Neither runs for a pull request, and neither runs project code. |
| A long-lived password for publishing leaks | There is none. GitHub makes a token for each run, and it stops working afterwards. |

Dependabot opens pull requests with newer versions every week. It cannot see the versions of gitleaks and
Semgrep in `checks.yml`, so update those by hand now and then.

## What is missing for a live site

Choose the hosting first. It then needs:

1. **A PostgreSQL database** with encryption, backups and the two users from `docker/init-db.sh`. Test
   restoring a backup.
2. **A private network.** Only the frontend server may reach port 8010. See "Known limits" in README.md.
3. **HTTPS** between the frontend and this API, if they are not in the same private network.
4. **A deploy step** at the end of `release.yml`. It must start the image by its digest, wait until
   `/ready` answers, and return to the version before if it does not.
5. **A daily job** for `python -m app.cli delete-old-sessions`.

## When something fails

| Problem | What to do |
| --- | --- |
| The container stops at once | A setting is missing or unsafe. The log names it. |
| `/health` works but `/ready` says 503 | The database cannot be reached, or `DATABASE_URL` is wrong |
| Trivy finds a problem in Linux | Run the workflow again, which installs newer updates. If it stays, use a newer Python image in the Dockerfile. |
| A package has a known problem | `uv lock --upgrade-package <name>`, then commit `uv.lock` |
| `ModuleNotFoundError` only in the image | A new top-level folder is missing in `.dockerignore` and in the Dockerfile |
| A release is "REFUSED" | The message says why. The environment is explained under "Set this once on GitHub". |
| CodeQL or Semgrep finds a problem | Fix the code. Do not turn the rule off without asking the project owner. |
| `publish` says "denied" | In the package's settings on GitHub, give this repository write access |
