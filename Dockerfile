# The production image of the PayTrace backend. DEPLOYMENT.md explains how to use it.
# No setting or secret is built in. They are given when the container starts, so the same tested
# image can run anywhere. The same image also runs the migrations and the admin script.

# Pinned to an exact version, because a tag can later point to something else.
# Dependabot opens a pull request when there is a newer one.
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.14-alpine@sha256:9d944bbbe74e157fd2489f44c5217fdf29c5edde90a11f1a99626570ae0ce193 AS base
WORKDIR /app

# 1. Install the exact packages from the lockfile, without the tools for development.
FROM base AS packages
COPY --from=uv /uv /bin/uv
COPY pyproject.toml uv.lock ./
# --no-build refuses packages that would run their own code while being installed, which is a common
# way to attack a build.
RUN UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never uv sync --locked --no-dev --no-build --compile-bytecode

# 2. The image that runs. It has no tests, build tools or package manager.
FROM base AS run
# Links the published image to this repository. Without it GitHub may refuse the image.
LABEL org.opencontainers.image.source=https://github.com/Malhanjatin/PayTrace_Backend
ENV PATH=/app/.venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Security updates that are newer than the Python image. pip is not needed to run.
RUN apk upgrade --no-cache \
  && rm -rf /usr/local/lib/python3.14/site-packages/pip* /usr/local/lib/python3.14/ensurepip /usr/local/bin/pip* \
  && adduser -S -D -H -u 10001 paytrace
# The files belong to root, so the server cannot change its own code.
COPY --from=packages /app/.venv ./.venv
COPY alembic.ini ./
COPY migrations ./migrations
COPY app ./app
USER paytrace
EXPOSE 8010
# /health does not use the database, so this says only whether the API itself works.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8010/health', timeout=4)"]
CMD ["python", "-m", "app", "--host", "0.0.0.0"]
