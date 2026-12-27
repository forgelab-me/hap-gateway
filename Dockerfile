# syntax=docker/dockerfile:1

# Pinned by digest so two builds give the same base; the tag is kept for readers. To take a newer Python
# patch release or security fix: `docker pull python:3.13-slim`, then put its digest here
# (`docker inspect python:3.13-slim --format '{{index .RepoDigests 0}}'`).
ARG PYTHON_IMAGE=python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f


# --- build: everything pip needs, none of which ends up in the final image --------------------------------
FROM ${PYTHON_IMAGE} AS build

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PATH=/opt/venv/bin:$PATH
RUN python -m venv /opt/venv
WORKDIR /app

# Dependencies first, from the hash-checked lockfile (requirements.lock, see its header to regenerate it):
# this layer is rebuilt only when the lockfile changes, not on every code edit.
COPY requirements.lock ./
RUN pip install --require-hashes -r requirements.lock

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-deps .


# --- runtime ----------------------------------------------------------------------------------------------
FROM ${PYTHON_IMAGE}

LABEL org.opencontainers.image.title="hap-gateway" \
      org.opencontainers.image.description="Headless HomeKit controller with an HTTP API, for accessories without any Apple device." \
      org.opencontainers.image.licenses="MIT"

ENV PATH=/opt/venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    HAPGW_DATA=/data \
    HAPGW_HOST=0.0.0.0 \
    HAPGW_PORT=8480 \
    HAPGW_IN_CONTAINER=1

# A regular (non-"system") account, so useradd does not complain about the uid being above SYS_UID_MAX, and
# uid and gid are both 10001. /data must be owned by it: with a bind mount, `chown 10001 <host folder>`.
RUN groupadd --gid 10001 hapgw \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /data --shell /usr/sbin/nologin hapgw \
 && mkdir /data && chown 10001:10001 /data
COPY --from=build /opt/venv /opt/venv

USER 10001:10001
WORKDIR /data

# No VOLUME instruction on purpose: it would silently create an anonymous volume holding the pairing keys
# whenever `-v` is forgotten. Mount one yourself (-v hap-gateway-data:/data); without it the gateway says so
# in its log.

# Indicative only (the image's default port): EXPOSE cannot follow HAPGW_PORT.
EXPOSE 8480

# Asks the address the gateway really listens on (HAPGW_HOST / HAPGW_PORT).
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s \
  CMD ["hap-gateway", "healthcheck"]

# HomeKit accessories are found by mDNS multicast: run with --network host (Linux).
CMD ["hap-gateway"]
