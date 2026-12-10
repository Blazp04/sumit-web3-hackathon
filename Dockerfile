# BreachZero — API + audit toolchain.
# Build context: spi_hackathon/
# Ships the FastAPI server together with every tool the pipeline shells out to:
# Foundry (forge/anvil/cast), Slither, crytic-compile, Mythril, Echidna and Medusa.
# Records (runs, sessions, events, alerts) go to PostgreSQL via DATABASE_URL; evidence bundles
# (workspaces, versions, transcripts, reports) go to /app/runs: mount a volume there.
# Health check: GET /api/health
# Works on amd64 and arm64.

ARG FOUNDRY_VERSION=v1.10.0
ARG ECHIDNA_VERSION=2.4.0
ARG MEDUSA_VERSION=v1.5.1

# ---------------------------------------------------------------- medusa (Go, built from source:
# upstream only publishes a linux-x64 binary)
FROM golang:1.25-bookworm AS medusa
ARG MEDUSA_VERSION
RUN git clone --depth 1 --branch "${MEDUSA_VERSION}" https://github.com/crytic/medusa /src
WORKDIR /src
RUN go build -trimpath -ldflags="-s -w" -o /out/medusa .

# ---------------------------------------------------------------- shared base
FROM python:3.12-slim-bookworm AS base
COPY --from=ghcr.io/astral-sh/uv:0.13.6 /uv /uvx /bin/
ENV PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_TOOL_DIR=/opt/uv/tools \
    UV_TOOL_BIN_DIR=/opt/uv/bin \
    UV_PYTHON_INSTALL_DIR=/opt/uv/python

# ---------------------------------------------------------------- python tools + binaries
FROM base AS tools
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential pkg-config libssl-dev libffi-dev \
      libgmp-dev curl ca-certificates git \
 && rm -rf /var/lib/apt/lists/*
# Some Mythril dependencies have no wheels on every platform and build with Rust.
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
ENV PATH="/root/.cargo/bin:$PATH"

# Each tool gets its own isolated environment (their pins conflict with each other and with web3 7).
RUN uv tool install slither-analyzer --python 3.12 \
 && uv tool install crytic-compile --python 3.12 \
 && uv tool install mythril --python 3.11 --with "setuptools<70"

ARG FOUNDRY_VERSION
ARG ECHIDNA_VERSION
RUN set -eux; mkdir -p /opt/bin; \
    case "$(uname -m)" in \
      x86_64)  f=amd64; e=x86_64 ;; \
      aarch64) f=arm64; e=aarch64 ;; \
      *) echo "unsupported arch $(uname -m)"; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/foundry-rs/foundry/releases/download/${FOUNDRY_VERSION}/foundry_${FOUNDRY_VERSION}_linux_${f}.tar.gz" \
      | tar -xz -C /opt/bin forge anvil cast; \
    curl -fsSL "https://github.com/crytic/echidna/releases/download/v${ECHIDNA_VERSION}/echidna-${ECHIDNA_VERSION}-${e}-linux.tar.gz" \
      | tar -xz -C /opt/bin; \
    chmod +x /opt/bin/*
COPY --from=medusa /out/medusa /opt/bin/medusa

# ---------------------------------------------------------------- runtime
FROM base
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates libgmp10 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=tools /opt/uv /opt/uv
COPY --from=tools /opt/bin /opt/bin
ENV PATH="/app/.venv/bin:/opt/bin:/opt/uv/bin:$PATH"

WORKDIR /app

# Python dependencies first (cached unless pyproject.toml changes).
COPY pyproject.toml README.md ./
RUN uv venv /app/.venv --python /usr/local/bin/python3.12 \
 && uv pip install --python /app/.venv/bin/python -r pyproject.toml

# The app resolves vendor/, config/, examples/ and runs/ relative to the source tree,
# so it is installed in editable mode from /app.
COPY src ./src
RUN uv pip install --python /app/.venv/bin/python --no-deps -e .
COPY config ./config
COPY examples ./examples
COPY vendor ./vendor

# Warm the solc cache so the first audit does not wait on a compiler download.
RUN set -eux; ws=$(mktemp -d); mkdir -p "$ws/src" "$ws/lib"; \
    cp examples/contracts/CommunityVault.sol "$ws/src/"; \
    printf '[profile.default]\nsrc = "src"\nout = "out"\nlibs = ["lib"]\n' > "$ws/foundry.toml"; \
    (cd "$ws" && forge build); rm -rf "$ws"; \
    forge --version; anvil --version; slither --version; crytic-compile --version || true; \
    myth version; echidna --version; medusa --version

RUN mkdir -p /app/runs

EXPOSE 8787

CMD ["breachzero", "serve", "--host", "0.0.0.0", "--port", "8787"]
