FROM aquasec/trivy:0.77.0 AS trivy
FROM anchore/grype:v0.124.0 AS grype
FROM anchore/syft:v1.58.0 AS syft

# dive and dockle have had no release since early 2025, and their release
# binaries carry Go 1.24.1 / 1.22.10 and old x/net, compress and xz modules.
# osv-scanner's release binaries trail the current Go. All three are built here from their
# release tag (checked against the commit, so a moved tag fails the build) with
# a current Go and the dependency fixes that still compile. Left out on
# purpose: docker/docker 28.5 and selinux 1.13 for dockle, which break its
# containers/image and filepath-securejoin.
FROM golang:1.27.5-trixie AS gotools
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
WORKDIR /src
ARG DIVE_VERSION=0.13.1
ARG DIVE_COMMIT=fe98c8a2eb08c443a36e3cc7568078909e298433
RUN git -c advice.detachedHead=false clone -q --depth 1 --branch v${DIVE_VERSION} https://github.com/wagoodman/dive.git dive \
    && cd dive && test "$(git rev-parse HEAD)" = "${DIVE_COMMIT}" \
    && go get golang.org/x/net@v0.65.0 golang.org/x/text@v0.45.0 golang.org/x/sys@v0.51.0 \
        github.com/klauspost/compress@v1.20.2 github.com/go-viper/mapstructure/v2@v2.4.0 \
        github.com/docker/docker@v28.5.2+incompatible github.com/docker/cli@v29.2.0+incompatible \
        go.opentelemetry.io/otel@v1.48.0 go.opentelemetry.io/otel/trace@v1.48.0 \
    && go mod tidy \
    && go build -ldflags "-s -w -X main.version=${DIVE_VERSION}" -o /out/dive .
ARG DOCKLE_VERSION=0.4.15
ARG DOCKLE_COMMIT=54368575d2a0c34a82fb05c904b8207284a64891
RUN git -c advice.detachedHead=false clone -q --depth 1 --branch v${DOCKLE_VERSION} https://github.com/goodwithtech/dockle.git dockle \
    && cd dockle && test "$(git rev-parse HEAD)" = "${DOCKLE_COMMIT}" \
    && go get golang.org/x/net@v0.65.0 golang.org/x/text@v0.45.0 golang.org/x/sys@v0.51.0 golang.org/x/oauth2@v0.27.0 \
        github.com/klauspost/compress@v1.20.2 github.com/ulikunitz/xz@v0.5.18 github.com/moby/sys/user@v0.4.1 \
    && go mod tidy \
    && go build -ldflags "-s -w -X github.com/goodwithtech/dockle/pkg.version=${DOCKLE_VERSION}" -o /out/dockle ./cmd/dockle
ARG OSV_SCANNER_VERSION=2.8.1
ARG OSV_SCANNER_COMMIT=1ee9155198d8701459969e99cf07c9520a7f2111
RUN git -c advice.detachedHead=false clone -q --depth 1 --branch v${OSV_SCANNER_VERSION} https://github.com/google/osv-scanner.git osv-scanner \
    && cd osv-scanner && test "$(git rev-parse HEAD)" = "${OSV_SCANNER_COMMIT}" \
    && go get golang.org/x/net@v0.65.0 go.opentelemetry.io/otel@v1.48.0 go.opentelemetry.io/otel/trace@v1.48.0 \
    && go mod tidy \
    && go build -ldflags "-s -w -X github.com/google/osv-scanner/v2/internal/version.OSVVersion=${OSV_SCANNER_VERSION}" \
        -o /out/osv-scanner ./cmd/osv-scanner
# Debian's skopeo 1.18 is built with Go 1.24.4: govulncheck found 60 vulnerable
# stdlib functions in it, in the binary that talks to user-named registries. A
# static build needs no cgo: signatures go through the pure-Go OpenPGP backend
# and the btrfs / devicemapper graph drivers (unused, skopeo only copies to
# docker-archive) are left out. It also drops gpgme, gnupg and the CNI plugins
# that Debian's package pulled in.
ARG SKOPEO_VERSION=1.25.2
ARG SKOPEO_COMMIT=bd981d14098835b559d02e7ca46d2a9696490e12
RUN git -c advice.detachedHead=false clone -q --depth 1 --branch v${SKOPEO_VERSION} https://github.com/containers/skopeo.git skopeo \
    && cd skopeo && test "$(git rev-parse HEAD)" = "${SKOPEO_COMMIT}" \
    && go get github.com/go-jose/go-jose/v4@v4.1.9 golang.org/x/crypto@v0.61.0 golang.org/x/net@v0.65.0 \
        golang.org/x/text@v0.45.0 golang.org/x/sys@v0.51.0 google.golang.org/grpc@v1.85.1 \
        go.opentelemetry.io/otel@v1.48.0 go.opentelemetry.io/otel/trace@v1.48.0 \
    && go mod tidy && go mod vendor \
    && go build -tags "containers_image_openpgp exclude_graphdriver_btrfs exclude_graphdriver_devicemapper" \
        -ldflags "-s -w" -o /out/skopeo ./cmd/skopeo
# govulncheck (Go reachability scanner): same tag-and-commit check. Source mode
# type-checks the scanned module through `go list`, so the runtime image also
# gets this stage's Go toolchain, trimmed to what `go list` needs: no docs,
# tests, testdata or wasm, and of pkg/tool only compile / asm / cgo / link
# (the go command asks compile for its version when it builds action IDs).
ARG GOVULNCHECK_VERSION=1.11.0
ARG GOVULNCHECK_COMMIT=039e9e7ff8de846d324f0c5d818718b35cb10194
RUN git -c advice.detachedHead=false clone -q --depth 1 --branch v${GOVULNCHECK_VERSION} https://github.com/golang/vuln.git vuln \
    && cd vuln && test "$(git rev-parse HEAD)" = "${GOVULNCHECK_COMMIT}" \
    && go build -ldflags "-s -w" -o /out/govulncheck ./cmd/govulncheck \
    && cp -a "$(go env GOROOT)" /out/goroot \
    && cd /out/goroot && rm -rf api doc misc test lib/wasm pkg/obj \
    && find src -type d -name testdata -prune -exec rm -rf {} + \
    && find pkg/tool -mindepth 2 -maxdepth 2 -type f ! -name compile ! -name asm ! -name cgo ! -name link -delete

# .NET 10 (LTS) has no GA Debian image; only /usr/share/dotnet (a portable,
# distro-agnostic linux-x64 build) is copied, so the Ubuntu-based tag is fine.
FROM mcr.microsoft.com/dotnet/runtime:10.0-noble AS dotnet
FROM python:3.14-slim

# Install git for source repo cloning, plus the Debian security fixes that
# landed after the python image was built. curl and unzip only serve the
# downloads below and are purged after them.
# OS_PACKAGES_DATE (CI passes the day's date) is part of this layer's cache key: without it a
# cached build kept the upgrade from the day the base image last changed, fixes and all.
ARG OS_PACKAGES_DATE=
RUN echo "OS packages as of ${OS_PACKAGES_DATE:-the cache}" \
    && apt-get update && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends git ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/*

# Copy scanner binaries from official images
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=grype /grype /usr/local/bin/grype
COPY --from=syft /syft /usr/local/bin/syft

# Dockle, osv-scanner, Dive (Docker image layer analysis) and skopeo (image
# fetching for Dive and digests), built above. skopeo refuses to run without a
# signature policy; this is the default Debian's containers-common ships.
COPY --from=gotools /out/dockle /out/osv-scanner /out/dive /out/skopeo /out/govulncheck /usr/local/bin/
# Go toolchain for govulncheck's source mode (`go list`), see the gotools stage.
COPY --from=gotools /out/goroot /usr/local/go
ENV PATH="/usr/local/go/bin:${PATH}" \
    GOTOOLCHAIN=local
RUN mkdir -p /etc/containers \
    && printf '{"default":[{"type":"insecureAcceptAnything"}]}\n' > /etc/containers/policy.json

# Install Semgrep (SAST scanner) into its own venv. Semgrep pins its deps tightly
# (opentelemetry-api ~=1.37, click ~=8.1); installed into the system
# site-packages, the app's `poetry install` below upgraded them underneath it
# (FastAPI >= 0.14x requires opentelemetry-api >= 1.44) and semgrep failed to
# import (`cannot import name '_ExtendedAttributes'`). semgrep>=1.16x no longer
# imports pkg_resources, so no setuptools pin is needed. 1.183 pins PyJWT >= 2.15
# and mcp 1.29 (1.164: PyJWT 2.12, mcp 1.23). pip leaves the venv afterwards:
# nothing runs it, and its vendored urllib3 / msgpack showed up as findings.
RUN python -m venv /opt/semgrep \
    && /opt/semgrep/bin/pip install --no-cache-dir semgrep==1.189.0 \
    && /opt/semgrep/bin/python -m pip uninstall -y -q pip \
    && ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep

# Install TruffleHog (secret scanner), checked against the release's checksums.txt.
ARG TRUFFLEHOG_VERSION=3.100.1
ARG TRUFFLEHOG_SHA256=b2460688116f29ce33f1afe16d14fef3fa3db928e74ba55a6c9fed392c60ad69
RUN curl -fsSL "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_amd64.tar.gz" \
        -o /tmp/trufflehog.tar.gz \
    && echo "${TRUFFLEHOG_SHA256}  /tmp/trufflehog.tar.gz" | sha256sum -c - \
    && tar xzf /tmp/trufflehog.tar.gz -C /usr/local/bin trufflehog \
    && rm /tmp/trufflehog.tar.gz

# Install .NET 10 runtime (required for DevSkim CLI — framework-dependent build)
# Globalization-invariant mode avoids needing libicu (DevSkim is pattern-matching, locale-agnostic)
COPY --from=dotnet /usr/share/dotnet /usr/share/dotnet
ENV DOTNET_ROOT=/usr/share/dotnet \
    PATH="/usr/share/dotnet:${PATH}" \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_NOLOGO=1 \
    DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1

# Install DevSkim (Microsoft SAST scanner — no-build, native SARIF output)
# GitHub releases after v1.0.59 ship no binaries; the CLI is published only as
# the `Microsoft.CST.DevSkim.CLI` dotnet tool on NuGet. A dotnet-tool .nupkg is
# a zip holding a framework-dependent build (`dotnet devskim.dll`), so the .NET 10
# runtime above is enough — no SDK. We take the net10.0 build, keep only the
# linux-x64 native libs (libgit2), and expose it via a `devskim` wrapper so the
# scanner's argv is unchanged. The package hash is pinned.
ARG DEVSKIM_VERSION=1.0.103
ARG DEVSKIM_SHA256=ea8c70cca113563919909b64534b6d50f97af4b2941e1ea4bb434db7890a28af
RUN curl -fsSL "https://api.nuget.org/v3-flatcontainer/microsoft.cst.devskim.cli/${DEVSKIM_VERSION}/microsoft.cst.devskim.cli.${DEVSKIM_VERSION}.nupkg" \
    -o /tmp/devskim.nupkg \
    && echo "${DEVSKIM_SHA256}  /tmp/devskim.nupkg" | sha256sum -c - \
    && mkdir -p /tmp/devskim-extract \
    && unzip -q /tmp/devskim.nupkg 'tools/net10.0/any/*' -d /tmp/devskim-extract \
    && mv /tmp/devskim-extract/tools/net10.0/any /usr/local/lib/devskim \
    && find /usr/local/lib/devskim/runtimes -mindepth 1 -maxdepth 1 ! -name linux-x64 -exec rm -rf {} + \
    && printf '#!/bin/sh\nexec /usr/share/dotnet/dotnet /usr/local/lib/devskim/devskim.dll "$@"\n' > /usr/local/bin/devskim \
    && chmod +x /usr/local/bin/devskim \
    && rm -rf /tmp/devskim.nupkg /tmp/devskim-extract \
    && apt-get purge -y -q curl unzip && apt-get autoremove -y -q --purge \
    && rm -rf /var/lib/apt/lists/*

# Enable all Syft catalogers including binary detection
ENV SYFT_DEFAULT_CATALOGERS=all

# Disable Semgrep telemetry to reduce log noise and disk usage
ENV SEMGREP_SEND_METRICS=off

WORKDIR /scanner

# Install Python dependencies via Poetry. The lock file is copied too, so the
# image gets the locked versions instead of whatever is newest at build time.
# Poetry runs from a throwaway venv (with virtualenvs.create=false it installs
# into the base interpreter) and leaves with it, together with the system pip:
# virtualenv's bundled wheels and pip's vendored urllib3 / msgpack / setuptools
# were findings, and the sidecar never installs anything at runtime.
COPY pyproject.toml poetry.lock ./
RUN python -m venv /opt/poetry \
    && /opt/poetry/bin/pip install --no-cache-dir -q poetry==2.3.3 \
    && /opt/poetry/bin/poetry config virtualenvs.create false \
    && /opt/poetry/bin/poetry install --no-interaction --no-ansi --no-root --only main \
    && rm -rf /opt/poetry /root/.config/pypoetry /root/.cache \
    && python -m pip uninstall -y -q pip

# Copy application
COPY app ./app

# Install entrypoint that extends the system CA store with a user-supplied
# PEM (via HTTP_CA_BUNDLE) so git and the Go-based scanners trust it too.
COPY entrypoint.sh /scanner/entrypoint.sh
RUN chmod +x /scanner/entrypoint.sh

# Bake the build SHA into the image so the runtime can self-report via
# /version. Same mechanism as backend/Dockerfile.
ARG HECATE_BUILD_SHA=
RUN printf '%s' "${HECATE_BUILD_SHA}" > /scanner/app/.build_sha

EXPOSE 8080

ENTRYPOINT ["/scanner/entrypoint.sh"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
