# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Package acquisition only. Tests run separately with --network=none.
ARG BASE
FROM ${BASE}
RUN set -eu; if command -v apt-get >/dev/null; then \
      apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates gcc libc6-dev binutils cmake make pkg-config linux-libc-dev \
        libelf-dev zlib1g-dev python3 git libseccomp2 passwd; \
    else \
      dnf -y --setopt=install_weak_deps=False install \
        ca-certificates gcc glibc-devel binutils cmake make pkgconf-pkg-config kernel-headers \
        elfutils-libelf-devel zlib-ng-compat-devel python3 git-core libseccomp shadow-utils; \
    fi; useradd --uid 1537 --create-home firstuser
USER 1537
ENV HOME=/home/firstuser
ENV PATH="/home/firstuser/bin:${PATH}" MODULAR_TELEMETRY_ENABLED=0
WORKDIR /home/firstuser
COPY --chown=1537:1537 source/ checkout/
COPY --chown=1537:1537 dist/ dist/
ARG PIXI_INSTALLER
RUN mkdir archive && (cd dist && sha256sum --strict --check SHA256SUMS.txt && \
        tar xzf libbpf-mojo-*-source.tar.gz --strip-components=1 -C ../archive) && \
    python3 "$PIXI_INSTALLER" --prefix "$HOME" && \
    pixi install --frozen --manifest-path checkout/pixi.toml && \
    pixi install --frozen --manifest-path archive/pixi.toml && \
    python3 -c 'import json,urllib.request; p=json.load(open("checkout/toolchain.lock.json"))["toolchain"]["libbpf_source"]; urllib.request.urlretrieve(p["tarball_url"], "libbpf.tar.gz")'
ENV LMB_LIBBPF_ARCHIVE=/home/firstuser/libbpf.tar.gz PIXI_OFFLINE=true
CMD ["bash", "checkout/tests/passive/matrix.sh"]
