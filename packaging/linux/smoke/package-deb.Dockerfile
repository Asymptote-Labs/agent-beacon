# The container smoke-package.sh installs the .deb in: Ubuntu with systemd as PID 1. binutils is for
# readelf, which checks the packaged Vector is static. Built by image.sh, which CI pulls prebuilt
# from GHCR (see .github/workflows/smoke-images.yml).
ARG BASE=ubuntu:24.04
FROM ${BASE}
# --error-on=any: a failed index download fails here, naming the mirror, rather than surfacing later
# as "Unable to locate package". The lists go in the same layer: no smoke test reads a repository
# (see smoke-package.sh), and they are 54 MB of an image every package smoke job pulls.
RUN apt-get update -qq --error-on=any && apt-get install -y -qq systemd systemd-sysv dbus libpam-systemd curl ca-certificates iproute2 binutils \
     libnss3 libatk-bridge2.0-0t64 libcups2t64 libdrm2 libxkbcommon0 libxcomposite1 libxdamage1 \
     libxfixes3 libxrandr2 libgbm1 libasound2t64 libpango-1.0-0 libcairo2 libxss1 fonts-liberation >/dev/null \
  && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
