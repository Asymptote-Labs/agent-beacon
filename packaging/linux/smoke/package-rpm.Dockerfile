# The container smoke-package.sh installs the .rpm in: Rocky Linux with systemd as PID 1, because
# RHEL and its rebuilds are what RPM fleets run. Its image already has curl-minimal, which conflicts
# with the curl package. binutils is for readelf. Built by image.sh, which CI pulls prebuilt from
# GHCR (see .github/workflows/smoke-images.yml).
ARG BASE=rockylinux/rockylinux:9
FROM ${BASE}
# The metadata cache goes in the same layer: smoke-package.sh disables every repository, and the
# cache is 48 MB of an image every rpm smoke job pulls.
RUN dnf install -y -q systemd dbus ca-certificates iproute binutils diffutils \
     alsa-lib atk at-spi2-atk cairo cups-libs libdrm libXcomposite libXdamage libXfixes libxkbcommon \
     libXrandr mesa-libgbm nss pango liberation-fonts >/dev/null && dnf clean all >/dev/null
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
