#!/bin/sh
# Run by smoke-package.sh only in its disposable systemd container. Use the
# runner's Chrome, a fresh profile, fake upstreams and normal TLS verification.
set -eu
[ -f /.dockerenv ] || exit 1
policy=/etc/opt/chrome/policies/managed/beacon-netd.json
state=/etc/beacon/endpoint/netd
check_off() {
  test ! -e "$policy"
  test ! -e "$state"
  ! systemctl is-active --quiet beacon-netd.service
  ! systemctl is-active --quiet beacon-netd.socket
}
case "$1" in
  enable)
    check_off
    test -x /opt/beacon/bin/beacon-netd
    /opt/google/chrome/chrome --version
    cat /etc/os-release
    # A local, non-loopback test address for the proxy's normal upstream dialer.
    ip addr add 192.0.2.123/32 dev lo
    echo '192.0.2.123 claude.ai chatgpt.com' >>/etc/hosts
    /var/tmp/smoke-sites >/var/tmp/smoke-sites.log 2>&1 &
    for i in 1 2 3 4 5; do
      [ -f /run/smoke-upstream.pem ] && break
      sleep 1
    done
    test -f /run/smoke-upstream.pem
    mkdir -p /run/systemd/system/beacon-netd.service.d
    printf '[Service]\nEnvironment=SSL_CERT_FILE=/run/smoke-upstream.pem\n' >/run/systemd/system/beacon-netd.service.d/test.conf
    mkdir -p "$(dirname "$policy")"
    conflict="$(dirname "$policy")/other.json"
    echo '{"ProxyMode":"direct"}' >"$conflict"
    if beacon endpoint proxy enable --system --yes; then exit 1; fi
    check_off
    rm "$conflict"
    beacon endpoint proxy enable --system --yes
    test "$(stat -c '%a %U' "$state/ca/ca.key")" = '600 root'
    systemctl is-enabled beacon-netd.service
    cp "$policy" /var/tmp/first-policy
    ;;
  upgraded)
    cmp "$policy" /var/tmp/first-policy
    systemctl is-active beacon-netd.service beacon-netd.socket
    systemctl restart beacon-netd.service
    curl --retry 4 --retry-connrefused -fsS http://127.0.0.1:8899/healthz
    # An untrusted client must not switch the next browser connection to a tunnel.
    if curl --noproxy "" -x http://127.0.0.1:8899 -fsS https://claude.ai/; then exit 1; fi
    for site in claude.ai chatgpt.com; do
      timeout 45 su -s /bin/sh "$2" -c "/opt/google/chrome/chrome --headless --no-sandbox --disable-dev-shm-usage --disable-background-networking --disable-gpu --user-data-dir=/tmp/profile-$site --dump-dom https://$site/" >/var/tmp/dom
      grep -q '<body>chat-finished</body>' /var/tmp/dom || { head -c 500 /var/tmp/dom; exit 1; }
    done
    ;;
  disable)
    mv "$policy" /var/tmp/removed-policy
    beacon endpoint proxy reconcile --system
    test ! -e "$policy"
    beacon endpoint proxy status --system | grep 'NOT trusted'
    mv /var/tmp/removed-policy "$policy"
    beacon endpoint proxy disable --system
    beacon endpoint proxy disable --system
    check_off
    beacon endpoint proxy enable --system --yes --apps claude
    ;;
  removed) check_off ;;
  *) exit 1 ;;
esac
