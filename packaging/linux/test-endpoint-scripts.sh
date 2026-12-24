#!/bin/sh
# Checks packaging/linux/install-endpoint.sh without installing anything: a stub stands in for the
# beacon binary and records the arguments the script would run it with.
#
#   sh packaging/linux/test-endpoint-scripts.sh
set -eu

ROOT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)"
INSTALL_SCRIPT="$ROOT_DIR/packaging/linux/install-endpoint.sh"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

for script in "$ROOT_DIR"/packaging/linux/*.sh "$ROOT_DIR"/packaging/linux/nfpm/*.sh "$ROOT_DIR"/packaging/linux/smoke/*.sh; do
  case "$(head -n 1 "$script")" in
    *bash*) bash -n "$script" ;;
    *) sh -n "$script" ;;
  esac
done

STUB="$TMP_DIR/beacon"
ARGS="$TMP_DIR/args"
cat >"$STUB" <<'STUB'
#!/bin/sh
printf '%s\n' "$@" >"$BEACON_TEST_ARGS"
STUB
chmod 755 "$STUB"

failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

# run_install [VAR=value ...] runs the install script in a clean environment pointed at the stub,
# with no system config unless the caller makes one, and no defaults file unless it names one.
run_install() {
  rm -f "$ARGS"
  env -i PATH="$PATH" HOME="$TMP_DIR" BEACON_BIN="$STUB" BEACON_TEST_ARGS="$ARGS" \
    BEACON_COLLECTOR="$TMP_DIR/collector" \
    BEACON_SYSTEM_CONFIG="$TMP_DIR/etc/config.json" \
    BEACON_DEFAULTS_FILE="$TMP_DIR/none" \
    BEACON_DEFAULTS_OWNER="$(id -u)" \
    BEACON_SYSTEM_LOG="$TMP_DIR/log/runtime.jsonl" \
    BEACON_INIT_COMM="$TMP_DIR/init-comm" \
    "$@" sh "$INSTALL_SCRIPT" $INSTALL_ARGS >"$TMP_DIR/out" 2>&1 || { cat "$TMP_DIR/out" >&2; return 1; }
}
# Positional arguments for run_install, split on spaces (none of the tests' values contain one).
INSTALL_ARGS=''

# flag_value FLAG prints the value passed after FLAG, or nothing when it was not passed.
flag_value() {
  awk -v flag="$1" 'found { print; exit } $0 == flag { found = 1 }' "$ARGS"
}

has_flag() {
  grep -qx -- "$1" "$ARGS"
}

expect_log_access() {
  got="$(flag_value --log-access)"
  [ "$got" = "$1" ] || fail "$2: --log-access is '$got', want '$1'"
}

# systemd is PID 1 unless a test says otherwise.
printf 'systemd\n' >"$TMP_DIR/init-comm"

# A first install, with no system config, defaults to restricted.
run_install
expect_log_access restricted "first install"
[ "$(sed -n 1,3p "$ARGS" | tr '\n' ' ')" = "endpoint install --system " ] || fail "first install: not an endpoint install --system: $(tr '\n' ' ' <"$ARGS")"

# An upgrade (a system config exists) passes no mode, so the endpoint keeps the one it has.
mkdir -p "$TMP_DIR/etc"
echo '{}' >"$TMP_DIR/etc/config.json"
run_install
has_flag --log-access && fail "upgrade: passed --log-access $(flag_value --log-access); the existing mode must be kept"
rm -f "$TMP_DIR/etc/config.json"

# The environment opts a first install out, and can ask for restricted on an upgrade.
run_install BEACON_LOG_ACCESS=shared
expect_log_access shared "first install with BEACON_LOG_ACCESS=shared"
echo '{}' >"$TMP_DIR/etc/config.json"
run_install BEACON_LOG_ACCESS=restricted
expect_log_access restricted "upgrade with BEACON_LOG_ACCESS=restricted"
rm -f "$TMP_DIR/etc/config.json"

# Only where the collector will be a systemd service: a supervised collector nothing restarts would
# leave a restricted log spooling every hook event whenever it is down.
printf 'init\n' >"$TMP_DIR/init-comm"
run_install
has_flag --log-access && fail "no systemd: passed --log-access $(flag_value --log-access), want the shared default"
printf 'systemd\n' >"$TMP_DIR/init-comm"
run_install BEACON_SERVICE=none
has_flag --log-access && fail "BEACON_SERVICE=none: passed --log-access $(flag_value --log-access), want the shared default"
run_install BEACON_SERVICE=systemd
expect_log_access restricted "BEACON_SERVICE=systemd"
run_install BEACON_SERVICE=none BEACON_LOG_ACCESS=restricted
expect_log_access restricted "BEACON_SERVICE=none asking for restricted"

# The dashboard. An unattended first install defaults to disabled, whatever the service manager; a
# person who ran it with sudo at a terminal keeps the dashboard; an upgrade passes nothing, so the
# endpoint keeps its setting; BEACON_DASHBOARD decides either way.
expect_dashboard() {
  got="$(flag_value --dashboard)"
  [ "$got" = "$1" ] || fail "$2: --dashboard is '$got', want '$1'"
}
run_install
expect_dashboard disabled "first install"
run_install BEACON_SERVICE=none
expect_dashboard disabled "first install with BEACON_SERVICE=none"
run_install BEACON_DASHBOARD=enabled
expect_dashboard enabled "first install with BEACON_DASHBOARD=enabled"
run_install BEACON_DASHBOARD=' '
expect_dashboard disabled "first install with a blank BEACON_DASHBOARD"
run_install SUDO_USER=alice BEACON_INSTALL_TTY=1
has_flag --dashboard && fail "first install by sudo at a terminal: passed --dashboard $(flag_value --dashboard), want the dashboard kept"
run_install SUDO_USER=alice BEACON_INSTALL_TTY=1 BEACON_SERVICE=none
has_flag --dashboard && fail "first install by sudo at a terminal, supervised: passed --dashboard $(flag_value --dashboard)"
run_install SUDO_USER=alice BEACON_INSTALL_TTY=1 BEACON_DASHBOARD=disabled
expect_dashboard disabled "first install by sudo at a terminal with BEACON_DASHBOARD=disabled"
run_install SUDO_USER=alice BEACON_INSTALL_TTY=0
expect_dashboard disabled "first install by sudo without a terminal (automation)"
run_install SUDO_USER=alice BEACON_INSTALL_TTY=1 DEBIAN_FRONTEND=noninteractive
expect_dashboard disabled "first install by sudo under DEBIAN_FRONTEND=noninteractive"
run_install SUDO_USER=root BEACON_INSTALL_TTY=1
expect_dashboard disabled "first install with SUDO_USER=root"
echo '{}' >"$TMP_DIR/etc/config.json"
run_install
has_flag --dashboard && fail "upgrade: passed --dashboard $(flag_value --dashboard); the existing setting must be kept"
run_install BEACON_DASHBOARD=disabled
expect_dashboard disabled "upgrade with BEACON_DASHBOARD=disabled"
rm -f "$TMP_DIR/etc/config.json"
mkdir -p "$TMP_DIR/log"
: >"$TMP_DIR/log/runtime.jsonl"
run_install
has_flag --dashboard && fail "reinstall over a kept log: passed --dashboard $(flag_value --dashboard)"
rm -f "$TMP_DIR/log/runtime.jsonl"

# A runtime log left by `uninstall --keep-logs` is a reinstall: the install keeps the mode recorded
# beside it, so no mode is passed.
mkdir -p "$TMP_DIR/log"
: >"$TMP_DIR/log/runtime.jsonl"
run_install
has_flag --log-access && fail "reinstall over a kept log: passed --log-access $(flag_value --log-access); the kept mode must be kept"
rm -rf "$TMP_DIR/log"

# Boolean install settings accept 1, true and yes, like the macOS script: a
# configuration manager that writes true or yes must not silently lose the setting.
for value in 1 true TRUE True tRuE yes YES Yes yEs; do
  run_install BEACON_NO_START="$value"
  has_flag --no-start || fail "BEACON_NO_START=$value did not pass --no-start"
done
for value in 1 true TRUE True tRuE yes YES Yes yEs; do
  run_install BEACON_SPLUNK_INSECURE_SKIP_VERIFY="$value"
  has_flag --splunk-insecure-skip-verify || fail "BEACON_SPLUNK_INSECURE_SKIP_VERIFY=$value did not pass --splunk-insecure-skip-verify"
  run_install BEACON_FALCON_INSECURE_SKIP_VERIFY="$value"
  has_flag --falcon-insecure-skip-verify || fail "BEACON_FALCON_INSECURE_SKIP_VERIFY=$value did not pass --falcon-insecure-skip-verify"
done
run_install BEACON_SESSION_SYNC=True
has_flag --session-sync || fail "BEACON_SESSION_SYNC=True did not pass --session-sync"
run_install BEACON_SESSION_SYNC=False
has_flag --no-session-sync || fail "BEACON_SESSION_SYNC=False did not pass --no-session-sync"
run_install BEACON_CODEX_HOOKS=user
has_flag --codex-hooks || fail "BEACON_CODEX_HOOKS=user did not pass --codex-hooks"
run_install
! has_flag --codex-hooks || fail "an unset BEACON_CODEX_HOOKS passed --codex-hooks"
! has_flag --runtime-telemetry-content || fail "an unset BEACON_RUNTIME_TELEMETRY_CONTENT passed --runtime-telemetry-content"
! has_flag --codex-otlp-protocol || fail "an unset BEACON_CODEX_OTLP_PROTOCOL passed --codex-otlp-protocol"
run_install BEACON_CODEX_OTLP_PROTOCOL=grpc
has_flag --codex-otlp-protocol || fail "BEACON_CODEX_OTLP_PROTOCOL=grpc did not pass --codex-otlp-protocol"
run_install BEACON_RUNTIME_TELEMETRY_CONTENT=metadata
has_flag --runtime-telemetry-content || fail "BEACON_RUNTIME_TELEMETRY_CONTENT=metadata did not pass --runtime-telemetry-content"
run_install BEACON_CLAUDE_METRICS_TEMPORALITY=cumulative
has_flag --claude-metrics-temporality || fail "BEACON_CLAUDE_METRICS_TEMPORALITY=cumulative did not pass --claude-metrics-temporality"
run_install
! has_flag --claude-metrics-temporality || fail "an unset BEACON_CLAUDE_METRICS_TEMPORALITY passed --claude-metrics-temporality"
run_install BEACON_NO_START=0
has_flag --no-start && fail "BEACON_NO_START=0 passed --no-start"
for value in 0 false FALSE no NO; do
  run_install BEACON_SPLUNK_INSECURE_SKIP_VERIFY="$value" BEACON_FALCON_INSECURE_SKIP_VERIFY="$value"
  has_flag --splunk-insecure-skip-verify && fail "BEACON_SPLUNK_INSECURE_SKIP_VERIFY=$value passed --splunk-insecure-skip-verify"
  has_flag --falcon-insecure-skip-verify && fail "BEACON_FALCON_INSECURE_SKIP_VERIFY=$value passed --falcon-insecure-skip-verify"
done

# Splunk and Falcon use the same package contract as macOS. Every non-empty setting reaches its
# matching CLI flag.
SPLUNK_TOKEN='splunk-secret-for-log-check'
FALCON_TOKEN='falcon-secret-for-log-check'
run_install \
  BEACON_SPLUNK_HEC_ENDPOINT='https://splunk.example/services/collector?channel=beacon' \
  BEACON_SPLUNK_HEC_TOKEN="$SPLUNK_TOKEN" \
  BEACON_SPLUNK_INDEX='splunk-index' \
  BEACON_SPLUNK_SOURCE='splunk-source' \
  BEACON_SPLUNK_SOURCETYPE='splunk:sourcetype' \
  BEACON_SPLUNK_INSECURE_SKIP_VERIFY=yes \
  "BEACON_SPLUNK_CA_FILE=$TMP_DIR/Splunk CA.pem" \
  BEACON_FALCON_HEC_ENDPOINT='https://falcon.example/api/v1/ingest/hec?channel=beacon' \
  BEACON_FALCON_HEC_TOKEN="$FALCON_TOKEN" \
  BEACON_FALCON_INDEX='falcon-repository' \
  BEACON_FALCON_SOURCE='falcon-source' \
  BEACON_FALCON_SOURCETYPE='falcon-parser' \
  BEACON_FALCON_INSECURE_SKIP_VERIFY=true \
  "BEACON_FALCON_CA_FILE=$TMP_DIR/Falcon CA.pem"
for check in \
  '--splunk-hec-endpoint|https://splunk.example/services/collector?channel=beacon' \
  "--splunk-hec-token|$SPLUNK_TOKEN" \
  '--splunk-index|splunk-index' \
  '--splunk-source|splunk-source' \
  '--splunk-sourcetype|splunk:sourcetype' \
  "--splunk-ca-file|$TMP_DIR/Splunk CA.pem" \
  '--falcon-hec-endpoint|https://falcon.example/api/v1/ingest/hec?channel=beacon' \
  "--falcon-hec-token|$FALCON_TOKEN" \
  '--falcon-index|falcon-repository' \
  '--falcon-source|falcon-source' \
  '--falcon-sourcetype|falcon-parser' \
  "--falcon-ca-file|$TMP_DIR/Falcon CA.pem"
do
  flag="${check%%|*}"
  want="${check#*|}"
  got="$(flag_value "$flag")"
  [ "$got" = "$want" ] || fail "$flag is '$got', want '$want'"
done
has_flag --splunk-insecure-skip-verify || fail "Splunk boolean setting did not reach the CLI"
has_flag --falcon-insecure-skip-verify || fail "Falcon boolean setting did not reach the CLI"

run_install
for flag in \
  --splunk-hec-endpoint --splunk-hec-token --splunk-index --splunk-source --splunk-sourcetype \
  --splunk-insecure-skip-verify --splunk-ca-file --falcon-hec-endpoint --falcon-hec-token \
  --falcon-index --falcon-source --falcon-sourcetype --falcon-insecure-skip-verify --falcon-ca-file
do
  has_flag "$flag" && fail "unset forwarding settings passed $flag"
done

# A defaults file supplies settings a configuration manager cannot pass through the environment.
DEFAULTS="$TMP_DIR/default-beacon"
cat >"$DEFAULTS" <<'CONF'
# Written by Salt before pkg.installed.
BEACON_LOG_ACCESS=shared
export BEACON_ENDPOINT_HARNESSES="claude,codex,cursor"
  BEACON_SESSION_SYNC='1'
BEACON_OTLP_HTTP_PORT=4319   
BEACON_SPLUNK_HEC_ENDPOINT=https://splunk-file.example/services/collector
BEACON_SPLUNK_HEC_TOKEN=splunk-file-secret
BEACON_SPLUNK_INDEX=splunk-file-index
BEACON_SPLUNK_SOURCE=splunk-file-source
BEACON_SPLUNK_SOURCETYPE=splunk:file
BEACON_SPLUNK_INSECURE_SKIP_VERIFY=yes
BEACON_SPLUNK_CA_FILE="/etc/beacon/Splunk CA.pem"
BEACON_FALCON_HEC_ENDPOINT=https://falcon-file.example/api/v1/ingest/hec
BEACON_FALCON_HEC_TOKEN=falcon-file-secret
BEACON_FALCON_INDEX=falcon-file-repository
BEACON_FALCON_SOURCE=falcon-file-source
BEACON_FALCON_SOURCETYPE=falcon-file-parser
BEACON_FALCON_INSECURE_SKIP_VERIFY=true
BEACON_FALCON_CA_FILE="/etc/beacon/Falcon CA.pem"
NOT_A_BEACON_SETTING=1
BEACON_BIN=/tmp/evil
PATH=/tmp/evil
BEACON_SERVICE=$(touch${IFS}/tmp/beacon-defaults-ran)
not even an assignment
CONF
chmod 600 "$DEFAULTS"
run_install BEACON_DEFAULTS_FILE="$DEFAULTS"
expect_log_access shared "defaults file"
[ "$(flag_value --harness)" = "claude,codex,cursor" ] || fail "defaults file: --harness is '$(flag_value --harness)'"
[ "$(flag_value --otlp-http-port)" = "4319" ] || fail "defaults file: --otlp-http-port is '$(flag_value --otlp-http-port)'"
has_flag --session-sync || fail "defaults file: BEACON_SESSION_SYNC='1' did not pass --session-sync"
for check in \
  '--splunk-hec-endpoint|https://splunk-file.example/services/collector' \
  '--splunk-hec-token|splunk-file-secret' \
  '--splunk-index|splunk-file-index' \
  '--splunk-source|splunk-file-source' \
  '--splunk-sourcetype|splunk:file' \
  '--splunk-ca-file|/etc/beacon/Splunk CA.pem' \
  '--falcon-hec-endpoint|https://falcon-file.example/api/v1/ingest/hec' \
  '--falcon-hec-token|falcon-file-secret' \
  '--falcon-index|falcon-file-repository' \
  '--falcon-source|falcon-file-source' \
  '--falcon-sourcetype|falcon-file-parser' \
  '--falcon-ca-file|/etc/beacon/Falcon CA.pem'
do
  flag="${check%%|*}"
  want="${check#*|}"
  got="$(flag_value "$flag")"
  [ "$got" = "$want" ] || fail "defaults file: $flag is '$got', want '$want'"
done
has_flag --splunk-insecure-skip-verify || fail "defaults file: Splunk boolean setting did not reach the CLI"
has_flag --falcon-insecure-skip-verify || fail "defaults file: Falcon boolean setting did not reach the CLI"
# Only documented install settings are taken: the binary still came from the environment, and the
# command substitution was passed as an inert string rather than run.
[ -s "$ARGS" ] || fail "defaults file: BEACON_BIN in the file replaced the binary"
[ "$(flag_value --service)" = '$(touch${IFS}/tmp/beacon-defaults-ran)' ] || fail "defaults file: --service is '$(flag_value --service)'"
[ -e /tmp/beacon-defaults-ran ] && fail "defaults file: a value was executed"

# Trailing comments, as a shell reads them, and values that are not one value are skipped with a
# warning instead of failing the package install.
cat >"$DEFAULTS" <<'CONF'
BEACON_LOG_ACCESS=shared # fleet default
BEACON_OTLP_HTTP_PORT="4320"   # alt port
BEACON_ENDPOINT_HARNESSES='claude,cursor'#no space so part of nothing: quoted then comment-less junk
BEACON_OTLP_GRPC_PORT=4317 4318
BEACON_SERVICE="systemd
BEACON_SPLUNK_INDEX=main#notacomment
CONF
chmod 600 "$DEFAULTS"
run_install BEACON_DEFAULTS_FILE="$DEFAULTS"
expect_log_access shared "trailing comment"
[ "$(flag_value --otlp-http-port)" = "4320" ] || fail "quoted value with a comment: --otlp-http-port is '$(flag_value --otlp-http-port)'"
[ "$(flag_value --harness)" = "auto" ] || fail "junk after a closing quote was taken: --harness is '$(flag_value --harness)'"
# Unset, each person's selection is not passed, so an upgrade keeps the recorded user_hooks setting.
has_flag --user-hooks && fail "an unset BEACON_ENDPOINT_HARNESSES passed --user-hooks $(flag_value --user-hooks); the recorded setting must be kept"
[ "$(flag_value --otlp-grpc-port)" = "4317" ] || fail "two words were taken as one value: --otlp-grpc-port is '$(flag_value --otlp-grpc-port)'"
has_flag --service && fail "an unterminated quote was taken: --service $(flag_value --service)"
[ "$(flag_value --splunk-index)" = "main#notacomment" ] || fail "a # inside a word is not a comment: --splunk-index is '$(flag_value --splunk-index)'"
for key in BEACON_ENDPOINT_HARNESSES BEACON_OTLP_GRPC_PORT BEACON_SERVICE; do
  grep -q "ignoring $key in $DEFAULTS" "$TMP_DIR/out" || fail "no warning for the malformed $key"
done
grep -q "4318" "$TMP_DIR/out" && fail "a warning printed a value; it must name the key only"

# off sets up nobody's runtimes and leaves the install's own to detection.
printf 'BEACON_ENDPOINT_HARNESSES=off\n' >"$TMP_DIR/defaults-off"
chmod 600 "$TMP_DIR/defaults-off"
run_install BEACON_DEFAULTS_FILE="$TMP_DIR/defaults-off"
[ "$(flag_value --harness)" = "auto" ] && [ "$(flag_value --user-hooks)" = "off" ] || \
  fail "BEACON_ENDPOINT_HARNESSES=off: --harness is '$(flag_value --harness)', --user-hooks is '$(flag_value --user-hooks)'"

# The package postinstall loads the same settings itself, for the step that configures each
# logged-in user, which runs as a separate command.
printf 'BEACON_ENDPOINT_HARNESSES=claude,codex,cursor # all three\n' >"$DEFAULTS"
got="$(env -i PATH="$PATH" BEACON_DEFAULTS_FILE="$DEFAULTS" BEACON_DEFAULTS_OWNER="$(id -u)" \
  sh -c '. "$1"; beacon_load_settings; printf %s "${BEACON_ENDPOINT_HARNESSES:-}"' sh "$ROOT_DIR/packaging/linux/beacon-settings.sh")"
[ "$got" = "claude,codex,cursor" ] || fail "beacon_load_settings exported BEACON_ENDPOINT_HARNESSES='$got'"

# Run the real postinstall, with its /opt/beacon paths pointed at stubs, as a configuration manager
# would: root, no environment of its own, a settings file holding a harness list and a Splunk HEC
# token. The per-user step re-runs the CLI as each logged-in user with the postinstall's
# environment, so the harness list must reach it and the token must not.
PI_ROOT="$TMP_DIR/pi"
mkdir -p "$PI_ROOT/opt/scripts" "$PI_ROOT/opt/bin" "$PI_ROOT/env"
cp "$ROOT_DIR/packaging/linux/beacon-settings.sh" "$PI_ROOT/opt/scripts/beacon-settings.sh"
printf '#!/bin/sh\nexit 0\n' >"$PI_ROOT/opt/scripts/install-endpoint.sh"
cat >"$PI_ROOT/opt/bin/beacon" <<'STUB'
#!/bin/sh
# One file per subcommand: its arguments, then its environment.
out="$BEACON_TEST_PI_ENV/$2"
printf '%s\n' "$@" >"$out.args"
env >"$out.env"
STUB
chmod 755 "$PI_ROOT/opt/scripts/install-endpoint.sh" "$PI_ROOT/opt/bin/beacon"
sed "s#/opt/beacon#$PI_ROOT/opt#g; s#/etc/beacon/endpoint/config.json#$PI_ROOT/none.json#g" \
  "$ROOT_DIR/packaging/linux/nfpm/postinstall.sh" >"$PI_ROOT/postinstall.sh"
printf '%s\n' \
  'BEACON_ENDPOINT_HARNESSES=claude,codex,cursor' \
  'BEACON_SPLUNK_HEC_TOKEN=pi-splunk-secret-token' \
  'BEACON_FALCON_HEC_TOKEN=pi-falcon-secret-token' >"$DEFAULTS"
chmod 600 "$DEFAULTS"
env -i PATH="$PATH" BEACON_DEFAULTS_FILE="$DEFAULTS" BEACON_DEFAULTS_OWNER="$(id -u)" \
  BEACON_TEST_PI_ENV="$PI_ROOT/env" sh "$PI_ROOT/postinstall.sh" >"$TMP_DIR/out" 2>&1 || {
  cat "$TMP_DIR/out" >&2; fail "the postinstall failed"; }
if [ -f "$PI_ROOT/env/user-config.args" ]; then
  grep -qx 'claude,codex,cursor' "$PI_ROOT/env/user-config.args" || \
    fail "postinstall: the user-config step did not get the file's harness list: $(tr '\n' ' ' <"$PI_ROOT/env/user-config.args")"
  grep -rq -e 'pi-splunk-secret-token' -e 'pi-falcon-secret-token' "$PI_ROOT/env" && \
    fail "postinstall: a Splunk or Falcon HEC token reached a command's environment or arguments"
else
  fail "postinstall: the user-config step did not run"
fi
# With no harness list set, the user-config step gets no --harness, so the endpoint's recorded
# user_hooks setting decides and an upgrade never resets it.
rm -f "$PI_ROOT/env/user-config.args"
: >"$DEFAULTS"
env -i PATH="$PATH" BEACON_DEFAULTS_FILE="$DEFAULTS" BEACON_DEFAULTS_OWNER="$(id -u)" \
  BEACON_TEST_PI_ENV="$PI_ROOT/env" sh "$PI_ROOT/postinstall.sh" >"$TMP_DIR/out" 2>&1 || {
  cat "$TMP_DIR/out" >&2; fail "the postinstall failed with no harness list"; }
if [ -f "$PI_ROOT/env/user-config.args" ]; then
  grep -qx -e '--harness' "$PI_ROOT/env/user-config.args" && \
    fail "postinstall: an unset harness list passed --harness to the user-config step: $(tr '\n' ' ' <"$PI_ROOT/env/user-config.args")"
else
  fail "postinstall: the user-config step did not run with no harness list"
fi
grep -q 'beacon-settings.sh' "$ROOT_DIR/cli/beacon/.goreleaser.yaml" || fail "the packages do not ship beacon-settings.sh"

# The environment wins over the file.
run_install BEACON_DEFAULTS_FILE="$DEFAULTS" BEACON_LOG_ACCESS=restricted
expect_log_access restricted "environment over defaults file"

# Positional arguments are explicit too, so they win over the file; the file fills what they leave.
printf 'BEACON_ENDPOINT_HARNESSES=claude\nBEACON_OTLP_GRPC_PORT=5317\nBEACON_OTLP_HTTP_PORT=5318\n' >"$DEFAULTS"
INSTALL_ARGS='claude,codex,cursor 4417'
run_install BEACON_DEFAULTS_FILE="$DEFAULTS"
INSTALL_ARGS=''
[ "$(flag_value --harness)" = "claude,codex,cursor" ] || fail "positional over defaults file: --harness is '$(flag_value --harness)'"
[ "$(flag_value --otlp-grpc-port)" = "4417" ] || fail "positional over defaults file: --otlp-grpc-port is '$(flag_value --otlp-grpc-port)'"
[ "$(flag_value --otlp-http-port)" = "5318" ] || fail "defaults file under positional: --otlp-http-port is '$(flag_value --otlp-http-port)'"
# ...and the environment still wins over a positional argument, as before.
INSTALL_ARGS='claude,codex,cursor'
run_install BEACON_DEFAULTS_FILE="$DEFAULTS" BEACON_ENDPOINT_HARNESSES=codex
INSTALL_ARGS=''
[ "$(flag_value --harness)" = "codex" ] || fail "environment over positional: --harness is '$(flag_value --harness)'"
# A variable set to an empty string is unset as far as the file is concerned: a wrapper that passes
# every variable must not shadow the file with empty ones.
run_install BEACON_DEFAULTS_FILE="$DEFAULTS" BEACON_ENDPOINT_HARNESSES= BEACON_OTLP_HTTP_PORT=
[ "$(flag_value --harness)" = "claude" ] || fail "empty environment variable shadowed the file: --harness is '$(flag_value --harness)'"
[ "$(flag_value --otlp-http-port)" = "5318" ] || fail "empty environment variable shadowed the file: --otlp-http-port is '$(flag_value --otlp-http-port)'"

# A key assigned twice takes its last value, as a shell would: configuration managers override a
# setting by appending a line. The environment still wins over every one of them.
printf 'BEACON_LOG_ACCESS=restricted\nBEACON_LOG_ACCESS=shared # appended\n' >"$DEFAULTS"
run_install BEACON_DEFAULTS_FILE="$DEFAULTS"
expect_log_access shared "defaults file key assigned twice"
run_install BEACON_DEFAULTS_FILE="$DEFAULTS" BEACON_LOG_ACCESS=restricted
expect_log_access restricted "environment over a key assigned twice"
# A malformed later line is skipped, so the earlier value stands.
printf 'BEACON_LOG_ACCESS=shared\nBEACON_LOG_ACCESS=restricted junk\n' >"$DEFAULTS"
run_install BEACON_DEFAULTS_FILE="$DEFAULTS"
expect_log_access shared "malformed later assignment"
# A name that is not a plain identifier is ignored, and does not fail the install.
printf 'BEACON_LOG_ACCESS BEACON_SESSION_SYNC=1\n' >"$DEFAULTS"
run_install BEACON_DEFAULTS_FILE="$DEFAULTS" || fail "a key with a space failed the install"
has_flag --session-sync && fail "a key with a space set BEACON_SESSION_SYNC"
expect_log_access restricted "key with a space"

# Without a mode, a defaults file still gets the first-install default.
printf 'BEACON_SESSION_SYNC=0\n' >"$DEFAULTS"
run_install BEACON_DEFAULTS_FILE="$DEFAULTS"
expect_log_access restricted "defaults file without a mode"
has_flag --no-session-sync || fail "defaults file: BEACON_SESSION_SYNC=0 did not pass --no-session-sync"

# A file anyone else can write is ignored, loudly: the script runs as root.
printf 'BEACON_LOG_ACCESS=shared\n' >"$DEFAULTS"
for mode in 620 602 660 666 622; do
  chmod "$mode" "$DEFAULTS"
  run_install BEACON_DEFAULTS_FILE="$DEFAULTS"
  expect_log_access restricted "defaults file mode $mode"
  grep -q "ignoring $DEFAULTS" "$TMP_DIR/out" || fail "defaults file mode $mode: no warning"
done
chmod 644 "$DEFAULTS"
run_install BEACON_DEFAULTS_FILE="$DEFAULTS"
expect_log_access shared "defaults file mode 644"
# ...and so is one owned by another account.
run_install BEACON_DEFAULTS_FILE="$DEFAULTS" BEACON_DEFAULTS_OWNER=12345
expect_log_access restricted "defaults file owned by someone else"

# Log readers. A first install a person ran with sudo adds that person; a configuration manager's
# (no SUDO_USER) adds nobody; an upgrade adds nobody implicitly; BEACON_LOG_READERS, set even to
# nothing, is exactly the list.
expect_readers() {
  got="$(flag_value --log-readers)"
  [ "$got" = "$1" ] || fail "$2: --log-readers is '$got', want '$1'"
}
rm -f "$DEFAULTS"
run_install
has_flag --log-readers && fail "configuration-manager install (no SUDO_USER) passed --log-readers $(flag_value --log-readers)"
run_install SUDO_USER=alice BEACON_INSTALL_TTY=1
expect_readers alice "first install by sudo"
# sudo also sets SUDO_USER for automation (Ansible become, a Packer sudo provisioner), which has no
# terminal: its login account must not be added.
run_install SUDO_USER=deploy BEACON_INSTALL_TTY=0
has_flag --log-readers && fail "sudo install without a terminal added $(flag_value --log-readers)"
# Without the override it asks for a controlling terminal, not a terminal on stdin: rpm gives
# scriptlets a pipe on stdin even under `sudo dnf install` at a terminal.
run_install SUDO_USER=deploy BEACON_CONTROLLING_TTY="$TMP_DIR/no-such-tty"
has_flag --log-readers && fail "sudo install with no controlling terminal added $(flag_value --log-readers)"
: >"$TMP_DIR/fake-tty"
run_install SUDO_USER=alice BEACON_CONTROLLING_TTY="$TMP_DIR/fake-tty" </dev/null
expect_readers alice "sudo install with a controlling terminal and stdin on a pipe (rpm)"
run_install SUDO_USER=deploy BEACON_INSTALL_TTY=1 DEBIAN_FRONTEND=noninteractive
has_flag --log-readers && fail "DEBIAN_FRONTEND=noninteractive install added $(flag_value --log-readers)"
run_install SUDO_USER=deploy BEACON_INSTALL_TTY=0 BEACON_LOG_READERS=svc_splunk
expect_readers svc_splunk "explicit BEACON_LOG_READERS without a terminal"
run_install SUDO_USER=root BEACON_INSTALL_TTY=1
has_flag --log-readers && fail "SUDO_USER=root added root as a reader"
run_install SUDO_USER=alice BEACON_INSTALL_TTY=1 BEACON_LOG_ACCESS=shared
has_flag --log-readers && fail "shared first install by sudo passed --log-readers"
run_install SUDO_USER=alice BEACON_INSTALL_TTY=1 BEACON_LOG_READERS=
has_flag --log-readers && fail "BEACON_LOG_READERS= (nobody) still added the sudo user"
# The CLI takes the mode in any case, so the script must too: a restricted log from `Restricted`
# still adds the person who installed it.
run_install SUDO_USER=alice BEACON_INSTALL_TTY=1 BEACON_LOG_ACCESS=' Restricted '
expect_readers alice "first install by sudo with BEACON_LOG_ACCESS=Restricted"
expect_log_access restricted "BEACON_LOG_ACCESS=Restricted"
printf 'BEACON_LOG_ACCESS=RESTRICTED\n' >"$DEFAULTS"
run_install BEACON_DEFAULTS_FILE="$DEFAULTS" SUDO_USER=alice BEACON_INSTALL_TTY=1
expect_readers alice "defaults file BEACON_LOG_ACCESS=RESTRICTED"
printf 'BEACON_LOG_ACCESS=Shared\n' >"$DEFAULTS"
run_install BEACON_DEFAULTS_FILE="$DEFAULTS" SUDO_USER=alice BEACON_INSTALL_TTY=1
has_flag --log-readers && fail "defaults file BEACON_LOG_ACCESS=Shared passed --log-readers"
rm -f "$DEFAULTS"
run_install SUDO_USER=alice BEACON_LOG_READERS=svc_splunk,bob
expect_readers svc_splunk,bob "BEACON_LOG_READERS over the sudo user"
printf 'BEACON_LOG_READERS= # fleet: nobody implicitly\n' >"$DEFAULTS"
run_install BEACON_DEFAULTS_FILE="$DEFAULTS" SUDO_USER=alice BEACON_INSTALL_TTY=1
has_flag --log-readers && fail "defaults file BEACON_LOG_READERS= still added the sudo user"
printf 'BEACON_LOG_READERS=svc_splunk\n' >"$DEFAULTS"
run_install BEACON_DEFAULTS_FILE="$DEFAULTS"
expect_readers svc_splunk "defaults file BEACON_LOG_READERS"
rm -f "$DEFAULTS"
mkdir -p "$TMP_DIR/etc"
echo '{}' >"$TMP_DIR/etc/config.json"
run_install SUDO_USER=alice BEACON_INSTALL_TTY=1
has_flag --log-readers && fail "upgrade by sudo added the sudo user implicitly"
run_install SUDO_USER=alice BEACON_LOG_READERS=svc_splunk
expect_readers svc_splunk "upgrade with explicit BEACON_LOG_READERS"
rm -f "$TMP_DIR/etc/config.json"

# The OTLP forward. Nothing set passes no forward flag, so install and repair keep the forward the
# endpoint has (buildConfig carries it, headers included) and a package upgrade never changes it.
OTLP_FORWARD_FLAGS='--otlp-forward-endpoint --otlp-forward-protocol --otlp-forward-content --otlp-forward-harness
--otlp-forward-header --otlp-forward-headers-file --otlp-forward-insecure
--otlp-forward-insecure-skip-verify --otlp-forward-ca-file --no-otlp-forward'
no_forward_flags() {
  for flag in $OTLP_FORWARD_FLAGS; do
    has_flag "$flag" && fail "$1: passed $flag"
  done
  return 0
}
run_install
no_forward_flags "no forward settings"
# A Salt-managed defaults file: the customer's forward, headers in a root-only file of their own,
# since a header value may hold commas and must not be on a command line.
HEADERS="$TMP_DIR/otlp-forward-headers"
printf '\357\273\277# Managed by Salt\r\nx-tenant=devtools\r\n\n  VL-Stream-Fields = service.name,host.name\n' >"$HEADERS"
chmod 600 "$HEADERS"
cat >"$DEFAULTS" <<CONF
# Managed by Salt
BEACON_OTLP_FORWARD_ENDPOINT=https://otel.example.com
BEACON_OTLP_FORWARD_PROTOCOL=http/protobuf
BEACON_OTLP_FORWARD_CONTENT=" Metadata "
BEACON_OTLP_FORWARD_HARNESSES="claude, codex"
BEACON_OTLP_FORWARD_HEADERS_FILE=$HEADERS
BEACON_OTLP_FORWARD_CA_FILE="/etc/beacon/Backend CA.pem"
BEACON_OTLP_FORWARD_INSECURE_SKIP_VERIFY=no
CONF
chmod 600 "$DEFAULTS"
run_install BEACON_DEFAULTS_FILE="$DEFAULTS"
for check in \
  '--otlp-forward-endpoint|https://otel.example.com' \
  '--otlp-forward-protocol|http/protobuf' \
  '--otlp-forward-content|metadata' \
  '--otlp-forward-harness|claude,codex' \
  "--otlp-forward-headers-file|$HEADERS" \
  '--otlp-forward-ca-file|/etc/beacon/Backend CA.pem'
do
  flag="${check%%|*}"
  want="${check#*|}"
  got="$(flag_value "$flag")"
  [ "$got" = "$want" ] || fail "defaults file forward: $flag is '$got', want '$want'"
done
for flag in --otlp-forward-header --otlp-forward-insecure --otlp-forward-insecure-skip-verify --no-otlp-forward; do
  has_flag "$flag" && fail "defaults file forward: passed $flag"
done
# The environment wins over the file, booleans take any case, and an endpoint alone is a forward.
run_install BEACON_DEFAULTS_FILE="$DEFAULTS" BEACON_OTLP_FORWARD_ENDPOINT=otel.example.com:4317 \
  BEACON_OTLP_FORWARD_PROTOCOL=grpc BEACON_OTLP_FORWARD_CONTENT=FULL BEACON_OTLP_FORWARD_INSECURE=True
[ "$(flag_value --otlp-forward-endpoint)" = "otel.example.com:4317" ] || fail "environment over the file: --otlp-forward-endpoint is '$(flag_value --otlp-forward-endpoint)'"
[ "$(flag_value --otlp-forward-protocol)" = "grpc" ] || fail "environment over the file: --otlp-forward-protocol is '$(flag_value --otlp-forward-protocol)'"
[ "$(flag_value --otlp-forward-content)" = "full" ] || fail "environment over the file: --otlp-forward-content is '$(flag_value --otlp-forward-content)'"
has_flag --otlp-forward-insecure || fail "BEACON_OTLP_FORWARD_INSECURE=True did not pass --otlp-forward-insecure"
run_install BEACON_OTLP_FORWARD_ENDPOINT=otel.example.com:4317
[ "$(flag_value --otlp-forward-endpoint)" = "otel.example.com:4317" ] || fail "an endpoint alone: --otlp-forward-endpoint is '$(flag_value --otlp-forward-endpoint)'"
for flag in --otlp-forward-protocol --otlp-forward-content --otlp-forward-harness --otlp-forward-headers-file --otlp-forward-ca-file; do
  has_flag "$flag" && fail "an endpoint alone: passed $flag"
done
# An empty content setting passes nothing, and content without an endpoint is not a forward.
run_install BEACON_OTLP_FORWARD_ENDPOINT=otel.example.com:4317 BEACON_OTLP_FORWARD_CONTENT=' '
has_flag --otlp-forward-content && fail "an empty BEACON_OTLP_FORWARD_CONTENT passed --otlp-forward-content"
run_install BEACON_OTLP_FORWARD_CONTENT=metadata
no_forward_flags "content without an endpoint"
grep -q "BEACON_OTLP_FORWARD_ENDPOINT is not set" "$TMP_DIR/out" || fail "content without an endpoint: no warning"
# A headers file the CLI would refuse fails the whole install, so the scripts skip the forward with a
# warning instead, naming the reason and never a line's content, and the endpoint keeps its forward.
expect_headers_skipped() {
  run_install BEACON_DEFAULTS_FILE="$DEFAULTS" || fail "$1: the install failed"
  no_forward_flags "$1"
  grep -q "BEACON_OTLP_FORWARD_HEADERS_FILE names is $2" "$TMP_DIR/out" || fail "$1: no warning naming '$2': $(cat "$TMP_DIR/out")"
  grep -q -e devtools -e 's3cret' "$TMP_DIR/out" && fail "$1: the warning printed the file's content"
  return 0
}
chmod 644 "$HEADERS"
expect_headers_skipped "world-readable headers file" "open to other accounts"
chmod 640 "$HEADERS"
expect_headers_skipped "group-readable headers file" "open to other accounts"
chmod 600 "$HEADERS"
# (The defaults file is ignored too then, so the forward comes from the environment.)
run_install BEACON_DEFAULTS_OWNER=12345 BEACON_OTLP_FORWARD_ENDPOINT=https://otel.example.com BEACON_OTLP_FORWARD_HEADERS_FILE="$HEADERS"
no_forward_flags "headers file owned by someone else"
grep -q "names is not owned by root" "$TMP_DIR/out" || fail "headers file owned by someone else: no warning"
printf 'x-tenant=devtools\nAuthorization: Bearer s3cret\n' >"$HEADERS"
expect_headers_skipped "headers file with a line that is not name=value" "not name=value at line 2"
printf 'x tenant=devtools\n' >"$HEADERS"
expect_headers_skipped "headers file with a space in a name" "not name=value at line 1"
printf 'x-tenant=devtools\nx-api-key:s3cret==\n' >"$HEADERS"
expect_headers_skipped "headers file with a colon in a name" "not name=value at line 2"
printf '\377\376x\000=\000s\0003\000c\000r\000e\000t\000' >"$HEADERS"
expect_headers_skipped "UTF-16 headers file" "UTF-16 text"
rm -f "$HEADERS"
expect_headers_skipped "missing headers file" "missing"
mkdir "$HEADERS"
expect_headers_skipped "headers file that is a directory" "not a regular file"
rmdir "$HEADERS"
printf 'x-tenant=devtools\n' >"$HEADERS"
chmod 600 "$HEADERS"
ln -s "$HEADERS" "$TMP_DIR/headers-link"
run_install BEACON_DEFAULTS_FILE="$DEFAULTS" BEACON_OTLP_FORWARD_HEADERS_FILE="$TMP_DIR/headers-link"
[ "$(flag_value --otlp-forward-headers-file)" = "$TMP_DIR/headers-link" ] || fail "a link to a private headers file was refused"

# BEACON_OTLP_FORWARD=0 removes the forward, and wins over an endpoint, which it names.
for value in 0 false No; do
  run_install BEACON_OTLP_FORWARD="$value"
  has_flag --no-otlp-forward || fail "BEACON_OTLP_FORWARD=$value did not pass --no-otlp-forward"
  has_flag --otlp-forward-endpoint && fail "BEACON_OTLP_FORWARD=$value passed --otlp-forward-endpoint"
done
run_install BEACON_DEFAULTS_FILE="$DEFAULTS" BEACON_OTLP_FORWARD=0
has_flag --no-otlp-forward || fail "BEACON_OTLP_FORWARD=0 over a file forward did not pass --no-otlp-forward"
has_flag --otlp-forward-endpoint && fail "BEACON_OTLP_FORWARD=0 over a file forward passed --otlp-forward-endpoint"
grep -q "BEACON_OTLP_FORWARD is off" "$TMP_DIR/out" || fail "BEACON_OTLP_FORWARD=0 with an endpoint: no warning"
run_install BEACON_OTLP_FORWARD=1
no_forward_flags "BEACON_OTLP_FORWARD=1 without an endpoint"
# Forward settings without an endpoint would fail the whole install, so they are skipped with a
# warning and the endpoint keeps the forward it has.
printf 'BEACON_OTLP_FORWARD_PROTOCOL=http/protobuf\nBEACON_OTLP_FORWARD_HEADERS_FILE=/etc/beacon/h\n' >"$DEFAULTS"
run_install BEACON_DEFAULTS_FILE="$DEFAULTS" || fail "forward settings without an endpoint failed the install"
no_forward_flags "forward settings without an endpoint"
grep -q "BEACON_OTLP_FORWARD_ENDPOINT is not set" "$TMP_DIR/out" || fail "forward settings without an endpoint: no warning"
# On an upgrade the settings file still decides: its forward is set again.
echo '{}' >"$TMP_DIR/etc/config.json"
printf 'BEACON_OTLP_FORWARD_ENDPOINT=https://otel.example.com\n' >"$DEFAULTS"
run_install BEACON_DEFAULTS_FILE="$DEFAULTS"
[ "$(flag_value --otlp-forward-endpoint)" = "https://otel.example.com" ] || fail "upgrade with a file forward: --otlp-forward-endpoint is '$(flag_value --otlp-forward-endpoint)'"
rm -f "$TMP_DIR/etc/config.json" "$DEFAULTS"

# Custom Vector forwarder settings: BEACON_VECTOR_CONFIG and BEACON_VECTOR_FORWARDER=0.
VECTOR_CFG="$TMP_DIR/custom-vector.toml"
printf '[sources.in]\ntype = "demo_logs"\n' >"$VECTOR_CFG"
chmod 644 "$VECTOR_CFG"
printf 'BEACON_VECTOR_CONFIG=%s\n' "$VECTOR_CFG" >"$DEFAULTS"
run_install BEACON_DEFAULTS_FILE="$DEFAULTS"
[ "$(flag_value --vector-config)" = "$VECTOR_CFG" ] || fail "BEACON_VECTOR_CONFIG from file: --vector-config is '$(flag_value --vector-config)'"
has_flag --no-vector-forwarder && fail "BEACON_VECTOR_CONFIG also passed --no-vector-forwarder"
# Unset passes neither flag, keeping any existing custom Vector forwarder.
run_install
has_flag --vector-config && fail "unset passed --vector-config"
has_flag --no-vector-forwarder && fail "unset passed --no-vector-forwarder"
# A writable, missing, bad-extension, or untrusted-owner config file is skipped with a warning.
expect_vector_cfg_skipped() {
  run_install BEACON_DEFAULTS_FILE="$DEFAULTS" || fail "$1: the install failed"
  has_flag --vector-config && fail "$1: passed --vector-config"
  grep -q "BEACON_VECTOR_CONFIG names is $2" "$TMP_DIR/out" || fail "$1: no warning naming '$2': $(cat "$TMP_DIR/out")"
  return 0
}
chmod 664 "$VECTOR_CFG"
expect_vector_cfg_skipped "group-writable vector config" "writable by other accounts"
chmod 644 "$VECTOR_CFG"
run_install BEACON_DEFAULTS_OWNER=12345 BEACON_VECTOR_CONFIG="$VECTOR_CFG"
has_flag --vector-config && fail "vector config not owned by root passed --vector-config"
grep -q "names is not owned by root" "$TMP_DIR/out" || fail "vector config not owned by root: no warning"
BAD_EXT="$TMP_DIR/custom-vector.txt"
printf 'hello\n' >"$BAD_EXT"
chmod 600 "$BAD_EXT"
printf 'BEACON_VECTOR_CONFIG=%s\n' "$BAD_EXT" >"$DEFAULTS"
expect_vector_cfg_skipped "bad-extension vector config" "not a .toml, .yaml, .yml, or .json file"
rm -f "$VECTOR_CFG"
printf 'BEACON_VECTOR_CONFIG=%s\n' "$VECTOR_CFG" >"$DEFAULTS"
expect_vector_cfg_skipped "missing vector config" "missing"
# BEACON_VECTOR_FORWARDER=0 removes it and wins over BEACON_VECTOR_CONFIG with a warning.
printf '[sources.in]\ntype = "demo_logs"\n' >"$VECTOR_CFG"
chmod 600 "$VECTOR_CFG"
printf 'BEACON_VECTOR_CONFIG=%s\n' "$VECTOR_CFG" >"$DEFAULTS"
run_install BEACON_DEFAULTS_FILE="$DEFAULTS" BEACON_VECTOR_FORWARDER=0
has_flag --no-vector-forwarder || fail "BEACON_VECTOR_FORWARDER=0 did not pass --no-vector-forwarder"
has_flag --vector-config && fail "BEACON_VECTOR_FORWARDER=0 still passed --vector-config"
grep -q "BEACON_VECTOR_FORWARDER is off" "$TMP_DIR/out" || fail "BEACON_VECTOR_FORWARDER=0 with config: no warning"
rm -f "$DEFAULTS" "$VECTOR_CFG" "$BAD_EXT"

if [ "$failures" -ne 0 ]; then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "linux endpoint script checks passed"
