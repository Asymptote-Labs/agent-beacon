"""Keep the three package installers' managed settings aligned without running an installer."""

import re
import sys
from pathlib import Path

PACKAGING = Path(__file__).resolve().parent

# The macOS package always installs a launchd service. Linux and Windows expose
# the service backend because their installers also support a supervised process.
PLATFORM_ONLY = {
    "BEACON_SERVICE": {"linux", "windows"},
    # Registry policy can hold a list of lines (REG_MULTI_SZ); the shell settings sources hold one
    # line per key, so Linux and macOS take the headers from BEACON_OTLP_FORWARD_HEADERS_FILE only.
    "BEACON_OTLP_FORWARD_HEADERS": {"windows"},
}

SETTING_FLAGS = {
    "BEACON_ENDPOINT_HARNESSES": "--harness",
    "BEACON_OTLP_GRPC_PORT": "--otlp-grpc-port",
    "BEACON_OTLP_HTTP_PORT": "--otlp-http-port",
    "BEACON_COLLECTOR": "--collector",
    "BEACON_NO_START": "--no-start",
    "BEACON_SERVICE": "--service",
    "BEACON_LOG_ACCESS": "--log-access",
    "BEACON_LOG_READERS": "--log-readers",
    "BEACON_DASHBOARD": "--dashboard",
    "BEACON_CODEX_HOOKS": "--codex-hooks",
    "BEACON_CODEX_OTLP_PROTOCOL": "--codex-otlp-protocol",
    "BEACON_RUNTIME_TELEMETRY": "--runtime-telemetry",
    "BEACON_RUNTIME_TELEMETRY_CONTENT": "--runtime-telemetry-content",
    "BEACON_CLAUDE_METRICS_TEMPORALITY": "--claude-metrics-temporality",
    "BEACON_CLI_ACCESS": "--cli-access",
    "BEACON_SESSION_SYNC": "--session-sync",
    "BEACON_OTLP_FORWARD": "--no-otlp-forward",
    "BEACON_OTLP_FORWARD_HARNESSES": "--otlp-forward-harness",
    "BEACON_OTLP_FORWARD_HEADERS": "--otlp-forward-header",
    "BEACON_VECTOR_CONFIG": "--vector-config",
    "BEACON_VECTOR_FORWARDER": "--no-vector-forwarder",
}


def source(platform, filename):
    lines = (PACKAGING / platform / filename).read_text(encoding="utf-8").splitlines()
    return "\n".join(line for line in lines if not line.lstrip().startswith("#"))


def shell_settings(platform):
    pattern = r"(?m)^BEACON_SETTINGS_KEYS='([^']+)'\s*$"
    match = re.search(pattern, source(platform, "beacon-settings.sh"))
    if match is None:
        raise ValueError(f"{platform}: could not read BEACON_SETTINGS_KEYS")
    return set(match[1].split())


def windows_settings(script):
    keys = set(re.findall(r"\bGet-Beacon(?:Multi)?Setting\s+'(BEACON_[A-Z0-9_]+)'", script))
    # A present but empty log readers value has meaning, so Windows reads that
    # setting directly, with a policy fallback, instead of Get-BeaconSetting.
    for key in re.findall(r"\bGetEnvironmentVariable\('(BEACON_[A-Z0-9_]+)'\)", script):
        if f"Test-BeaconPolicy '{key}'" in script:
            keys.add(key)
    return keys


def main():
    scripts = {
        platform: source(platform, f"install-endpoint.{extension}")
        for platform, extension in (("linux", "sh"), ("macos", "sh"), ("windows", "ps1"))
    }
    settings = {
        "linux": shell_settings("linux"),
        "macos": shell_settings("macos"),
        "windows": windows_settings(scripts["windows"]),
    }
    problems = []
    for key in sorted(set.union(*settings.values()) | SETTING_FLAGS.keys()):
        expected = PLATFORM_ONLY.get(key, settings.keys())
        flag = SETTING_FLAGS.get(key)
        if flag is None:
            if key.startswith(("BEACON_SPLUNK_", "BEACON_FALCON_", "BEACON_OTLP_FORWARD_")):
                flag = "--" + key.removeprefix("BEACON_").lower().replace("_", "-")
            else:
                problems.append(f"{key}: add the CLI flag to SETTING_FLAGS")
        for platform, keys in settings.items():
            if platform not in expected:
                if key in keys:
                    problems.append(f"{platform}: unexpected platform-only setting {key}")
                continue
            if key not in keys:
                problems.append(f"{platform}: missing managed setting {key}")
                continue
            if not re.search(rf"\b{re.escape(key)}\b", scripts[platform]):
                problems.append(f"{platform}: installer does not read {key}")
            if flag and not re.search(rf"(?<![\w-]){re.escape(flag)}(?![\w-])", scripts[platform]):
                problems.append(f"{platform}: installer does not reference {flag} for {key}")
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    print("Package install settings agree across Linux, macOS, and Windows.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
