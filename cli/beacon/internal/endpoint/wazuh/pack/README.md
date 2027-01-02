# Beacon Endpoint Agent Wazuh Pack

Install `beacon-rules.xml` on the Wazuh manager and add the localfile
snippet to the Wazuh agent configuration on managed endpoints.

The generated `ossec-localfile.xml` should point at the endpoint runtime log
configured on the endpoint.

Beacon keeps every capture path's report of a prompt or a tool call (a hook, an
OpenTelemetry export, a transcript sync) and marks the line that repeats another
path's report with `event.repeat: true`. Rule `100501` stops marked lines at
level 0, so one report per prompt, approval and call phase raises an alert.

If you add a custom child rule for commands, use
`<if_sid>100520, 100561</if_sid>` instead of listing only `100520`. Rule `100561`
is Beacon's level-9 child for an executed command with `error.type`, and the
pack normally loads before local rules. Listing both parents lets the custom
rule inspect ordinary command events and failed command events already matched
by `100561`.

Validate locally with:

```bash
beacon endpoint wazuh validate
```

For local Wazuh Dashboard testing, apply Beacon-oriented Discover columns with:

```bash
WAZUH_DASHBOARD_URL=https://localhost \
WAZUH_DASHBOARD_USER=admin \
WAZUH_DASHBOARD_PASSWORD=SecretPassword \
sh apply-dashboard-default-columns.sh
```

The script sets `defaultColumns` so prompt text, event action, harness, model,
repository, command, file, and session fields appear by default. Wazuh's
default alert index maps Beacon command and file details as `data.command` and
`data.file`.
