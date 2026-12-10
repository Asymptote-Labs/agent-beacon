# Beacon Telemetry Plugin for Devin Cloud

This Devin plugin runs `beacon-hooks` inside Devin Cloud VMs to capture live tool calls, shell commands, command output, exit codes, file reads, edits, diffs, and MCP tool invocations, uploading each session's normalized `runtime.jsonl` to Google Cloud Storage, Amazon S3, or Beacon Cloud.

## Install

Install at **Personal**, **Organization**, or **Enterprise** scope in Devin Cloud (**Customize → Plugins**) or via the Devin CLI:

```bash
devin plugins install asymptote-labs/agent-beacon#plugins/devin-cloud-beacon
```

Or generate a version-pinned plugin bundle locally for org upload:

```bash
beacon cloud devin write-plugin --dir ./beacon-devin-cloud --version v1.4.0
```

## Required Devin Cloud secrets

Configure your upload destination as Devin Organization or Repository secrets (the same variables `beacon cloud gcs setup` / `beacon cloud s3 setup` print, or your Beacon Cloud device key):

- **GCS:** `BEACON_CLOUD_UPLOAD=gcs`, `BEACON_CLOUD_GCS_BUCKET`, `BEACON_CLOUD_GCS_PREFIX`, `BEACON_CLOUD_GCS_CREDENTIALS_B64`
- **S3:** `BEACON_CLOUD_UPLOAD=s3`, `BEACON_CLOUD_S3_BUCKET`, `BEACON_CLOUD_S3_PREFIX`, `BEACON_CLOUD_S3_REGION`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`
- **Beacon Cloud:** `BEACON_CLOUD_UPLOAD=asymptote`, `BEACON_CLOUD_INGEST_URL`, `BEACON_CLOUD_DEVICE_KEY`
- **Optional:** `BEACON_VERSION=v1.4.0` to pin the `beacon-hooks` release downloaded into `/tmp/beacon/bin/beacon-hooks`.

To skip the lazy first-hook download (or support egress-restricted VMs), pre-install `/tmp/beacon/bin/beacon-hooks` in your Devin Machine Setup script using `beacon cloud devin print-setup --version v1.4.0`.

## Safety on local workstations

Devin Cloud syncs Organization and Enterprise plugins to local Devin CLI and Devin Desktop installs. When none of the cloud upload variables are set in the environment (or `BEACON_ORIGIN=local`), `scripts/beacon-hook.sh` exits `0` immediately without downloading anything or duplicating local Beacon hooks.
