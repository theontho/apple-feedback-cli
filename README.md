# apple-feedback-cli

A zero-dependency macOS CLI & Python module for preparing, privatizing diagnostics for, and pre-filling **Apple Feedback Assistant** drafts across any platform and category—without Apple ID credential scraping or fragile UI scripting.

## Features

- **Skips the platform picker:** Reads Feedback Assistant's local CoreData catalog (`feedback.sqlite`, strictly read-only) and passes the exact `form_identifier` (`public.macos`, `public.ios`, `developertools.fba`, `dev.tech`, `public.visionOS`, `watchos.public`, `tvos.public`, `:B238`, `airpods`).
- **Live `ZCONDITIONS` evaluation across all categories:** Resolves all macOS `:area` choices (plus aliases like `finder`, `sysperform`, `other`, `displays`, `wifi`, `storage`, `spotlight`, `safari`, `syscrashes`), evaluates Apple's real `ZCONDITIONS` ASTs (`:==`, `:!=`, `:and`, `:or`), hides `:type_req` when an area doesn't use it, normalizes choice casing against `ZCHOICES`, and reports any remaining visible follow-up questions.
- **Automatic time/date follow-ups (`--occurred-at`):** Accepts `now` or an ISO-8601 timestamp and automatically fills `:datetime_req`, `:timenew_req` / `:date_req`, and the ISO-8601 date/time picker questions.
- **Auto-attaches a privatized System Information Report (`.spx`):** Runs `system_profiler -xml` on safe data types only (`SPHardwareDataType`, `SPSoftwareDataType`, `SPDisplaysDataType`, `SPMemoryDataType`, `SPPowerDataType`), pseudonymizes identifying fields (`REDACTED-<KIND>-<N>`) while preserving valid `.spx` schema, verifies 0 leaks, and attaches it automatically on macOS drafts (`--no-sysinfo` to opt out).
- **Fixes sandbox-blocked / blank attachment rows:** Feedback Assistant's App Sandbox denies reading arbitrary paths under `~/` via URL scheme while permitting `/private/var/tmp/` (`com.apple.security.temporary-exception.files.absolute-path.read-only`). `apple-feedback` stages attachments into `/private/var/tmp/apple-feedback-cli/<run_id>/` and validates every URL against macOS `FeedbackCore.FBKLaunchAction` before opening.
- **Pluggable sysdiagnose privatization (`--privatizer`):**
  - `auto` (default): uses [**`fakeMustache`**](https://github.com/ismyphonepwned/fakeMustache) (`FAKEMUSTACHE_BIN` or `PATH`) if installed → falls back to **`sysdiagnose-inspector redact --verify`** (`SYSDIAGNOSE_INSPECTOR_BIN` or `PATH`) → falls back to the **built-in** strict allowlist + deterministic `REDACTED-<KIND>-<N>` pseudonymizer + leak auditor.
  - `--privatizer builtin` is also selectable directly whenever you want a small single-process allowlisted bundle instead of a full sysdiagnose.
- **Never auto-submits:** Always opens a pre-filled draft in Feedback Assistant for your review.

## Requirements

- macOS with **Feedback Assistant** signed in (for opening drafts and reading `feedback.sqlite`)
- Python 3.9+ (stdlib only; optional PyObjC `[macos]` extra enables `ZCHOICES`/`ZCONDITIONS` decoding and `FeedbackCore` URL validation)

## Installation

### Homebrew (recommended on macOS)
```sh
brew install theontho/tap/apple-feedback-cli
```

### Python module (`pip` / `pipx` / `uv`)
```sh
# With pipx (includes optional macOS PyObjC extra for FeedbackCore catalog & validation):
pipx install "apple-feedback-cli[macos] @ git+https://github.com/theontho/apple-feedback-cli.git"

# With uv:
uv tool install "apple-feedback-cli[macos] @ git+https://github.com/theontho/apple-feedback-cli.git"

# With pip (into a virtualenv or current environment):
pip install "apple-feedback-cli[macos] @ git+https://github.com/theontho/apple-feedback-cli.git"
```

Once installed, invoke either via the CLI (`apple-feedback ...`) or as a Python module (`python3 -m apple_feedback ...`).

### From source
```sh
git clone https://github.com/theontho/apple-feedback-cli.git
cd apple-feedback-cli
chmod +x apple-feedback
ln -sf "$PWD/apple-feedback" ~/.local/bin/apple-feedback
```

## Usage

### Discover forms, areas, and exact conditional questions for any category
```sh
apple-feedback forms
apple-feedback areas --platform macos --filter finder
apple-feedback questions --platform macos --area sysperform
apple-feedback questions --platform macos --area sysperform --answer :performance_app_known_req=Yes
apple-feedback questions --platform macos --area displays --type bug
```

### Generate a standalone privatized System Information Report (`.spx`)
```sh
apple-feedback sysinfo --out ./SystemInformation_macOS_PRIVATIZED.spx
```

### Capture & privatize a live `sysdiagnose`
```sh
# Auto-selects fakemustache -> sysdiagnose-inspector -> builtin allowlist:
apple-feedback capture --process Finder --pid 12345 \
  --out ./sysdiagnose_macOS_Finder_PRIVATIZED.tar.gz

# Or explicitly pick a backend:
apple-feedback capture --privatizer fakemustache --privatizer-profile strict \
  --pid 12345 --out ./sysdiagnose_macOS_PRIVATIZED.tar.gz
```

### Privatize an existing raw `sysdiagnose`
```sh
apple-feedback privatize /path/to/raw_sysdiagnose.tar.gz \
  --process Finder --pid 12345 \
  --out ./sysdiagnose_macOS_Finder_PRIVATIZED.tar.gz
```

### Open a pre-filled Feedback Assistant draft
```sh
# Direct CLI flags:
apple-feedback file \
  --platform macos \
  --area Finder \
  --type perf \
  --title "Finder high CPU while idle" \
  --description-file ./report.txt \
  --sysdiagnose ./sysdiagnose_macOS_Finder_PRIVATIZED.tar.gz \
  --attach repro=./repro.zip

# System Slow / Unresponsive with conditional answers + --occurred-at:
apple-feedback file \
  --payload ./feedback-submission.json \
  --area sysperform \
  --occurred-at 2026-12-15T15:49:09-08:00 \
  --answer :performance_length_req=Days \
  --answer ":performance_area_req=Slow usage" \
  --answer ":performance_slow_req=Entire System" \
  --answer :performance_app_known_req=Yes \
  --answer :performance_app_name_req=fseventsd \
  --attach ./evidence-bundle.zip
```

> **Note on Feedback Assistant auto-gathering:** Feedback Assistant still starts its own default `macOS Sysdiagnose` and `macOS System Information Report` collectors on new macOS drafts. Click the trash icon next to those default rows before clicking **Submit** if you only want your privatized files uploaded.

## Running Tests

```sh
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
