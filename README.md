# ScriptShield

**Review Google Apps Script projects before sharing them.** A project can look clean in the editor while a compressed HTML asset contains an entire customer list. ScriptShield checks both layers locally and points you to what needs review.

No Google login, API token, dependency installation or build step. MIT licensed.

## Try it in a minute

Download and extract the repository. Open **index.html** beside **scanner.js** in a modern browser and choose **Load example**. You should see three findings for a fictional email, a literal passcode and a guest list. If local files are restricted, serve just this clean repository with `python -m http.server 8000 --bind 127.0.0.1` and open http://127.0.0.1:8000.

Use **Open file** for one source file or an Apps Script JSON export. **Save report** creates a JSON checklist without filenames or matched values. The page reads files locally, never executes the input and has no analytics. Use a trusted local copy for private work.

## Scan a folder

Use Node.js 22 or newer. Keep your private export outside the scanner repository.

```sh
git clone https://github.com/cabo23m/scriptshield.git
cd scriptshield
npm test
node cli.js scan ../my-script
node cli.js scan ../my-script --json
```

Human output includes relative paths. JSON uses numbered files in sorted traversal order. In Apps Script exports, “file 2” means the second entry in the files array. Line numbers inside gzip refer to the expanded text.

| Exit | Interpretation |
| --- | --- |
| 0 | No matches in inspected content |
| 1 | Review the flagged items |
| 2 | Incomplete scan or usage error. Check file types, limits, permissions and encoding |

## What gets flagged

| Rules | Examples | Next step |
| --- | --- | --- |
| SS01–02 | Literal credentials, private URL parameters, key markers | Rotate exposed credentials and use server-side Script Properties |
| SS03–04 | Email addresses, Google document IDs, web app deployments | Use placeholders or per-install settings |
| SS05–06 | Nonempty record arrays and inline media | Start empty and inspect media manually |
| SS07–08 | Broad manifest access, map pins and coordinates | Review sharing and location data |
| SS09–11 | Opaque payloads, incomplete scans and expanded gzip | Check original assets and investigate skipped content |

## GitHub Actions

Scan **before the first push**. CI can catch regressions, but a pushed secret may already be visible. This example checks the apps-script directory on pushes and pull requests. Pin actions to reviewed commit SHAs for production.

```yaml
name: Review scripts
on: [push, pull_request]
permissions:
  contents: read
jobs:
  privacy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - uses: cabo23m/scriptshield@main
        with:
          path: apps-script
```

The composite action prints the JSON report. Findings and incomplete scans fail the step. Run it against your Apps Script directory. ScriptShield's own tests deliberately contain synthetic examples that trigger the rules.

## Limits and manual review

This is a pattern scanner. A clean result cannot establish that a project is safe to publish. Review names, financial amounts, dates, media, project history and access controls yourself. Dynamic values, escapes, unusual variable names and unsupported encodings may evade detection. Placeholders and public examples can trigger findings. ScriptShield does not rewrite files, inspect live Google account data, open ZIP archives or scan Git history.

Folder scans cover GS, JS, CJS, MJS, TS, HTML, HTM, JSON, CSS, TXT and ENV extensions. Other extensions are counted as skipped. .git and node_modules are excluded. Symlinks cause an incomplete result. Pass a single UTF-8 file explicitly to scan another extension.

Limits include 4 MiB per file, 500 files, 128 MiB total input and 200 source entries per export. Up to eight recognized base64 gzip streams share a 4 MiB expansion budget per input. Only one layer is expanded. Findings are capped at 250 per input.

## Contributing

Run `npm test` before opening a pull request. Include a minimal synthetic example and a similar case that should pass. For false positives, report the rule ID, runtime version and fictional reproduction. Never paste real keys, private links, exports or customer records into an issue.

## Roadmap

Additional export formats, a reviewed redaction workflow and more tests for split payloads. Suggestions from Apps Script maintainers are welcome.
