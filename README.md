# EmbedHarbor CLI

Use `embedharbor` from a terminal or a trusted CI runner to read products and add firmware and SBOM files to an EmbedHarbor **TEST working draft**. The separate [ehbom CLI](https://github.com/EmbedHarbor/ehbom) continues to inspect and repair files offline. You can upload its reviewed output with this client.

## Install

Download the [v0.1.0 ZIP and SHA256SUMS](https://github.com/EmbedHarbor/cli/releases/tag/v0.1.0).
The archive includes macOS (darwin), Linux and Windows binaries for x86-64 (amd64) and ARM64.
Check the ZIP digest against the release's SHA256SUMS before extracting.
The checksums detect corruption. This release has no publisher signature or OS notarization.

On macOS or Linux, run these commands in the download directory.
On Linux substitute `sha256sum -c SHA256SUMS` if `shasum` is unavailable.
Choose the folder for your OS and architecture.

```sh
shasum -a 256 -c SHA256SUMS &&
  unzip EmbedHarbor-CLI-0.1.0.zip -d EmbedHarbor-CLI-0.1.0
cd EmbedHarbor-CLI-0.1.0
shasum -a 256 -c SHA256SUMS &&
  mkdir -p "$HOME/.local/bin" &&
  install -m 755 darwin-arm64/embedharbor "$HOME/.local/bin/embedharbor"
export PATH="$HOME/.local/bin:$PATH"
embedharbor version
```

On Windows, compare `Get-FileHash .\EmbedHarbor-CLI-0.1.0.zip -Algorithm SHA256` in PowerShell
with the release checksum. Extract the ZIP and run `.\windows-amd64\embedharbor.exe version`
or `.\windows-arm64\embedharbor.exe version`. Add the chosen directory to your PATH.

Alternatively, with Go 1.25 or later, install from the tagged source.

```sh
go install github.com/EmbedHarbor/cli/cmd/embedharbor@v0.1.0
```

The `version` and `--help` commands work without an account. Workspace operations require
an organization API key and a compatible EmbedHarbor server with CLI routes enabled.

## Build from source

Use Go 1.25 or later. The CLI uses the Go standard library and has no runtime dependency on Go.

```sh
git clone https://github.com/EmbedHarbor/cli.git
cd cli
go test ./...
go vet ./...
CGO_ENABLED=0 go build -trimpath -o embedharbor ./cmd/embedharbor
./embedharbor --help
```

Put the binary on your PATH to use the commands below. The CLI needs a SaaS server containing the matching integration routes.

## Authenticate and select the destination

In the intended organization, go to **Settings → Access → API Keys**. Use a dedicated integration key for each trusted pipeline. An existing Settings key works. A newly generated value is shown once. Renaming preserves access. Revocation takes effect on subsequent requests.

Use exactly one credential source.

- `EMBEDHARBOR_API_KEY_FILE` points to a regular, non-symlink file containing just the key with an optional trailing newline. On Unix set permissions to 0600 or 0400. On Windows restrict the ACL to the runner account.
- `EMBEDHARBOR_API_KEY` contains the key provided by a secret manager. Never pass a secret as a flag or write it into a project file. Do not run untrusted PR code, shell tracing or HTTP debugging with the key in scope.

The default origin is `https://app.embedharbor.com`. If you operate a different instance, set `EMBEDHARBOR_URL` to its trusted HTTPS origin only. A custom origin receives the credential and files. Keep this variable under the same administrative control as the secret. TLS verification stays enabled. Redirects are refused.

```sh
export EMBEDHARBOR_API_KEY_FILE="$HOME/.config/embedharbor/ci.key"
embedharbor auth status --json
export EMBEDHARBOR_WORKSPACE_ID="<workspaceId from the intended workspace>"
embedharbor products list --json
export EMBEDHARBOR_PRODUCT_ID="<product UUID>"
embedharbor products get --json
```

With no workspace selected, `auth status` shows the server-selected workspace inside the key's organization. Check that destination before using it. Select a different workspace with `--workspace UUID`. Writes require explicit workspace and product IDs even when the browser has a default workspace. Command flags override the corresponding environment values. Settings keys are organization-wide and can access other supported integration operations. The IDs here select the destination and do not narrow the key itself.

## Submit files

```sh
embedharbor ci upload --firmware build/app.bin --sbom build/bom.cdx.json \
  --version 1.4.0 --target esp32s3-rev-b --build-id build-127 --json
```

Or upload just one item.

```sh
embedharbor firmware upload --file build/app.bin --version 1.4.0 --target esp32s3-rev-b
embedharbor sbom upload --file build/bom.cdx.json --version 1.4.0 --name app.bin --type application
```

- Firmware requires a hardware target. Supported file extensions are .bin, .hex, .zip and .gz. The limit is 20 MiB. A build ID is optional.
- SBOM input is a UTF-8 document up to 64 MiB within the platform's existing format and quota limits. Preserve the original bytes. Specify the firmware name with `--name` for a standalone SBOM. Combined upload defaults to the firmware basename. Use `--type bootloader` for a bootloader SBOM. The default is `application`.
- The client checks both files locally before starting a combined upload. Format and policy acceptance are decided by the service. The CLI creates two independent assets. It does not create an approved pairing, sign artifacts, release a version, write to PROD or deploy to devices. If a signing policy requires a privileged identity, use the authorized SaaS workflow.
- The JSON result lists `completed` receipts with environment, workspace, product, asset, revision, source SHA-256 and operation ID. The source digest identifies the submitted bytes. Platform rules may create a subsequent SBOM revision. When a request is unconfirmed, `failed` names the step. Keep the receipt as a private CI artifact.
- Exit 0 means confirmed success. Exit 1 means local input or API failure. Exit 2 means usage or configuration error. Diagnostics go to stderr. If the second step fails, the first remains in the draft. Retry with identical inputs for the same operation IDs, including target, version, filenames and build ID. Server replay follows the existing asset idempotency retention policy. Inspect the draft if a reply was lost or a retry falls outside that window. Avoid including retry attempt numbers in build IDs.

## CI examples

Run in a protected job after producing the two files and installing the binary. Pin the executable from a trusted build and check its checksum before use. Keep the API key secret scoped to this upload step.

GitHub Actions step

```yaml
- name: Upload TEST draft assets
  env:
    EMBEDHARBOR_API_KEY: ${{ secrets.EMBEDHARBOR_API_KEY }}
    EMBEDHARBOR_WORKSPACE_ID: ${{ vars.EMBEDHARBOR_WORKSPACE_ID }}
    EMBEDHARBOR_PRODUCT_ID: ${{ vars.EMBEDHARBOR_PRODUCT_ID }}
  run: |
    embedharbor ci upload --firmware build/app.bin --sbom build/bom.cdx.json \
      --version "$FIRMWARE_VERSION" --target esp32s3-rev-b --build-id "$GITHUB_SHA" --json > receipt.json
```

GitLab CI job with protected variables for the three EMBEDHARBOR values and the release version

```yaml
upload_draft:
  rules:
    - if: '$CI_COMMIT_REF_PROTECTED == "true"'
  script:
    - >
      embedharbor ci upload --firmware build/app.bin --sbom build/bom.cdx.json
      --version "$FIRMWARE_VERSION" --target esp32s3-rev-b
      --build-id "$CI_COMMIT_SHA" --json > receipt.json
```

## Server contract

Under `/api/v1/workspace`, the client uses Bearer authentication, `X-Requested-With: EmbedHarbor` and the selected `X-Workspace-Id`. API usage is metered per admitted request, including checks and retries.

| Command | Request |
| --- | --- |
| auth status | GET /cli/context |
| products list | GET /products |
| products get | GET /products/{id} |
| firmware upload | POST /products/{id}/ci/firmware as multipart form data |
| sbom upload | POST /products/{id}/ci/sbom as the firmware SBOM import JSON |
| ci upload | Firmware then SBOM, stopping on the first unconfirmed response |

Uploads send `Idempotency-Key` and `X-Content-SHA256` over the source file. Only HTTP 201 with a matching receipt counts as a successful upload. The server selects the firmware card and TEST environment. The existing session-based upload, key-management and production routes remain separate.

## Contributing

Run `go test ./...` and `go vet ./...` before opening a pull request.
Use synthetic data only. Report security concerns [privately](SECURITY.md).

## License

[Apache License 2.0](LICENSE) covers this client. The hosted EmbedHarbor service is separate.
