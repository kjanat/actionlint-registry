# Publish an actionlint plugin

Prepare a public GitHub or GitLab.com repository and a versioned plugin that meets
the [metadata requirements](metadata.md). The plugin version must match the release
tag (an optional leading lowercase `v` is ignored).

## GitHub Actions

Choose how you want to publish:

- **Use the shared actions** to check your plugin before release, publish the tested
  package, and verify that users can install it.
- **[Submit an existing release](#submit-an-existing-release)** if you already manage
  the release or OCI image yourself.

The examples use the supported `action/v1` tag. Use the same revision for the
check and publish actions. To pin the actions to a commit instead, resolve
`action/v1` with
`git ls-remote https://github.com/kjanat/actionlint-registry refs/tags/action/v1`
and use the returned SHA with the comment `# action/v1` for Renovate.

### Publish a Wasm release asset

1. Enable immutable releases in your repository settings.
2. Build your plugin into `artifacts/plugin.wasm`. Include a `SHA256SUMS` file in
   `artifacts/` listing every other file in the directory, with lowercase SHA-256
   followed by two spaces and the filename.
3. Write an [installation fixture](#behavioral-fixture) and run the candidate check
   on your package. Run this check in PR CI as well; it needs no publishing permissions.
4. Publish from a workflow on the release tag with `contents: write` and
   `id-token: write`.

Add these steps to your tag workflow after checkout and packaging:

```yaml
- uses: kjanat/actionlint-registry/check@action/v1
  id: candidate
  with:
    fixture: test/installation.ts
- uses: kjanat/actionlint-registry/publish@action/v1
  with:
    sha256: ${{ steps.candidate.outputs.sha256 }}
    candidate-receipt: candidate.json
    actionlint: ${{ steps.candidate.outputs.actionlint }}
    fixture: test/installation.ts
```

This example publishes a Wasm component. For a core module, add `kind: core` to
both steps. For a different filename, set `artifact` to its path in the check
step and `asset` to its filename in the publish step.

If you build and publish in separate jobs, upload the whole package and
`candidate.json` as workflow artifacts and download them before publishing.
Use the same host executable (save and restore it if building it yourself) and
the same fixture. Pass the original candidate digest to the publish job; do not
rebuild the package. By default both actions build the registry's pinned host.

The publish step creates the release, waits for registry admission and checks
installation from the public catalogue. Preserve `publication.json` on failure;
it contains the submission status and validator link. `installation.json` is
written only after delivery verification succeeds. See [retrying a release](#resume-and-recovery)
if the step fails.

### Publish a process manifest

Use the Wasm workflow above with these changes:

- Set `artifact: artifacts/plugin-manifest.json` in the check action, and
  `asset: plugin-manifest.json` in the publish action.
- Set `kind: manifest` and `allow-config-processes: true` in both actions.
- Use a fixture that exercises your process plugin.

Native processes run with host privileges. Only grant this consent for trusted
plugin and fixture code.

### Publish an OCI image

Build and upload your image yourself. The registry actions accept a publicly
retrievable, digest-pinned `oci://` reference, not a mutable image tag. The
registry does not upload the image or create a release asset. Use
`contents: read` and `id-token: write` in the release-tag workflow.

```yaml
- uses: kjanat/actionlint-registry/check@action/v1
  id: candidate
  with:
    oci: ${{ vars.PLUGIN_OCI_REFERENCE }}
    fixture: test/installation.ts
- uses: kjanat/actionlint-registry/publish@action/v1
  with:
    oci: ${{ vars.PLUGIN_OCI_REFERENCE }}
    candidate-receipt: candidate.json
    actionlint: ${{ steps.candidate.outputs.actionlint }}
    fixture: test/installation.ts
```

Set `PLUGIN_OCI_REFERENCE` to a reference such as
`oci://ghcr.io/owner/plugin@sha256:<64-lowercase-hex-digest>`. Do not combine
`oci` with `asset`, `artifact` or `sha256`. All three execution kinds are
supported; use the same kind and consent settings as for a release asset.

To check the image *before* uploading it, pass the local ORAS layout path as
`oci-layout` to the check action. Use the intended public reference with the
layout's root digest, then push those same bytes and verify the resulting digest.
See [local OCI checks](#oci-checks-before-upload).

### Submit an existing release

If your workflow already publishes the immutable release asset or OCI image,
use the root action. It submits metadata only; it does not run the installation
fixture or wait for admission.

```yaml
permissions:
  contents: read
  id-token: write
jobs:
  register:
    runs-on: ubuntu-latest
    steps:
      - uses: kjanat/actionlint-registry@action/v1
        with:
          tag: v1.0.0
          asset: plugin.wasm
          sha256: ${{ vars.PLUGIN_SHA256 }}
          kind: component
```

Set the digest to the checksum of the uploaded file. For an OCI image, replace
`asset` and `sha256` with the pinned `oci` reference. Set `kind` to
`core`, `component` or `manifest` as appropriate.

Run this job on the release tag or the repository's current default branch. For
a default-branch workflow, explicitly set the existing release tag. The
`submission-id` output identifies the submission; `submission-status` may be
`pending` or `validating` before publication completes.

Full input and output references: [check](../check/action.yml),
[publish](../publish/action.yml), [submit](../action.yml).

## Behavioral fixture

Provide a TypeScript module exporting functions with these signatures:

```ts
export declare function prepare(context: { directory: string }): Promise<void>;

export declare function verify(context: {
  directory: string;
  run(args: string[], expected?: number): Promise<string>;
  runResult(
    args: string[],
    expected?: number,
  ): Promise<{ stdout: string; stderr: string }>;
}): Promise<{ checks: string[]; probe: string[] }>;
```

`prepare` writes workflow inputs and plugin options before installation. `verify`
asserts diagnostics, locations and relevant behavior, then returns the names of
the checks that passed. For source-following plugins, assert a finding that changes when a sourced
file changes. Checking only that a process exits or returns an array misses that
behavior. The probe must run `check --json`; the harness first requires successful
analysis, then uses the same probe after cache removal.

`run` returns stdout; `runResult` also exposes stderr for assertions about expected failures.
Both check the exit status, defaulting to zero.

A fixture is trusted code, not sandboxed. Do not use an untrusted fixture in a
privileged publishing job.

## Local candidate check

You can check before creating a tag or release. From a registry checkout with
Bun and the Go toolchain installed:

```sh
bun install --frozen-lockfile --filter @kjanat-actionlint/registry-tools
go build -o registry-cli ./cmd/registry
bun actions/src/public-action-cli.ts check \
  --registry ./registry-cli --actionlint /path/to/actionlint \
  --artifact /path/to/artifacts/plugin.wasm \
  --fixture /path/to/plugin/installation.ts \
  --store registry/plugins --report candidate.json
```

Save the resulting receipt with your package for publication.

### OCI checks before upload

Create a standard ORAS image layout from a packed process manifest, then test the
pinned root without contacting an image registry:

```sh
oras push --oci-layout ./plugin-layout:trial \
  --artifact-type application/vnd.actionlint.plugin.v1+json \
  actionlint-provider.json:application/vnd.actionlint.tool-provider.v1+json
digest="$(oras resolve --oci-layout ./plugin-layout:trial)"
reference="oci://ghcr.io/owner/plugin@${digest}"
bun actions/src/public-action-cli.ts check \
  --registry ./registry-cli --actionlint ./actionlint \
  --oci "$reference" --oci-layout ./plugin-layout \
  --fixture ./installation.ts --kind manifest --allow-config-processes \
  --report candidate.json
```

The reference names your intended public destination. After the check passes,
upload the same layout and verify its digest:

```sh
oras cp --from-oci-layout ./plugin-layout:trial ghcr.io/owner/plugin:1.0.0
test "$(oras resolve ghcr.io/owner/plugin:1.0.0)" = "$digest"
```

Pass the pinned reference and candidate receipt to the publish action. For Wasm,
use the `application/wasm` layer media type and omit native-process consent.

## GitLab.com

Publish a tagged release in a public GitLab.com project. Upload the artifact to
the same project's `actionlint-plugin` generic package using the exact tag as
the package version. Pass the uploaded file's SHA-256 to the submission job as
`PLUGIN_SHA256`.

Run this job in the tag pipeline using a runner with curl and jq installed.
The GitLab OIDC token authorizes the submission directly; no registry checkout
or Bun package is required.

```yaml
register:
  rules:
    - if: $CI_COMMIT_TAG
  id_tokens:
    REGISTRY_ID_TOKEN:
      aud: https://registry.actionlint.kjanat.dev
  script:
    - |
      jq -n \
        --arg repository "$CI_PROJECT_PATH" \
        --arg tag "$CI_COMMIT_TAG" \
        --arg sha256 "$PLUGIN_SHA256" \
        '{schema_version: 2, provider: "gitlab", repository: $repository,
          tag: $tag, kind: "component",
          artifact: {type: "release-asset", name: "plugin.wasm", sha256: $sha256}}' |
        curl --fail-with-body --silent --show-error \
          --header "Authorization: Bearer $REGISTRY_ID_TOKEN" \
          --header "Content-Type: application/json" \
          --data-binary @- \
          https://registry.actionlint.kjanat.dev/v1/submissions
```

The response contains the submission ID and current status. Use that ID to
[check publication status](#resume-and-recovery).

## Resume and recovery

Rerun the release workflow with the original package, candidate receipt and fixture.
Existing release assets cannot be replaced. If an already accepted release is only
waiting for delivery verification and the registry has recorded the exact accepted
release, the publish action can resume with a newer host. If admission has not
accepted it and the host changed, rerun the candidate check using that host first.

Check an existing submission using only its ID. Open the `status_url` from
`publication.json` in your browser, or query the public status endpoint:

```sh
curl https://registry.actionlint.kjanat.dev/v1/submissions/833fc50c-245f-4731-b1fa-78e0adc17c19
```

Replace the example UUID with your submission ID. The response includes the
current status and, when available, the validator run link. No credentials,
artifact digest or local checkout are required.

If a submission fails after infrastructure retries, submit identical metadata
again with fresh publisher OIDC. If the default branch changed while admission
was pending, rerun submission from the new default branch. A component rejected
by the [retired validator](https://github.com/kjanat/actionlint-registry/commit/7e9a88157104ec3411a99c9189b4322869548767)
can also be resubmitted with identical metadata and fresh publisher OIDC.

<details>
<summary>How the candidate and delivery checks work</summary>

The candidate check installs the plugin in a fresh project and cache using a
temporary catalogue. Tag checks use the accepted registry records; checks on
other refs use an empty store. The fixture runs against the installed plugin and
again offline, with a final check that missing cached bytes are rejected. The
configuration must remain unchanged. OCI checks bind the root manifest digest;
local OCI layouts are inspected and only reachable verified blobs enter the cache.

The fixture runs in a child process with a clean environment and blocked HTTP
proxies, not an operating-system sandbox. The candidate receipt records the
artifact, host and fixture digests, behavior checks and offline results. It
describes the tested host rather than certifying compatibility with other hosts.

Publication checks the original artifact, fixture and host, verifies immutable
release bytes, submits with OIDC, waits for admission, then polls the catalogue
for up to ten minutes. For an accepted release with a changed host it verifies
the immutable assets, waits on the original submission ID without submitting
again, then runs delivery verification. The original candidate receipt stays
unchanged; the delivery receipt identifies the host that actually ran the tests.

</details>

<details>
<summary>Registry authorization and recovery internals</summary>

Admission authenticates the publisher from OIDC, verifies repository and owner IDs,
release metadata and immutable digests, and rejects conflicting accepted versions.
The submission-only action verifies default-branch authorization using the
remote Git HEAD symbolic ref; tag submissions skip that lookup. A receipt records
the workflow and release commits separately. For OCI, distinct package IDs can
share a repository and release tag with distinct pinned roots; identical retries
retain their original submission identity.

The waiter retries transport errors, HTTP 408/429 and server errors until its
deadline. The validator releases infrastructure failures for retry after 60 and
120 seconds; after three failed attempts a fresh publisher submission can start
another attempt sequence. Published records and active leases remain unchanged.
See [admission recovery](github-app.md#verify-the-integration) and
[contributor deployment instructions](../CONTRIBUTING.md#worker-deployment).

</details>
