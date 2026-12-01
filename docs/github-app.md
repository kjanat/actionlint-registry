# Registry GitHub App

The `actionlint-plugin-registry` GitHub App starts validation workflows and commits
accepted plugin records under its own bot identity. It also reviews deployments to
the `registry` environment as a custom deployment protection rule. It is owned by
`kjanat` and needs access only to `kjanat/actionlint-registry`. Plugin publishers
do not install the App. Their CI jobs authorize submissions through OIDC.

## Permissions

The App requires the following repository permissions:

| Permission   | Access         | Purpose                                                                                    |
| ------------ | -------------- | ------------------------------------------------------------------------------------------ |
| Actions      | Read and write | Start the registry validation workflow. GitHub requires read access for a protection rule. |
| Attestations | Read and write | Store the provenance attestation of each Pages snapshot.                                   |
| Contents     | Read and write | Push version records, status changes and compatibility reports.                             |
| Deployments  | Read and write | Approve or reject runs that deploy to the `registry` environment.                          |
| Metadata     | Read-only      | Identify the repository. GitHub includes this permission automatically.                    |

The App does not need organization or account permissions. The App subscribes to
the Deployment protection rule event. Its webhook URL is
`https://registry.actionlint.kjanat.dev/v1/github/webhooks`. Its webhook secret
equals the `GITHUB_WEBHOOK_SECRET` Worker secret. OAuth user authorization and
device authorization are disabled. Install the App on the registry repository only.

The Worker requests an installation token with Actions write permission to start
admission and a separate token with Deployments write permission to review a
deployment. The publication job requests a token with Contents write permission.
The Pages snapshot job requests a token with Attestations write permission.
All four tokens are restricted to the registry repository. The App's private keys
can request any of these permissions, so keep them out of jobs that execute
publisher plugins.

## Configure the deployment

The App registration is available in [the owner's GitHub settings](https://github.com/settings/apps/actionlint-plugin-registry).
Its App ID is `5371610`, its client ID is `Iv23lighv9xlr7gdPEKj`, and the registry
repository's installation ID is `172822417`. The installation ID is tracked in
`worker/wrangler.jsonc`; replacing the installation requires updating that value.
These identifiers are public configuration values, not credentials.

Generate separate private keys for the Worker and the publication workflow so
that either key can be revoked independently. The Worker accepts GitHub's downloaded
PKCS#1 PEM format as well as PKCS#8. Keep the keys out of Git, command output, and
workflow artifacts.

Configure these values in the registry repository:

| Setting                    | Kind             | Value                                                     |
| -------------------------- | ---------------- | --------------------------------------------------------- |
| `REGISTRY_APP_CLIENT_ID`   | Actions variable | Use the App's client ID.                                  |
| `REGISTRY_APP_PRIVATE_KEY` | Actions secret   | Use the private key created for the publication workflow. |

Configure these values for the Cloudflare Worker:

| Setting                      | Kind                      | Value                                                |
| ---------------------------- | ------------------------- | ---------------------------------------------------- |
| `GITHUB_APP_CLIENT_ID`       | Worker secret or variable | Use the same App client ID.                          |
| `GITHUB_APP_INSTALLATION_ID` | Worker secret or variable | Use the installation ID for the registry repository. |
| `GITHUB_APP_PRIVATE_KEY`     | Worker secret             | Use the private key created for the Worker.          |
| `GITHUB_WEBHOOK_SECRET`      | Worker secret             | Use the webhook secret from the App settings.        |

Deploy the Worker with `GITHUB_WEBHOOK_SECRET`, redeliver the ping from the App’s
Recent deliveries page, and confirm the Worker returns HTTP 200.
After admission completion runs independently of Pages, enable the App under
Deployment protection rules in the repository's `registry` environment. The [Worker README](../worker/README.md#deployment-protection-rule)
lists the runs that the Worker approves. On the first real deployment delivery,
inspect the `ref` field in Recent deliveries and verify that it is exactly
`refs/heads/master` before relying on the gate.

The Worker also checks `REGISTRY_REPOSITORY_ID` against the expected registry
repository. Publisher requests cannot select another repository, workflow, branch,
or GitHub API endpoint.

The publication workflow fails with a configuration error if its App credentials
are missing. The Worker retains accepted requests when dispatch fails and retries
the notification. Scheduled runs can still claim those requests, but publication
requires valid App credentials.

## Verify the integration

After installing the App and configuring both sets of credentials, dispatch the
admission workflow through the Worker. Confirm that GitHub attributes the run to
the registry App and that the workflow can claim a request using its OIDC token.

For a complete publication test, submit an actual released plugin with valid
embedded metadata. Verify that the accepted record is committed by
`actionlint-plugin-registry[bot]`, that GitHub Pages publishes the record, and that
the request becomes `published` only after deployment succeeds. A successful
workflow dispatch alone does not verify publication.

The admission workflow invokes Pages explicitly. The standalone Pages workflow
skips push events from `actionlint-plugin-registry[bot]`, avoiding a second
deployment for the same App commit. Maintainer pushes still deploy, including
changes limited to registry records. Explicit calls from admission and manual
deployments remain enabled.

Admission reads the current `registry/plugins` registrations and writes only the
new record to `candidate/plugins`. Publication checks that delta against the
latest checkout before committing. An identity or immutable-version conflict
rejects the submission with a report linked to its validator run.

When a build, upload, commit or deployment fails, the recovery job returns the
claim for retry after 60 seconds, then 120 seconds on the next failure. Three
failed attempts end in `failed`; a fresh authenticated submission of the same
metadata starts another bounded attempt sequence. Cleanup requires the exact
lease and authenticated workflow run that claimed it. A previous run cannot
complete or release a newer lease. If cleanup itself cannot run, the one-hour
lease expiry remains the fallback.

The status API includes `validator_run` while validating and after failure.
Queued retries include `retry_at`, the next eligible claim time.

For GitHub's authentication details, see [installation access tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app)
and [the official App-token action](https://github.com/actions/create-github-app-token).
