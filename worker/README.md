# Publication inbox

The Worker `actionlint-registry` serves `registry.actionlint.kjanat.dev`.
Plugin release workflows submit releases to it with an OIDC token. The Worker
queues each submission in a SQLite Durable Object and starts the admission
workflow through the registry's [GitHub App](../docs/github-app.md). The admission
workflow claims the submission, validates the release and reports the result. The
Worker never downloads or runs plugins.

Do not commit publisher tokens, GitHub App keys or Cloudflare credentials.

## Authentication

- Publisher tokens use the audience `https://registry.actionlint.kjanat.dev`.
  Validator tokens use `https://registry.actionlint.kjanat.dev/validator`.
- The Worker accepts GitHub Actions and GitLab.com tokens up to ten minutes old.
- GitHub publishers run from the submitted release tag or the current default branch
  in their own public repository, on a `push`,
  `release` or `workflow_dispatch` event. The Worker rejects pull request tokens.
- GitLab publishers run a tag pipeline in a public project, triggered by `push` or
  `web`, with CI configuration from the same tag.
- Validator tokens must come from `.github/workflows/admission.yml` on `master` of
  this repository, on a `schedule` or `workflow_dispatch` event.

## HTTP API

| Request                         | Token     | Purpose                                |
| ------------------------------- | --------- | -------------------------------------- |
| `POST /v1/submissions`          | publisher | Queue a release                        |
| `GET /v1/submissions/<id>`      | none      | Read the status                        |
| `POST /v1/claims`               | validator | Claim the next submission              |
| `POST /v1/claims/<id>/complete` | validator | Report `published` or `rejected`       |
| `POST /v1/github/webhooks`      | signature | Review a `registry` environment deploy |
| `GET /health`                   | none      | Returns `{"status":"ok"}`              |

A submission looks like this:

```json
{
  "schema_version": 1,
  "provider": "github",
  "repository": "owner/plugin",
  "tag": "v1.0.0",
  "asset": "plugin.wasm",
  "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "kind": "core"
}
```

`provider` is `github` or `gitlab`. `kind` is `core` or `component`. The asset ends
in `.wasm` or `.wasm.gz`. A status is `pending`, `validating`, `published`,
`rejected` or `failed`. Repeating a submission returns the existing one. A tag's
asset bytes can never change. New bytes need a new tag.

## Limits and retries

- A publisher can have ten open submissions and make thirty submissions per hour.
  The registry holds at most 1,000 open submissions.
- A claim holds a sixty-minute lease. After three expired leases the submission
  becomes `failed`. The publisher can retry it with identical metadata and a fresh
  token.
- If the GitHub App dispatch fails, the next scheduled admission run picks up the
  submission. Workers Logs records `registry-dispatch-succeeded` and
  `registry-dispatch-failed` events with the submission ID.

## Deployment protection rule

The GitHub App gates the `registry` environment as a custom deployment protection
rule. GitHub sends each `deployment_protection_rule` event to
`POST /v1/github/webhooks`. The Worker checks the `X-Hub-Signature-256` header
against the `GITHUB_WEBHOOK_SECRET` Worker secret. It queues each verified deployment request on
`actionlint-registry-deployment-reviews`. The consumer posts its verdict to the
run's callback with an installation token limited to Deployments write.

The Worker approves a registry deployment when all three conditions hold:

- The environment is `registry`.
- The webhook ref is the short name `master`. GitHub first applies the environment policy, which allows only the `master` branch and excludes all tags.
- The workflow event is `push`, `schedule` or `workflow_dispatch`.

For `action-bump`, the Worker accepts pushes and manual dispatches on master. It
holds a run for up to 30 minutes when the deployed Worker serves an older action
major version than the run requires. It queues the final verdict when the version
check passes or the hold expires.

The Worker rejects runs outside the deployment policy with a comment that names the failed condition.
GitHub's payload names no workflow file. The Worker approves any job on master that
targets `registry` from one of those events.

The Worker answers a delivery with one of these statuses:

| Status | Meaning                                                                                             |
| ------ | --------------------------------------------------------------------------------------------------- |
| `200`  | The Worker accepted a `ping` event.                                                                 |
| `202`  | The Worker queued the review or ignored another event or action.                                    |
| `400`  | The body holds invalid JSON, or the payload names another installation, repository or callback URL. |
| `401`  | The signature is missing or invalid.                                                                |
| `413`  | The body exceeds 1 MiB.                                                                             |
| `503`  | The Worker configuration is invalid or the queue write failed.                                      |

GitHub marks a delivery with a `4xx` or `5xx` status as failed. A maintainer can
redeliver it from the App's advanced settings. A job without a verdict waits up to
30 days and then fails. Workers Logs records `registry-deployment-review-succeeded`
and `registry-deployment-review-failed` events with the run ID and the verdict.
The consumer retries failed reviews up to 12 times. Cloudflare sends exhausted
messages to `actionlint-registry-deployment-reviews-dlq`.

## Checks

```sh
bun install --frozen-lockfile
bun run --cwd worker typecheck
bun test --cwd worker
bun run --cwd worker check:bundle
```

## Deployment

Run `bunx wrangler deploy` in this directory. A deploy applies the observability
settings in `wrangler.jsonc` over the dashboard's settings.

When renaming this repository, update the full name in `src/registry-repository.ts`
and the `REGISTRY_WORKFLOW_REF` binding.

The Worker resolves the publisher default branch through Git `HEAD` with
`git-remote-refs`; repository IDs and visibility come from the verified OIDC
token. Admission rechecks repository identity and the default branch. The package's
`workerd` export supplies its static WebAssembly module directly to Wrangler.
