# reddit-wipe

This fork adds a controlled executor for deleting your own Reddit comments through approved OAuth Data API access. The executor consumes a reviewed list of typed comment IDs. The export, classifier and review process are separate.

## Offline validation

Python 3.11 or newer is sufficient for the comment executor and tests. The default invocation parses an ID manifest and reports its count and SHA-256 without starting a network client.

```text
python -B delete_reddit_comments.py --ids-file tests/fixtures/synthetic.ids
python -B -m unittest discover -s tests -v
```

A manifest contains exactly one lowercase t1_ ID per line. Use a separate eligible manifest from the policy review. The program verifies the candidate is a subset. Keep both files, OAuth credentials, and execution state local.

## Live access and one-stage execution

Read [authentication requirements](GETTING_TOKENS.md) before attempting either live mode. Only run live with Reddit approval that covers the use and an access token issued to the approved application through the authorized flow. `REDDIT_APPROVED_OAUTH_TOKEN` is supplied to the process at runtime. Use a descriptive User-Agent for the approved application. An operator-supplied approval reference documents the basis for a run and does not establish that Reddit granted access.

1. Review the exact manifest and record its SHA-256. Use the required stage size.
2. Separately authorize a read-only preflight. Supply `--preflight`, `--ids-file`, `--eligible-file`, `--expected-account`, `--subreddit`, `--stage`, `--user-agent` and `--reddit-access-reference`. It checks the OAuth identity, type, owner, subreddit and parent submission for every target.
3. For a separately approved write stage, replace `--preflight` with `--execute` and add `--approved-sha256` and `--checkpoint`. Use a new private SQLite file for a new stage. Stage C requires five IDs, D requires 50, E requires 200, and F is the explicitly approved remainder. The tool finishes or stops within that stage.
4. Check the approved IDs against the checkpoint and verify the corresponding public permalinks separately. Review visibly preserved controls. Do this before requesting approval for a later stage.

The executor sends direct deletion requests for comments. Editing, overwriting, post deletion, listing discovery, private messages and chat are outside the controlled executor's scope.

## Recovery and verification

Each write starts with a durable SQLite intent tied to the manifest digest, stage, expected account and subreddit. An exclusive local lock prevents two processes sharing the checkpoint from executing concurrently. A subsequent lookup must return the exact comment and matching parent and subreddit with deletion markers for both author and body. The write response alone and an empty listing are insufficient. The verdict confirms an API observation. Verify loss of public visibility separately.

On interruption, use the same stage, input bytes and checkpoint. Verified IDs are skipped. A pending write is looked up and only advanced when the deletion markers are confirmed. A missing or ambiguous result stops the run without a blind resend. Preserve the original checkpoint and reconcile the exact comment manually. If a later separately approved manifest is needed for the remaining targets, exclude any unresolved ID and keep the original history. Avoid reusing a checkpoint across scopes.

The client serializes requests, honors Reddit's rate-limit headers and Retry-After, and stops after bounded attempts or if the indicated wait exceeds 120 seconds. It stops on authentication or scope errors, unexpected responses and verification failures. Network and server failures on a write leave an unresolved intent rather than triggering a retry. The local JSON summary reports planned, verified and pending counts with a stop reason.

## Upstream

Based on [Alig1493/redact-reddit](https://github.com/Alig1493/redact-reddit), MIT licensed. See [LICENSE](LICENSE) and [the repository audit](SECURITY_AUDIT.md). The inherited Matrix chat script is legacy upstream code outside this fork's pilot support.
