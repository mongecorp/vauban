#!/usr/bin/env bash
# The SLSA provenance predicate of this run.
# Usage: provenance.sh
set -euo pipefail

jq -n --arg server "$GITHUB_SERVER_URL" --arg repository "$GITHUB_REPOSITORY" \
  --arg ref "$GITHUB_REF" --arg sha "$GITHUB_SHA" --arg event "$GITHUB_EVENT_NAME" \
  --arg workflow "${GITHUB_WORKFLOW_REF#"$GITHUB_REPOSITORY"/}" \
  --arg run "$GITHUB_RUN_ID" --arg attempt "$GITHUB_RUN_ATTEMPT" '{
    buildDefinition: {
      buildType: "https://actions.github.io/buildtypes/workflow/v1",
      externalParameters: { workflow: {
        ref: $ref, repository: "\($server)/\($repository)", path: ($workflow | sub("@.*"; "")) } },
      internalParameters: { github: { event_name: $event } },
      resolvedDependencies: [
        { uri: "git+\($server)/\($repository)@\($ref)", digest: { gitCommit: $sha } } ]
    },
    runDetails: {
      builder: { id: "https://github.com/actions/runner/github-hosted" },
      metadata: { invocationId: "\($server)/\($repository)/actions/runs/\($run)/attempts/\($attempt)" }
    }
  }'
