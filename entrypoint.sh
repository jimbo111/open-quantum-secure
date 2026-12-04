#!/bin/sh
set -e

# Parse inputs from action.yml args.
# POSIX sh only supports $1-$9 directly; use shift for args 10+.
PATH_ARG="${1:-.}"
MODE="${2:-full}"
FORMAT="${3:-sarif}"
# Default is workspace-relative: only /github/workspace persists after a Docker
# container action exits, so sarif-path/cbom-path outputs must point inside it.
OUTPUT_DIR="${4:-oqs-results}"
FAIL_ON="${5:-}"
NO_CONFIG=$(echo "${6:-true}" | tr '[:upper:]' '[:lower:]')
UPLOAD_SARIF=$(echo "${7:-true}" | tr '[:upper:]' '[:lower:]')
PR_COMMENT=$(echo "${8:-false}" | tr '[:upper:]' '[:lower:]')
COMPLIANCE="${9:-}"
shift 9 2>/dev/null || true
CI_MODE="${1:-blocking}"
DATA_LIFETIME="${2:-}"
WEBHOOK_URL="${3:-}"
TLS_TARGETS="${4:-}"
TLS_INSECURE=$(echo "${5:-false}" | tr '[:upper:]' '[:lower:]')
TLS_STRICT=$(echo "${6:-true}" | tr '[:upper:]' '[:lower:]')

# --data-lifetime-years is passed only for a positive integer. The scanner
# rejects an explicit 0 (exit 2), so forwarding the old action default of '0'
# made every default-configured run fail. Empty / 0 mean "not set"; anything
# else that is not a positive integer is dropped with a warning rather than
# aborting the scan.
case "$DATA_LIFETIME" in
  '') ;;
  *[!0-9]*)
    echo "::warning::Ignoring data-lifetime-years='${DATA_LIFETIME}' (must be a positive integer)"
    DATA_LIFETIME=""
    ;;
  *)
    # All digits: strip leading zeros; an all-zero value becomes empty.
    DATA_LIFETIME=$(printf '%s' "$DATA_LIFETIME" | sed 's/^0*//')
    ;;
esac

# Incremental cache location (outside the workspace so a scanned repo cannot
# pre-seed it). Overridable for local runs and tests.
CACHE_PATH="${OQS_CI_CACHE_PATH:-/tmp/oqs-ci-cache.json}"

# New inputs arrive as environment variables (action.yml runs.env) so the
# positional interface above stays as it was.
BASE_INPUT="${OQS_BASE:-${DIFF_BASE:-}}"
EXCLUDE="${OQS_EXCLUDE:-}"
EXTRA_ARGS="${OQS_EXTRA_ARGS:-}"
BASELINE="${OQS_BASELINE:-}"

# The checkout belongs to the runner user while the container runs as root;
# without this git refuses to operate on it ("dubious ownership").
if command -v git >/dev/null 2>&1; then
  git config --global --add safe.directory "${GITHUB_WORKSPACE:-$(pwd)}" 2>/dev/null || true
  git config --global --add safe.directory "$(pwd)" 2>/dev/null || true
fi

# Select command based on mode
SCAN_CMD="scan"
DIFF_BASE_VAL=""
if [ "$MODE" = "diff" ]; then
  SCAN_CMD="diff"
  if [ -n "$BASE_INPUT" ]; then
    DIFF_BASE_VAL="$BASE_INPUT"
  elif [ -n "${GITHUB_BASE_REF:-}" ]; then
    # pull_request / pull_request_target: compare against the PR's base branch.
    DIFF_BASE_VAL="origin/${GITHUB_BASE_REF}"
  else
    DIFF_BASE_VAL="origin/main"
  fi

  if ! command -v git >/dev/null 2>&1; then
    echo "::error title=OQS Scanner::mode=diff needs git, which is not available in this image"
    exit 2
  fi
  # actions/checkout makes a depth-1 clone by default, which has neither the
  # base branch nor a merge base. Fetch the tip of the base branch: on a
  # pull_request checkout HEAD is the merge commit, whose first parent is
  # that tip, so the comparison is exactly the PR's changes.
  if ! git -C "$PATH_ARG" rev-parse --verify --quiet "${DIFF_BASE_VAL}^{commit}" >/dev/null 2>&1; then
    case "$DIFF_BASE_VAL" in
      origin/*)
        BASE_BRANCH="${DIFF_BASE_VAL#origin/}"
        echo "Base ref ${DIFF_BASE_VAL} is not in this checkout — fetching it"
        git -C "$PATH_ARG" fetch --no-tags --depth=1 origin \
          "+refs/heads/${BASE_BRANCH}:refs/remotes/origin/${BASE_BRANCH}" >/dev/null 2>&1 || true
        ;;
    esac
    if ! git -C "$PATH_ARG" rev-parse --verify --quiet "${DIFF_BASE_VAL}^{commit}" >/dev/null 2>&1; then
      echo "::error title=OQS Scanner::Base ref '${DIFF_BASE_VAL}' is not available in this checkout, so mode=diff cannot tell which files changed. Set 'fetch-depth: 0' on actions/checkout (or fetch the base branch before this step), or set the 'base' input to a ref that exists."
      exit 2
    fi
  fi
fi

# Build --no-config flag if enabled (default: true for CI security)
NO_CONFIG_FLAG=""
if [ "$NO_CONFIG" = "true" ]; then
  NO_CONFIG_FLAG="--no-config"
fi

# Build TLS flags
TLS_INSECURE_FLAG=""
if [ "$TLS_INSECURE" = "true" ]; then
  TLS_INSECURE_FLAG="--tls-insecure"
fi
TLS_STRICT_FLAG=""
if [ "$TLS_STRICT" = "true" ]; then
  TLS_STRICT_FLAG="--tls-strict"
fi

# A baseline that is not there yet (first run, expired artifact) must not
# break the build: scan without it and say so.
if [ -n "$BASELINE" ] && [ ! -f "$BASELINE" ]; then
  echo "::warning title=OQS Scanner::baseline '${BASELINE}' not found — all findings are treated as new"
  BASELINE=""
fi

# Reports are written to a scratch directory outside the workspace while the
# scan runs and copied into the workspace afterwards, so the scan never sees
# a half-written or earlier report of its own. ($RUNNER_TEMP is a host path
# that does not exist inside a container action, hence the fallbacks.)
WORK_DIR=""
for TMP_BASE in "${RUNNER_TEMP:-}" "${TMPDIR:-}" /tmp; do
  if [ -n "$TMP_BASE" ] && [ -d "$TMP_BASE" ] && [ -w "$TMP_BASE" ]; then
    WORK_DIR=$(mktemp -d "${TMP_BASE%/}/oqs-scan.XXXXXX" 2>/dev/null) && break
    WORK_DIR=""
  fi
done
if [ -z "$WORK_DIR" ]; then
  echo "::error title=OQS Scanner::cannot create a temporary directory for scan reports"
  exit 2
fi
trap 'rm -rf "$WORK_DIR"' EXIT

JSON_TMP="${WORK_DIR}/results.json"
SARIF_TMP="${WORK_DIR}/results.sarif"
PRIMARY_TMP="${WORK_DIR}/results.primary"
SARIF_PATH="${OUTPUT_DIR}.sarif"

WANT_SARIF="false"
if [ "$UPLOAD_SARIF" = "true" ] || [ "$FORMAT" = "sarif" ]; then
  WANT_SARIF="true"
fi

# One scan writes every report: the requested format, the JSON used for the
# metrics below, and SARIF for code scanning.
set -- "$SCAN_CMD" --path "$PATH_ARG" --incremental --cache-path "$CACHE_PATH"
case "$FORMAT" in
  json)  set -- "$@" --format json --output "$JSON_TMP" ;;
  sarif) set -- "$@" --format sarif --output "$SARIF_TMP" --output-format "json=${JSON_TMP}" ;;
  *)     set -- "$@" --format "$FORMAT" --output "$PRIMARY_TMP" --output-format "json=${JSON_TMP}" ;;
esac
if [ "$WANT_SARIF" = "true" ] && [ "$FORMAT" != "sarif" ]; then
  set -- "$@" --output-format "sarif=${SARIF_TMP}"
fi
[ -n "$NO_CONFIG_FLAG" ] && set -- "$@" "$NO_CONFIG_FLAG"
[ -n "$FAIL_ON" ] && set -- "$@" --fail-on "$FAIL_ON"
[ -n "$DIFF_BASE_VAL" ] && set -- "$@" --base "$DIFF_BASE_VAL"
[ -n "$COMPLIANCE" ] && set -- "$@" --compliance "$COMPLIANCE"
[ -n "$CI_MODE" ] && set -- "$@" --ci-mode "$CI_MODE"
[ -n "$DATA_LIFETIME" ] && set -- "$@" --data-lifetime-years "$DATA_LIFETIME"
[ -n "$WEBHOOK_URL" ] && set -- "$@" --webhook-url "$WEBHOOK_URL"
[ -n "$TLS_TARGETS" ] && set -- "$@" --tls-targets "$TLS_TARGETS"
[ -n "$TLS_INSECURE_FLAG" ] && set -- "$@" "$TLS_INSECURE_FLAG"
[ -n "$TLS_STRICT_FLAG" ] && set -- "$@" "$TLS_STRICT_FLAG"
[ -n "$EXCLUDE" ] && set -- "$@" --exclude "$EXCLUDE"
[ -n "$BASELINE" ] && set -- "$@" --baseline "$BASELINE"
if [ -n "$EXTRA_ARGS" ]; then
  # extra-args is split on whitespace; globbing is off so a pattern such as
  # --exclude=*.min.js reaches the scanner as written.
  set -f
  # shellcheck disable=SC2086
  set -- "$@" $EXTRA_ARGS
  set +f
fi

SCAN_EXIT=0
oqs-scanner "$@" || SCAN_EXIT=$?

# Exit-code contract: 0 = clean, 1 = policy violation (findings at/above
# --fail-on, or compliance errors in blocking mode), 2+ = scan itself failed.
# Policy violations still produce full results — continue generating outputs
# and report at the end. A hard failure aborts immediately.
if [ "$SCAN_EXIT" -eq 1 ]; then
  echo "::notice::Policy violations detected (exit 1) — results and outputs are still generated"
elif [ "$SCAN_EXIT" -ge 2 ]; then
  echo "::error::oqs-scanner scan failed (exit ${SCAN_EXIT}) — no results produced"
  exit "$SCAN_EXIT"
fi

# Publish the reports into the workspace: the only directory of a container
# action that later steps (upload-sarif, upload-artifact) can read.
publish() {
  if [ -f "$1" ]; then
    case "$2" in */*) mkdir -p "$(dirname "$2")" ;; esac
    cp "$1" "$2"
  fi
}
publish "$JSON_TMP" "${OUTPUT_DIR}.json"
publish "$SARIF_TMP" "$SARIF_PATH"
if [ "$FORMAT" = "sarif" ]; then
  publish "$SARIF_TMP" "$OUTPUT_DIR"
elif [ "$FORMAT" != "json" ]; then
  publish "$PRIMARY_TMP" "$OUTPUT_DIR"
fi
if [ "$WANT_SARIF" = "true" ] && [ ! -f "$SARIF_PATH" ]; then
  echo "::warning::SARIF generation failed — Code Scanning upload will be skipped"
fi

# Initialize metric variables with sane defaults (used by PR comment even if JSON fails)
QRS="0"; QRS_GRADE="N/A"; FINDINGS="0"; CRITICAL="0"; QVULN="0"; DEPRECATED="0"; QUANTUM_SAFE="0"; NEW_FINDINGS="0"

# Parse the metrics out of the JSON report: one value per line, in a fixed
# order, restricted to a safe character set.
if [ -f "$JSON_TMP" ]; then
  METRICS=$(python3 -c "
import sys, json, re
d = json.load(sys.stdin)
q = d.get('quantumReadinessScore') or {}
s = d.get('summary') or {}
ff = d.get('findings') or []
b = d.get('baseline')
vals = [
    q.get('score', 0),
    str(q.get('grade', 'N/A'))[:3] or 'N/A',
    s.get('totalFindings', 0),
    sum(1 for f in ff if f.get('severity') == 'critical'),
    s.get('quantumVulnerable', 0),
    s.get('deprecated', 0),
    int(s.get('quantumSafe', 0)) + int(s.get('quantumResistant', 0)),
    b.get('new', 0) if b else s.get('totalFindings', 0),
]
for v in vals:
    print(re.sub(r'[^A-Za-z0-9.+/-]', '', str(v)) or '0')
" < "$JSON_TMP" 2>/dev/null || true)
  if [ -n "$METRICS" ]; then
    QRS=$(printf '%s\n' "$METRICS" | sed -n 1p)
    QRS_GRADE=$(printf '%s\n' "$METRICS" | sed -n 2p)
    FINDINGS=$(printf '%s\n' "$METRICS" | sed -n 3p)
    CRITICAL=$(printf '%s\n' "$METRICS" | sed -n 4p)
    QVULN=$(printf '%s\n' "$METRICS" | sed -n 5p)
    DEPRECATED=$(printf '%s\n' "$METRICS" | sed -n 6p)
    QUANTUM_SAFE=$(printf '%s\n' "$METRICS" | sed -n 7p)
    NEW_FINDINGS=$(printf '%s\n' "$METRICS" | sed -n 8p)
  fi

  # Write outputs for GitHub Actions
  if [ -n "$GITHUB_OUTPUT" ]; then
    {
      echo "quantum-readiness-score=${QRS}"
      echo "finding-count=${FINDINGS}"
      echo "critical-count=${CRITICAL}"
      echo "quantum-vulnerable-count=${QVULN}"
      echo "new-finding-count=${NEW_FINDINGS}"
      echo "json-path=${OUTPUT_DIR}.json"
    } >> "$GITHUB_OUTPUT"
  fi
fi

# Write CBOM output path if cbom format was requested
if [ "$FORMAT" = "cbom" ] && [ -n "$GITHUB_OUTPUT" ]; then
  echo "cbom-path=${OUTPUT_DIR}" >> "$GITHUB_OUTPUT"
fi

# Set SARIF path in output for downstream upload-sarif action
if [ -n "$GITHUB_OUTPUT" ] && [ -f "$SARIF_PATH" ]; then
  echo "sarif-path=${SARIF_PATH}" >> "$GITHUB_OUTPUT"
fi

# Write step summary if available: the headline numbers and the findings
# most worth acting on (new ones first when a baseline was given).
if [ -n "$GITHUB_STEP_SUMMARY" ] && [ -f "$JSON_TMP" ]; then
  python3 -c "
import sys, json
d = json.load(sys.stdin)
q = d.get('quantumReadinessScore')
s = d.get('summary', {})
b = d.get('baseline')
ff = d.get('findings') or []
score = int(q.get('score', 0)) if q else 'N/A'
grade = str(q.get('grade', 'N/A'))[:3] if q else 'N/A'
total = int(s.get('totalFindings', 0))
vuln = int(s.get('quantumVulnerable', 0))
safe = int(s.get('quantumSafe', 0)) + int(s.get('quantumResistant', 0))
crit = sum(1 for f in ff if f.get('severity') == 'critical')

def cell(v):
    v = str(v).replace('|', chr(92) + '|').replace(chr(10), ' ').replace(chr(13), ' ')
    v = v.replace('<', '&lt;').replace('>', '&gt;').replace(chr(96), chr(39))
    return v[:120]

print('## OQS Scanner Results')
print('| Metric | Value |')
print('|--------|-------|')
print(f'| Quantum Readiness Score | **{score}** ({grade}) |')
print(f'| Total Findings | {total} |')
print(f'| Critical Severity | {crit} |')
print(f'| Quantum Vulnerable | {vuln} |')
print(f'| Quantum Safe/Resistant | {safe} |')
if b:
    print(f'| New (not in baseline) | {int(b.get(\"new\", 0))} |')
    print(f'| Existing (in baseline) | {int(b.get(\"unchanged\", 0))} |')

rank = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
top = [f for f in ff if f.get('severity') in rank and f.get('quantumRisk') not in ('quantum-safe', 'quantum-resistant')]
# Test, fixture, example and generated files are neither scored nor gated
# unless the scan ran with --include-tests; keep them out of the list too.
if not d.get('includeTests'):
    top = [f for f in top if not (f.get('testFile') or f.get('generatedFile'))]
if b:
    top = [f for f in top if f.get('baselineState') != 'unchanged']
top.sort(key=lambda f: rank[f.get('severity')])
limit = 10
if top:
    print()
    print('### Top new findings' if b else '### Top findings')
    print('| Severity | Algorithm | Location | Recommended target |')
    print('|----------|-----------|----------|--------------------|')
    for f in top[:limit]:
        loc = f.get('location') or {}
        where = loc.get('file', '')
        if loc.get('line'):
            where += ':' + str(loc.get('line'))
        what = (f.get('algorithm') or {}).get('name') or (f.get('dependency') or {}).get('library') or f.get('rawIdentifier') or f.get('ruleId', '')
        target = f.get('targetAlgorithm', '')
        if target and f.get('targetStandard'):
            target += ' (' + f.get('targetStandard') + ')'
        print(f'| {cell(f.get(\"severity\"))} | {cell(what)} | {cell(where)} | {cell(target or \"-\")} |')
    if len(top) > limit:
        print()
        print(f'+{len(top) - limit} more — see the SARIF or JSON report.')
" < "$JSON_TMP" >> "$GITHUB_STEP_SUMMARY" 2>/dev/null || true
fi

# Post PR comment if requested and running on a pull_request event
if [ "$PR_COMMENT" = "true" ] && [ "$GITHUB_EVENT_NAME" = "pull_request" ]; then
  # Guard: token must be present
  if [ -z "$GITHUB_TOKEN" ]; then
    echo "::warning::pr-comment requires GITHUB_TOKEN with pull-requests: write permission"
  else
    PR_NUMBER=$(jq -r '.pull_request.number' "$GITHUB_EVENT_PATH" 2>/dev/null || echo "")
    IS_FORK=$(jq -r '.pull_request.head.repo.fork // false' "$GITHUB_EVENT_PATH" 2>/dev/null || echo "false")

    # Fork PRs have read-only GITHUB_TOKEN — comment will fail
    if [ "$IS_FORK" = "true" ]; then
      echo "::warning::PR comments not supported for fork PRs (GITHUB_TOKEN is read-only)"
    elif [ -n "$PR_NUMBER" ] && [ "$PR_NUMBER" != "null" ]; then
      # Extract the version token ("oqs-scanner v2.1.0" -> "v2.1.0"), then
      # sanitize to alphanumeric, dots, hyphens only. tr alone would glue the
      # banner into "oqs-scannerv2.1.0" because it deletes the space.
      VERSION=$(oqs-scanner version 2>/dev/null | head -1 | awk '{print $2}' | tr -cd '[:alnum:].-' || echo "unknown")
      [ -n "$VERSION" ] || VERSION="unknown"

      COMMENT_BODY="<!-- oqs-scanner-comment -->
## OQS Scanner Results

**Quantum Readiness Score:** ${QRS}/100 (Grade: ${QRS_GRADE})

| Metric | Count |
|--------|-------|
| Total Findings | ${FINDINGS} |
| Critical Severity | ${CRITICAL} |
| Quantum Vulnerable | ${QVULN} |
| Deprecated | ${DEPRECATED} |
| Quantum Safe/Resistant | ${QUANTUM_SAFE} |

<details>
<summary>What do these results mean?</summary>

- **Quantum Vulnerable**: Algorithms broken by quantum computers (RSA, ECDSA, ECDH, DH). Migrate to ML-KEM/ML-DSA.
- **Deprecated**: Classically broken algorithms (MD5, DES, RC4). Replace immediately.
- **Quantum Safe/Resistant**: Algorithms that resist quantum attacks (AES-256, SHA-256, ML-KEM).

</details>

---
*Scanned by [OQS Scanner](https://github.com/jimbo111/open-quantum-secure) v${VERSION}*"

      # Check for existing OQS comment (use hidden marker, per_page=100 for pagination)
      EXISTING_COMMENT_ID=$(curl -sf \
          -H "Authorization: token ${GITHUB_TOKEN}" \
          -H "Accept: application/vnd.github.v3+json" \
          "https://api.github.com/repos/${GITHUB_REPOSITORY}/issues/${PR_NUMBER}/comments?per_page=100&direction=desc" \
          | jq -r '.[] | select(.body | contains("oqs-scanner-comment")) | .id' 2>/dev/null | head -1 || echo "")

      COMMENT_JSON=$(jq -n --arg body "$COMMENT_BODY" '{body: $body}')

      if [ -n "$EXISTING_COMMENT_ID" ] && [ "$EXISTING_COMMENT_ID" != "null" ]; then
        # Update existing comment
        curl -sf -X PATCH \
            -H "Authorization: token ${GITHUB_TOKEN}" \
            -H "Accept: application/vnd.github.v3+json" \
            "https://api.github.com/repos/${GITHUB_REPOSITORY}/issues/comments/${EXISTING_COMMENT_ID}" \
            -d "$COMMENT_JSON" > /dev/null 2>&1 \
          && echo "Updated OQS Scanner comment on PR #${PR_NUMBER}" \
          || echo "::warning::Failed to update PR comment"
      else
        # Create new comment
        curl -sf -X POST \
            -H "Authorization: token ${GITHUB_TOKEN}" \
            -H "Accept: application/vnd.github.v3+json" \
            "https://api.github.com/repos/${GITHUB_REPOSITORY}/issues/${PR_NUMBER}/comments" \
            -d "$COMMENT_JSON" > /dev/null 2>&1 \
          && echo "Posted OQS Scanner results to PR #${PR_NUMBER}" \
          || echo "::warning::Failed to post PR comment"
      fi
    fi
  fi
fi

exit "$SCAN_EXIT"
