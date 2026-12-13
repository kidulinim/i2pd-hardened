#!/bin/bash
# i2pd-hardened: record this workflow run on the ci-evidence branch.
#
# Runs as the last job of .github/workflows/hardened.yml (needs: every other
# job, if: always()). It downloads the full GitHub log of every finished job
# of this run attempt, checks the markers of .hardened/evidence-markers
# against them and commits, to the ci-evidence branch (never to hardened):
#   runs/<sha>/<run id>-<attempt>/result.txt   jobs, steps, markers, overall
#   runs/<sha>/<run id>-<attempt>/<job>.log    the job's log as GitHub shows it
#   STATUS.md                                   index, newest first
# so every run can be read with "git fetch <repo> ci-evidence", no login.
#
# overall: success  every job that ran succeeded and every marker is there
#          failure  a job failed or was cancelled
#          invalid  the jobs succeeded but a marker is missing
#
# .hardened/evidence-markers, one per line, "#" comments:
#   <job name>|<always|tag>|<text that the job's own output must contain>
# A marker is checked when its job ran (not skipped); "tag" only on tag runs.
# Lines of the step scripts themselves (GitHub prints them in the log) are
# not searched, so "echo OK" in a script does not count as its output.
#
# Markers must not contain the value of any secret of the repository: GitHub
# replaces it with *** in every log (and in step names).
#
# Env (set by Actions): GH_TOKEN, GITHUB_REPOSITORY, GITHUB_RUN_ID,
# GITHUB_RUN_ATTEMPT, GITHUB_SHA, GITHUB_REF_NAME, GITHUB_REF_TYPE,
# GITHUB_EVENT_NAME, GITHUB_WORKFLOW, GITHUB_SERVER_URL, GITHUB_API_URL.
# EVIDENCE_REMOTE overrides the push URL (local tests).
set -euo pipefail

repo=$GITHUB_REPOSITORY
run=$GITHUB_RUN_ID
attempt=${GITHUB_RUN_ATTEMPT:-1}
sha=$GITHUB_SHA
server=${GITHUB_SERVER_URL:-https://github.com}
api=${GITHUB_API_URL:-https://api.github.com}
run_url="$server/$repo/actions/runs/$run"
markers_file="$PWD/.hardened/evidence-markers"
dest="runs/$sha/$run-$attempt"
date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
out="$work/$dest"
mkdir -p "$out"

# GitHub's REST API through curl, not gh: gh 2.8x refuses to output a response
# with terminal escape sequences, and job logs have them (colours of apt, Gradle).
# curl does not send the Authorization header on to the log's storage host.
ghapi() {  # <path> <output file>
  curl -sSfL --retry 3 --retry-delay 5 \
    -H "Authorization: Bearer $GH_TOKEN" \
    -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: 2022-11-28" \
    -o "$2" "$api/$1" < /dev/null
}

ghapi "repos/$repo/actions/runs/$run/attempts/$attempt/jobs?per_page=100" "$work/jobs.raw"
jq '.jobs' "$work/jobs.raw" > "$work/jobs.json"

# the finished jobs; this job is still in progress and is left out
jq -c '.[] | select(.status == "completed")' "$work/jobs.json" > "$work/finished.jsonl"

overall=success
jobs_txt="$work/jobs.txt"
markers_txt="$work/markers.txt"
: > "$jobs_txt"
: > "$markers_txt"

while read -r job; do
  id=$(jq -r '.id' <<< "$job")
  name=$(jq -r '.name' <<< "$job")
  concl=$(jq -r '.conclusion' <<< "$job")
  file=$(printf '%s' "$name" | tr -c 'A-Za-z0-9._-' '_').log

  {
    echo "  $name: $concl"
    jq -r '.steps[]? | "    \(.number). \(.name): \(.conclusion)"' <<< "$job"
  } >> "$jobs_txt"

  case "$concl" in
    success) ;;
    skipped) continue ;;
    *) overall=failure ;;
  esac

  # the log appears a few seconds after the job finished
  got=0
  for try in 1 2 3 4 5 6; do
    if ghapi "repos/$repo/actions/jobs/$id/logs" "$out/$file" 2> "$work/err" && [ -s "$out/$file" ]; then
      got=1
      break
    fi
    sleep 10
  done
  if [ "$got" != 1 ]; then
    echo "  $name: log not available ($(tr '\n' ' ' < "$work/err"))" >> "$markers_txt"
    overall=invalid
    continue
  fi

  # the job's own output: no timestamps, no "Run" groups (the step scripts),
  # no terminal escape sequences (the stored log keeps them)
  awk '/##\[group\]Run /{skip=1} skip && /##\[endgroup\]/{skip=0; next} !skip' "$out/$file" \
    | sed -E 's/^\xEF\xBB\xBF//; s/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z ?//; s/\x1B\[[0-9;?]*[ -\/]*[@-~]//g' \
    > "$work/output.txt"

  [ -f "$markers_file" ] || continue
  while IFS='|' read -r mjob when marker; do
    case "$mjob" in ''|'#'*) continue ;; esac
    [ "$mjob" = "$name" ] || continue
    if [ "$when" = tag ] && [ "${GITHUB_REF_TYPE:-}" != tag ]; then
      continue
    fi
    if grep -qF -- "$marker" "$work/output.txt"; then
      echo "  ok      $name: $marker" >> "$markers_txt"
    else
      echo "  MISSING $name: $marker" >> "$markers_txt"
      [ "$overall" = success ] && overall=invalid
    fi
  done < "$markers_file"
done < "$work/finished.jsonl"

# a marker that applies to this run, of a job that did not run (skipped, or
# not in the run at all; e.g. no release on a tag), is missing too
if [ -f "$markers_file" ]; then
  while IFS='|' read -r mjob when marker; do
    case "$mjob" in ''|'#'*) continue ;; esac
    if [ "$when" = tag ] && [ "${GITHUB_REF_TYPE:-}" != tag ]; then
      continue
    fi
    if ! jq -e --arg n "$mjob" 'any(.[]; .name == $n and .status == "completed" and .conclusion != "skipped")' \
        "$work/jobs.json" > /dev/null; then
      echo "  MISSING $mjob: the job did not run ($marker)" >> "$markers_txt"
      [ "$overall" = success ] && overall=invalid
    fi
  done < "$markers_file"
fi

{
  echo "workflow: ${GITHUB_WORKFLOW:-}"
  echo "run: $run_url (attempt $attempt)"
  echo "event: ${GITHUB_EVENT_NAME:-} ${GITHUB_REF_TYPE:-} ${GITHUB_REF_NAME:-}"
  echo "commit: $sha"
  echo "recorded_utc: $date_utc"
  echo "jobs:"
  cat "$jobs_txt"
  echo "markers:"
  cat "$markers_txt"
  echo "overall: $overall"
} > "$out/result.txt"
cat "$out/result.txt"

row="| $date_utc | ${sha:0:8} | ${GITHUB_REF_NAME:-} | ${GITHUB_EVENT_NAME:-} | $overall | [$run-$attempt]($run_url) | [$dest]($dest/result.txt) |"
remote=${EVIDENCE_REMOTE:-"https://x-access-token:$GH_TOKEN@github.com/$repo.git"}

# runs in a subshell under "if", where set -e does not apply: every step checked
publish() {
  rm -rf "$work/pub"
  git init -q "$work/pub" || return 1
  cd "$work/pub" || return 1
  git config user.name "i2pd-hardened CI"
  git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
  if git fetch -q "$remote" ci-evidence 2> /dev/null; then
    git checkout -q -b ci-evidence FETCH_HEAD
  else
    git checkout -q --orphan ci-evidence
  fi
  mkdir -p "$dest" || return 1
  cp -r "$out/." "$dest/" || return 1
  {
    echo "# CI evidence: $repo"
    echo
    echo "Written by the workflow's \`CI evidence\` job after every run. Each run's"
    echo "logs and result: \`runs/<commit>/<run id>-<attempt>/\`. Newest first, last 100 runs."
    echo
    echo "| recorded (UTC) | commit | ref | event | overall | run | evidence |"
    echo "|---|---|---|---|---|---|---|"
    echo "$row"
    if [ -f STATUS.md ]; then
      grep '^| 20' STATUS.md | head -99 || true
    fi
  } > "$work/STATUS.md"
  mv "$work/STATUS.md" STATUS.md || return 1
  git add -A || return 1
  git commit -q -m "evidence: ${sha:0:8} ${GITHUB_REF_NAME:-} run $run-$attempt $overall" || return 1
  git push -q "$remote" HEAD:ci-evidence
}

for try in 1 2 3 4 5; do
  if ( publish ); then
    echo "recorded on ci-evidence: $dest (overall: $overall)"
    # a green run means a valid record
    [ "$overall" = success ] || exit 1
    exit 0
  fi
  echo "push to ci-evidence failed (try $try), retrying" >&2
  sleep $((try * 5))
done
echo "could not record the run on ci-evidence" >&2
exit 1
