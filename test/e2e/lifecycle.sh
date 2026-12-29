#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Probe Job lifecycle on a live cluster with deploy/install.yaml installed:
# Ctrl-C, a second Ctrl-C, a killed CLI and cleanup, a digest rotation and a
# deleted digest ConfigMap while Jobs run, and RBAC as a least-privileged user.
#
# usage: lifecycle.sh <kubectl-deadlines binary> <probe image by digest> <other allowed digest> <namespace> \
#          <kubeconfig of a user bound to deploy/rbac.yaml>
# The ConfigMap is restored to {current: <image digest>} at the end.
set -euo pipefail

readonly BIN="$1" IMAGE="$2" OTHER="$3" NS="$4" USER_KUBECONFIG="$5"
readonly TOOL_NS=kubectl-deadlines
readonly DIGEST="${IMAGE#*@}"
WORK="$(mktemp -d)"
readonly WORK
trap 'restore_cm; rm -rf "${WORK}"' EXIT

fails=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; fails=$((fails + 1)); }

restore_cm() {
  kubectl -n "${TOOL_NS}" create configmap kubectl-deadlines-digests --from-literal=current="${DIGEST}" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
}

# start <name> <duration> [kubeconfig]: runs observe in the background; sets PID and SESSION.
start() {
  local name="$1" dur="$2" kc="${3:-${KUBECONFIG:-${HOME}/.kube/config}}"
  KUBECONFIG="${kc}" "${BIN}" observe -n "${NS}" --for "${dur}" --yes --image "${IMAGE}" -o json \
    --session-file "${WORK}/${name}.kd" >"${WORK}/${name}.json" 2>"${WORK}/${name}.err" &
  PID=$!
  SESSION=""
  for _ in $(seq 60); do
    SESSION="$(sed -n 's/^Plan for session \([0-9a-f]*\):$/\1/p' "${WORK}/${name}.err")"
    [[ -n "${SESSION}" ]] && break
    sleep 1
  done
  if [[ -z "${SESSION}" ]]; then
    fail "${name}: no session started: $(tail -3 "${WORK}/${name}.err")"
    return 1
  fi
}

# running: waits until every probe pod of SESSION runs.
running() {
  for _ in $(seq 90); do
    local phases
    phases="$(kubectl -n "${TOOL_NS}" get pods -l "kubectl-deadlines.io/session=${SESSION}" \
      -o jsonpath='{range .items[*]}{.status.phase}{"\n"}{end}')"
    if [[ -n "${phases}" ]] && ! grep -qv Running <<<"${phases}"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

# gone: the session's Jobs and pods are deleted, none left in Terminating, within 60 s.
gone() {
  for _ in $(seq 60); do
    local left
    left="$(kubectl -n "${TOOL_NS}" get jobs,pods -l "kubectl-deadlines.io/session=${SESSION}" -o name)"
    [[ -z "${left}" ]] && return 0
    sleep 1
  done
  kubectl -n "${TOOL_NS}" get pods -l "kubectl-deadlines.io/session=${SESSION}" \
    -o custom-columns=NAME:.metadata.name,DELETING:.metadata.deletionTimestamp,FINALIZERS:.metadata.finalizers
  return 1
}

reported() { grep -q '"session"' "${WORK}/$1.json"; }

# 1. Ctrl-C: Jobs deleted, final summaries read, report printed, nothing left in Terminating.
start ctrlc 5m
running || fail "ctrl-c: probes not running"
kill -INT "${PID}"
rc=0
wait "${PID}" || rc=$?
if [[ ${rc} -eq 0 ]] && reported ctrlc; then pass "ctrl-c: exit 0 and report"; else fail "ctrl-c: exit ${rc}"; fi
if gone; then pass "ctrl-c: Jobs and pods gone, none Terminating"; else fail "ctrl-c: leftovers"; fi
if grep -q 'no final summary' "${WORK}/ctrlc.json"; then fail "ctrl-c: a node lacks its final summary"; else pass "ctrl-c: final summaries"; fi

# 2. A second Ctrl-C stops waiting at once, and still reports.
start twice 5m
running || fail "twice: probes not running"
kill -INT "${PID}"
sleep 0.3
kill -INT "${PID}"
t0=${SECONDS}
rc=0
wait "${PID}" || rc=$?
if [[ ${rc} -eq 0 ]] && reported twice && ((SECONDS - t0 < 15)); then
  pass "second ctrl-c: exit 0 within $((SECONDS - t0)) s, report printed"
else
  fail "second ctrl-c: exit ${rc} after $((SECONDS - t0)) s"
fi
if gone; then pass "second ctrl-c: nothing left"; else fail "second ctrl-c: leftovers"; fi

# 3. A killed CLI leaves its Jobs; cleanup --session removes them.
start killed 5m
running || fail "killed: probes not running"
kill -KILL "${PID}"
wait "${PID}" 2>/dev/null || true
n="$(kubectl -n "${TOOL_NS}" get jobs -l "kubectl-deadlines.io/session=${SESSION}" -o name | wc -l)"
if [[ ${n} -gt 0 ]]; then pass "killed: ${n} Jobs left behind"; else fail "killed: no Jobs left to clean up"; fi
if "${BIN}" cleanup --session "${SESSION}" --dry-run | grep -q "${SESSION}"; then
  pass "cleanup --dry-run lists them"
else
  fail "cleanup --dry-run"
fi
"${BIN}" cleanup --session "${SESSION}" >/dev/null
if gone; then pass "cleanup --session: nothing left, none Terminating"; else fail "cleanup --session: leftovers"; fi

# 4. Rotating the digests while Jobs run does not touch them.
start rotate 1m
running || fail "rotate: probes not running"
kubectl -n "${TOOL_NS}" create configmap kubectl-deadlines-digests --from-literal=next="${OTHER}" \
  --dry-run=client -o yaml | kubectl replace -f - >/dev/null
rc=0
wait "${PID}" || rc=$?
if [[ ${rc} -eq 0 ]] && reported rotate && ! grep -q 'no final summary' "${WORK}/rotate.json"; then
  pass "rotation mid-run: Jobs ran to the end with final summaries"
else
  fail "rotation mid-run: exit ${rc}"
fi
# The CLI exits on the probes' final lines; the Job controller marks the Jobs a moment later.
for _ in $(seq 60); do
  st="$(kubectl -n "${TOOL_NS}" get jobs -l "kubectl-deadlines.io/session=${SESSION}" \
    -o jsonpath='{range .items[*]}{.status.conditions[?(@.status=="True")].type}{" "}{end}')"
  jobs="$(kubectl -n "${TOOL_NS}" get jobs -l "kubectl-deadlines.io/session=${SESSION}" -o name | wc -l)"
  [[ "$(grep -o Complete <<<"${st}" | wc -l)" -ge "${jobs}" || "${st}" == *Failed* ]] && break
  sleep 1
done
if [[ "${st}" == *Complete* && "${st}" != *Failed* ]]; then pass "rotation mid-run: Jobs Complete (${st})"; else fail "rotation: ${st}"; fi
ttl="$(kubectl -n "${TOOL_NS}" get jobs -l "kubectl-deadlines.io/session=${SESSION}" -o jsonpath='{.items[0].spec.ttlSecondsAfterFinished}')"
if [[ "${ttl}" == 3600 ]]; then pass "finished Jobs carry ttlSecondsAfterFinished 3600"; else fail "ttl ${ttl}"; fi
if "${BIN}" observe -n "${NS}" --for 1m --yes --image "${IMAGE}" >/dev/null 2>"${WORK}/rotated.err"; then
  fail "rotated-out digest still admitted"
elif grep -q 'dry-run create of the probe pod was refused' "${WORK}/rotated.err"; then
  pass "rotated-out digest: preflight refuses before creating anything"
else
  fail "rotated-out digest: $(tail -2 "${WORK}/rotated.err")"
fi
restore_cm

# 5. Deleting the ConfigMap mid-run: the Jobs keep running, Ctrl-C leaves nothing behind, new creates are denied.
start nocm 5m
running || fail "nocm: probes not running"
kubectl -n "${TOOL_NS}" delete configmap kubectl-deadlines-digests >/dev/null
sleep 5
kill -INT "${PID}"
rc=0
wait "${PID}" || rc=$?
if [[ ${rc} -eq 0 ]] && reported nocm; then pass "configmap deleted mid-run: report"; else fail "nocm: exit ${rc}"; fi
if gone; then pass "configmap deleted: Ctrl-C leaves nothing in Terminating"; else fail "nocm: leftovers"; fi
if "${BIN}" observe -n "${NS}" --for 1m --yes --image "${IMAGE}" >/dev/null 2>"${WORK}/nocm2.err"; then
  fail "no configmap: create admitted"
elif grep -q 'refused' "${WORK}/nocm2.err"; then
  pass "no configmap: preflight refuses"
else
  fail "no configmap: $(tail -2 "${WORK}/nocm2.err")"
fi
restore_cm

# 6. RBAC: the least-privileged user can run a session; without the tool-namespace Role it cannot.
start rbac 1m "${USER_KUBECONFIG}"
rc=0
wait "${PID}" || rc=$?
if [[ ${rc} -eq 0 ]] && reported rbac && ! grep -q 'no final summary' "${WORK}/rbac.json"; then
  pass "rbac.yaml user: full session"
else
  fail "rbac.yaml user: exit ${rc}: $(tail -3 "${WORK}/rbac.err")"
fi
kubectl -n "${TOOL_NS}" delete rolebinding kd-user >/dev/null
if KUBECONFIG="${USER_KUBECONFIG}" "${BIN}" observe -n "${NS}" --for 1m --yes --image "${IMAGE}" \
  >/dev/null 2>"${WORK}/norb.err"; then
  fail "without the tool Role: session ran"
elif grep -q 'missing permission: create jobs in kubectl-deadlines' "${WORK}/norb.err"; then
  pass "without the tool Role: preflight names the missing permissions"
else
  fail "without the tool Role: $(tail -2 "${WORK}/norb.err")"
fi
kubectl -n "${TOOL_NS}" create rolebinding kd-user --role kubectl-deadlines-user --serviceaccount default:kd-user >/dev/null

echo
if ((fails > 0)); then
  echo "${fails} lifecycle checks failed"
  exit 1
fi
echo "all lifecycle checks passed"
