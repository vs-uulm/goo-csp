#!/usr/bin/env bash

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=batch/common.sh
source "${SCRIPT_DIR}/common.sh"

parse_common_flags "$@"

prefix="${REPORT_PREFIX:-csp}"
kind="${REPORT_KIND:-fms}"
seq_base="${REPORT_SEQ_BASE:-205}"
total_runs=${#input[@]}

init_output_dir "${prefix}" "csp*-${kind}-*" "${seq_base}" "${kind}"

extras=()
if [ "${ITERATE_MIN_SUPPORT:-0}" = "1" ]; then
  extras+=( "Iterate Min Support: yes (0.3..0.9)" )
elif [ -n "${MIN_SUPPORT:-}" ]; then
  extras+=( "Min Support        : ${MIN_SUPPORT}" )
fi
[ "${BY_GOO:-0}" = "1" ] && extras+=( "Miner              : Algorithm 1 (--by-goo)" )
[ "${ADDITIONAL_FIELDS:-0}" = "1" ] && extras+=( "Additional Fields  : enabled (2nd CSP + Algorithm 4)" )
[ -n "${GAP_VAR_THRESHOLD:-}" ] && extras+=( "GAP Var Threshold  : ${GAP_VAR_THRESHOLD}" )
[ -n "${DF_MAX_LEN_THRESHOLD:-}" ] && extras+=( "DF Max-Len Thresh  : ${DF_MAX_LEN_THRESHOLD}" )
print_banner "${extras[@]}"

build_eval_cmd() {
  local layer="$1"
  local out_dir="$2"
  local fn="$3"

  cmd=( uv run scripts/csp_eval.py )
  if [ "${ITERATE_MIN_SUPPORT:-0}" = "1" ]; then
    cmd+=( -s )
  elif [ -n "${MIN_SUPPORT:-}" ]; then
    cmd+=( --min-support "${MIN_SUPPORT}" )
  fi
  [ "${BY_GOO:-0}" = "1" ] && cmd+=( --by-goo )
  [ "${ADDITIONAL_FIELDS:-0}" = "1" ] && cmd+=( --additional-fields )
  [ -n "${GAP_VAR_THRESHOLD:-}" ] && cmd+=( --gap-var-threshold "${GAP_VAR_THRESHOLD}" )
  [ -n "${DF_MAX_LEN_THRESHOLD:-}" ] && cmd+=( --df-max-len-threshold "${DF_MAX_LEN_THRESHOLD}" )
  [ -n "${layer}" ] && cmd+=( ${layer} )
  cmd+=( -o "${out_dir}" "${fn}" )
}

if [ "${DRY_RUN}" -eq 1 ]; then
  echo ""
  echo "Planned Execution Matrix:"
  idx=1
  for fn in "${input[@]}"; do
    layer=$(get_trace_layer "${fn}")

    bn=$(basename -- "${fn}")
    strippedname="${bn%.*}"
    trace_out="${report}/${strippedname}"
    log_file="${report}/${strippedname}.log"

    build_eval_cmd "${layer}" "${trace_out}" "${fn}"

    printf "[%3d/%-3d] layer=%-4s trace=%s\n" \
      "${idx}" "${total_runs}" "${layer:--}" "${fn}"
    printf "         cmd: %s >> %s 2>&1\n" \
      "${cmd[*]}" "${log_file}"
    ((idx++))
  done
  echo ""
  echo "Dry run complete. 0 commands executed."
  exit 0
fi

setup_traps

for fn in "${input[@]}"; do
  layer=$(get_trace_layer "${fn}")

  bn=$(basename -- "${fn}")
  strippedname="${bn%.*}"
  trace_out="${report}/${strippedname}"
  log_file="${report}/${strippedname}.log"

  build_eval_cmd "${layer}" "${trace_out}" "${fn}"

  header="=== CSP FMS Evaluation Run ===
Trace:       ${fn}
Layer:       ${layer:-default (top)}"
  if [ "${ITERATE_MIN_SUPPORT:-0}" = "1" ]; then
    header="${header}
MinSupport:  iterate (0.3..0.9)"
  elif [ -n "${MIN_SUPPORT:-}" ]; then
    header="${header}
MinSupport:  ${MIN_SUPPORT}"
  fi
  [ "${BY_GOO:-0}" = "1" ] && header="${header}
ByGoo:       enabled"
  [ "${ADDITIONAL_FIELDS:-0}" = "1" ] && header="${header}
AddFields:   enabled"
  [ -n "${GAP_VAR_THRESHOLD:-}" ] && header="${header}
GapVarThr:   ${GAP_VAR_THRESHOLD}"
  [ -n "${DF_MAX_LEN_THRESHOLD:-}" ] && header="${header}
DfMaxLenThr: ${DF_MAX_LEN_THRESHOLD}"

  execute_step "${log_file}" "${fn} [log: ${log_file}]" "${header}" "${cmd[@]}"
done

wait_remaining_steps
report_failures

finish_report "nemesys-fms"
