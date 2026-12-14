# Execution, cleanup, and qualification response runner extracted from
# lib/testing/qualification-ability.nix.
# Embedded via builtins.readFile after AOS_QUALIFICATION_* environment exports.

umask 077
mkdir -p "$HOME" "$TMPDIR"
rm -f scenario-report.json qualification-response.json qualification-response.log
cleanup_failed_response() {
  status=$?
  if [ "$status" -ne 0 ]; then
    rm -f scenario-report.json qualification-response.json
  fi
}
trap cleanup_failed_response EXIT

# The coordinator retains the same request as request.json. Draining its
# bounded stdin writer prevents a large request from blocking execution.
cat >/dev/null

if ! "$AOS_QUALIFICATION_PYTHON" \
    "$AOS_QUALIFICATION_SCENARIO_SCRIPT" \
    > scenario-execution.log 2>&1; then
  tail -c 65536 scenario-execution.log >&2
  exit 1
fi

if "$AOS_QUALIFICATION_EVALUATOR" release qualification respond \
  --request request.json \
  --scenarios scenario-registry.json \
  --report scenario-report.json \
  --identity "$AOS_QUALIFICATION_IDENTITY" \
  > qualification-response.json \
  2> qualification-response.log; then
  cat qualification-response.json
else
  status=$?
  rm -f scenario-report.json qualification-response.json
  tail -c 65536 qualification-response.log >&2
  exit "$status"
fi
