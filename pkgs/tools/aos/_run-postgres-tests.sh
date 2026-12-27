# Ephemeral hermetic PostgreSQL 18 harness for Hub Rust integration tests.
# Invoked via ${bash}/bin/bash from pkgs/tools/aos/_postgres-tests.nix.
set -eu

: "${AOS_POSTGRESQL_BIN:?}" "${NIX_BUILD_TOP:?}"

# Bound libtest's default thread count on high-core-count builders so each
# cargo test binary stays well within the ephemeral PostgreSQL connection cap.
if [ -z "${RUST_TEST_THREADS:-}" ]; then
  pg_test_threads="${NIX_BUILD_CORES:-8}"
  if [ "$pg_test_threads" -gt 8 ]; then
    pg_test_threads=8
  fi
  export RUST_TEST_THREADS="$pg_test_threads"
fi

pg_dir="$NIX_BUILD_TOP/aos-test-postgres"
pg_data="$pg_dir/data"
pg_socket="$pg_dir/socket"
pg_log="$pg_dir/postgres.log"
mkdir -p "$pg_data" "$pg_socket"
chmod 0700 "$pg_data"

"${AOS_POSTGRESQL_BIN}/initdb" \
  --no-locale \
  --encoding=UTF8 \
  --auth=trust \
  --username=postgres \
  --pgdata="$pg_data"

"${AOS_POSTGRESQL_BIN}/postgres" \
  -D "$pg_data" \
  -h "" \
  -k "$pg_socket" \
  -c max_connections=128 \
  -c fsync=off \
  -c synchronous_commit=off \
  -c full_page_writes=off \
  > "$pg_log" 2>&1 &
pg_pid=$!

cleanup_postgres() {
  if kill -0 "$pg_pid" 2>/dev/null; then
    kill -TERM "$pg_pid" 2>/dev/null || true
    wait "$pg_pid" || true
  fi
}
trap cleanup_postgres EXIT HUP INT TERM

pg_attempt=0
while ! "${AOS_POSTGRESQL_BIN}/pg_isready" -h "$pg_socket" -U postgres >/dev/null 2>&1; do
  if ! kill -0 "$pg_pid" 2>/dev/null; then
    cat "$pg_log" >&2
    exit 1
  fi
  pg_attempt=$((pg_attempt + 1))
  if [ "$pg_attempt" -ge 100 ]; then
    echo "timed out waiting for the hermetic PostgreSQL server" >&2
    cat "$pg_log" >&2
    exit 1
  fi
  sleep 0.1
done

pg_socket_encoded=$(printf '%s' "$pg_socket" | sed 's|/|%2F|g')
export AOS_TEST_POSTGRES_SOCKET="$pg_socket"
export AOS_HUB_RESET_PG_ADMIN_URL="postgresql://postgres@${pg_socket_encoded}/postgres"

run_pg_test() {
  db_name=$1
  url_var=$2
  shift 2

  if [ "$db_name" != "-" ]; then
    "${AOS_POSTGRESQL_BIN}/createdb" -h "$pg_socket" -U postgres "$db_name"
    db_url="postgresql://postgres@${pg_socket_encoded}/${db_name}"
    export "$url_var=$db_url"
  fi

  output_file="$pg_dir/test-output.log"
  if ! "$@" > "$output_file" 2>&1; then
    cat "$output_file" >&2
    exit 1
  fi
  cat "$output_file"
  if grep -Eq 'SKIPPED|was not run|0 passed' "$output_file"; then
    echo "PostgreSQL test was skipped or ran zero cases: $*" >&2
    exit 1
  fi

  if [ "$db_name" != "-" ]; then
    unset "$url_var"
  fi
}

# Live SQL dialect parity contract on PostgreSQL.
run_pg_test hub_dialect AOS_HUB_TEST_PG_URL \
  cargo test --frozen --offline -p aos-hub-native --features postgres --test dialect \
    postgres_contract -- --exact --nocapture

# Native direct-upload recovery test on PostgreSQL.
run_pg_test hub_native_recovery AOS_HUB_DIRECT_RECOVERY_TEST_PG_URL \
  cargo test --frozen --offline -p aos-hub-native --features postgres --lib \
    cold_expired_native_postgres_blocks_past_deadline_without_ack_and_replays_exact_original \
    -- --nocapture

# Service-layer PostgreSQL concurrency and hybrid manifest completion tests.
run_pg_test hub_service_probe AOS_HUB_BOOTSTRAP_TEST_PG_URL \
  cargo test --frozen --offline -p aos-hub-service --features postgres --lib \
    postgres_original_probe_claim_and_all_current_target_fences_roll_back \
    -- --nocapture
run_pg_test hub_service_hybrid_completion AOS_HUB_TEST_PG_URL \
  cargo test --frozen --offline -p aos-hub-service --features postgres --lib \
    guarded_managed_completion_postgres_exact_graph_and_replay \
    -- --ignored --nocapture
run_pg_test hub_service_hybrid_cutoff AOS_HUB_TEST_PG_URL \
  cargo test --frozen --offline -p aos-hub-service --features postgres --lib \
    original_cutoff_postgres_never_renews_during_actual_claim \
    -- --ignored --nocapture

# Database-layer PostgreSQL query, lock, pool, migration, and concurrency tests.
run_pg_test hub_db_cred_reg AOS_HUB_TEST_PG_URL \
  cargo test --frozen --offline -p aos-hub-db --features postgres --lib \
    postgres_registration_original_binding_and_head_fences_rollback \
    -- --nocapture
run_pg_test hub_db_binding_id AOS_HUB_TEST_PG_URL \
  cargo test --frozen --offline -p aos-hub-db --features postgres --lib \
    postgres_binding_identity_claimed_history_and_retirement \
    -- --nocapture
run_pg_test hub_db_canonical_images AOS_HUB_TEST_PG_URL \
  cargo test --frozen --offline -p aos-hub-db --features postgres --lib \
    postgres_canonical_release_images_deduplicate_shared_metadata_roots_and_presence \
    -- --nocapture
run_pg_test hub_db_index_build_lease AOS_HUB_TEST_PG_URL \
  cargo test --frozen --offline -p aos-hub-db --features postgres --lib \
    postgres_registry_index_build_lease_renewal_fences_expiry_and_ownership \
    -- --nocapture
run_pg_test hub_db_auth_policy AOS_HUB_AUTHENTICATION_POLICY_TEST_PG_URL \
  cargo test --frozen --offline -p aos-hub-db --features postgres --lib \
    postgres_instance_owner_recovery_authority \
    -- --nocapture
run_pg_test hub_db_direct_oci AOS_HUB_DIRECT_OCI_TEST_PG_URL \
  cargo test --frozen --offline -p aos-hub-db --features postgres --lib \
    postgres_direct_completion_deduplication_and_abort_accounting \
    -- --nocapture
run_pg_test hub_db_membership AOS_HUB_MEMBERSHIP_TEST_PG_URL \
  cargo test --frozen --offline -p aos-hub-db --features postgres --lib \
    postgres_reviewed_service_account_membership_lifecycle \
    -- --nocapture
run_pg_test hub_db_direct_inline AOS_HUB_DIRECT_INLINE_TEST_PG_URL \
  cargo test --frozen --offline -p aos-hub-db --features postgres --lib \
    direct_inline_pointers_share_one_barrier_on_postgres \
    -- --nocapture
run_pg_test hub_db_direct_progress AOS_HUB_DIRECT_PROGRESS_TEST_PG_URL \
  cargo test --frozen --offline -p aos-hub-db --features postgres --lib \
    direct_publication_postgres_progress_shares_authority_and_rechecks_after_writers \
    -- --nocapture
run_pg_test hub_db_direct_pointer AOS_HUB_DIRECT_POINTER_TEST_PG_URL \
  cargo test --frozen --offline -p aos-hub-db --features postgres --lib \
    direct_pointer_groups_share_one_barrier_on_postgres \
    -- --nocapture
run_pg_test hub_db_direct_accounting AOS_HUB_DIRECT_ACCOUNTING_TEST_PG_URL \
  cargo test --frozen --offline -p aos-hub-db --features postgres --lib \
    direct_publication_postgres_quota_rollback_and_mirror_reimport_preserve_one_logical_charge \
    -- --nocapture
run_pg_test hub_db_direct_auth_conc AOS_HUB_DIRECT_TEST_PG_URL \
  cargo test --frozen --offline -p aos-hub-db --features postgres --lib \
    direct_authority_postgres_concurrent_revoke_rotation_dependency_and_rollback \
    -- --nocapture
run_pg_test hub_db_direct_target_races AOS_HUB_DIRECT_TEST_PG_URL \
  cargo test --frozen --offline -p aos-hub-db --features postgres --lib \
    direct_target_postgres_atomic_authorization_races \
    -- --nocapture
run_pg_test hub_db_oci_parallel AOS_HUB_OCI_UPLOAD_TEST_PG_URL \
  cargo test --frozen --offline -p aos-hub-db --features postgres --lib \
    parallel_managed_chunks_follow_authorized_upload_quota_lock_order \
    -- --ignored --nocapture

run_pg_test hub_db_direct_release AOS_HUB_TEST_PG_URL \
  cargo test --frozen --offline -p aos-hub-db --features postgres --lib \
    postgres_direct_production_edge_publication_and_channel_advance_fail_closed \
    -- --nocapture

# Socket-connected and admin-endpoint PostgreSQL lock, pool, provenance,
# migration, and OCI root tests.
for socket_test in \
  native_tuple_fences_check_each_copy_and_source_pin \
  release_commit_waits_for_reindexed_root \
  row_locks_preserve_tuples_block_writers_and_roll_back_count_mismatches \
  deadlocks_retry_after_rollback_and_row_count_failures_remain_terminal \
  ordered_groups_recheck_waited_rows_and_roll_back_before_later_locks \
  idle_broken_connection_is_replaced_before_query_dispatch \
  recent_connection_failure_cannot_acknowledge_or_replay_a_write \
  actual_postgres_reset_only_fresh_reopen_refusal_and_concurrency \
  postgres_fresh_owned_schema_does_not_stamp_lower_search_path_history; do
  run_pg_test - - \
    cargo test --frozen --offline -p aos-hub-db --features postgres --lib \
      "$socket_test" -- --ignored --nocapture
done

cleanup_postgres
trap - EXIT HUP INT TERM
