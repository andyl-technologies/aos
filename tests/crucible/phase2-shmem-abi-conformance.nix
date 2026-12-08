{
  pkgs,
  lib,
  attrPath ? "checks.crucible.phase2.shmemAbiConformance",
}: let
  crucibleSrc = import ../../pkgs/tools/crucible/_source.nix {inherit lib;};
  cargoDeps = import ./_cargo-deps.nix {inherit pkgs lib;};
in
  pkgs.mkDerivation {
    pname = "crucible-phase2-shmem-abi-conformance";
    version = "0";
    src = crucibleSrc;

    buildDeps = [
      pkgs.coreutils
      pkgs.diffutils
      pkgs.rust
      pkgs.sed
    ];

    phases = [
      {
        name = "unpack";
        script = ''
          cp -R "$src" source
          chmod -R u+w source
          cd source
        '';
      }
      {
        name = "configure";
        script = ''
          export CARGO_HOME="$TMPDIR/cargo"
          if [ -d source ] && [ -f source/crates/Cargo.toml ]; then
            cd source
          fi
          mkdir -p "$CARGO_HOME" .cargo
          if [ -f "${cargoDeps}/.cargo/config.toml" ]; then
            sed "s|@vendor@|${cargoDeps}|g" "${cargoDeps}/.cargo/config.toml" \
              > .cargo/config.toml
          else
            printf '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "${cargoDeps}"\n\n' \
              > .cargo/config.toml
          fi
        '';
      }
      {
        name = "run-shmem-abi-conformance";
        script = ''
          set -eu
          if [ -d source ] && [ -f source/crates/Cargo.toml ]; then
            cd source
          fi

          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-shmem-abi-conformance-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-qemu-shmem \
            --test gate_abi_conformance \
            -- --test-threads=1

          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-shmem-abi-conformance-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-qemu-shmem \
            --test preemption_mailbox \
            -- --test-threads=1

          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-shmem-abi-conformance-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-qemu-shmem \
            --test setup_validation \
            hot_fork_ring_image_round_trips_queued_bytes_into_a_held_private_mapping \
            -- --test-threads=1

          cargo run \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-shmem-abi-conformance-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-qemu-shmem \
            --example crucible-shmem-abi-header \
            --quiet \
            > "$TMPDIR/crucible_shmem_abi.generated.h"
          diff -u \
            crates/crucible/crucible-qemu-shmem/include/crucible_shmem_abi.h \
            "$TMPDIR/crucible_shmem_abi.generated.h"

          cat > "$TMPDIR/crucible-shmem-golden-expand.rs" <<'RS_EOF'
          use std::env;
          use std::fs;
          use std::path::Path;

          fn main() -> Result<(), Box<dyn std::error::Error>> {
              let args: Vec<String> = env::args().collect();
              if args.len() != 3 {
                  return Err("usage: crucible-shmem-golden-expand FIXTURE OUT".into());
              }
              let fixture = fs::read_to_string(&args[1])?;
              let bytes = parse_fixture(&fixture)?;
              fs::write(Path::new(&args[2]), bytes)?;
              Ok(())
          }

          fn parse_fixture(fixture: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
              let mut total_len = None;
              let mut segments: Vec<(usize, Vec<u8>)> = Vec::new();
              for raw_line in fixture.lines() {
                  let line = raw_line.trim();
                  if line.is_empty() || line.starts_with('#') {
                      continue;
                  }
                  let Some((key, value)) = line.split_once('=') else {
                      return Err(format!("invalid fixture line: {line}").into());
                  };
                  if key == "abi_version" {
                      continue;
                  }
                  if key == "total_len" {
                      total_len = Some(value.parse::<usize>()?);
                      continue;
                  }
                  let offset = key.parse::<usize>()?;
                  segments.push((offset, parse_hex(value)?));
              }

              let Some(total_len) = total_len else {
                  return Err("missing total_len".into());
              };
              let mut bytes = vec![0; total_len];
              for (offset, segment) in segments {
                  let end = offset
                      .checked_add(segment.len())
                      .ok_or("fixture segment overflow")?;
                  if end > bytes.len() {
                      return Err("fixture segment extends past total_len".into());
                  }
                  bytes[offset..end].copy_from_slice(&segment);
              }
              Ok(bytes)
          }

          fn parse_hex(hex: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
              if hex.len() % 2 != 0 {
                  return Err("odd-length hex payload".into());
              }
              let mut bytes = Vec::with_capacity(hex.len() / 2);
              for pair_index in 0..hex.len() / 2 {
                  let start = pair_index * 2;
                  let pair = &hex[start..start + 2];
                  bytes.push(u8::from_str_radix(pair, 16)?);
              }
              Ok(bytes)
          }
          RS_EOF
          rustc "$TMPDIR/crucible-shmem-golden-expand.rs" \
            -o "$TMPDIR/crucible-shmem-golden-expand"
          "$TMPDIR/crucible-shmem-golden-expand" \
            crates/crucible/crucible-qemu-shmem/tests/fixtures/shmem_abi_golden.fixture \
            "$TMPDIR/shmem_abi_golden.bin"

          cat > "$TMPDIR/crucible-shmem-c-encode.c" <<'C_EOF'
          #include "crucible_shmem_abi.h"

          #include <stdatomic.h>
          #include <stdint.h>
          #include <stdio.h>
          #include <string.h>

          static int write_exact(FILE *out, const void *ptr, size_t len, const char *label) {
              if (fwrite(ptr, 1, len, out) != len) {
                  fprintf(stderr, "failed to write %s\n", label);
                  return 1;
              }
              return 0;
          }

          int main(int argc, char **argv) {
              if (argc != 2) {
                  fprintf(stderr, "usage: crucible-shmem-c-encode OUT\n");
                  return 2;
              }

              FILE *out = fopen(argv[1], "wb");
              if (out == NULL) {
                  perror("fopen");
                  return 1;
              }

              crucible_shmem_region_header header;
              memset(&header, 0, sizeof(header));
              atomic_init(&header.magic, CRUCIBLE_SHMEM_REGION_MAGIC);
              atomic_init(&header.abi_version, CRUCIBLE_SHMEM_ABI_VERSION);
              atomic_init(&header.node_count, CRUCIBLE_SHMEM_MAX_NODES);
              atomic_init(&header.queue_capacity, 8u);
              atomic_init(&header.ring_count, 12u);
              atomic_init(&header.ring_hdr_off, 8448u);
              atomic_init(&header.ring_data_off, 9984u);
              atomic_init(&header.entry_stride, CRUCIBLE_SHMEM_FRAME_ENTRY_SIZE);
              atomic_init(&header.region_size, 42026112u);
              atomic_init(&header.ticks_per_ns, CRUCIBLE_SHMEM_TICKS_PER_NS);
              atomic_init(&header.pause_requested, 1u);
              atomic_init(&header.shutdown_requested, 0u);
              atomic_init(
                  &header.fault_payload_arena_bytes,
                  CRUCIBLE_FAULT_DEFAULT_PAYLOAD_ARENA_BYTES
              );

              crucible_shmem_node_slot slot;
              memset(&slot, 0, sizeof(slot));
              atomic_init(&slot.current_icount, 128u);
              atomic_init(&slot.current_ns, 2048u);
              atomic_init(&slot.max_advance_icount, 256u);
              atomic_init(&slot.idle_wake_icount, 180u);
              atomic_init(&slot.wake_signal, 7u);
              atomic_init(&slot.status, CRUCIBLE_SHMEM_STATUS_IDLE);
              atomic_init(&slot.kind, CRUCIBLE_SHMEM_KIND_VM);
              atomic_init(&slot.device_io_active, 1u);
              atomic_init(&slot.publish_gen, 4u);
              atomic_init(&slot.control_boundary_ack, 11u);
              atomic_init(&slot.preemption_at_tick, 160u);
              atomic_init(&slot.preemption_deadline_tick, 128u);
              atomic_init(&slot.preemption_ceiling_tick, 256u);
              atomic_init(&slot.preemption_published_sequence, 9u);
              atomic_init(&slot.preemption_consumed_sequence, 8u);
              atomic_init(&slot.preemption_arg0, 0u);
              atomic_init(&slot.preemption_arg1, 1u);
              atomic_init(
                  &slot.preemption_kind,
                  CRUCIBLE_SHMEM_PREEMPTION_KIND_VCPU_SWITCH
              );
              atomic_init(&slot.logical_time_raw_icount, 96u);
              atomic_init(&slot.logical_time_restore_target, 128u);
              atomic_init(&slot.logical_time_restore_request, 13u);
              atomic_init(&slot.logical_time_restore_ack, 13u);
              atomic_init(&slot.control_boundary_fault_command_frontier, 9u);
              atomic_init(&slot.control_boundary_capture_request, 3u);
              atomic_init(&slot.timer_witness_generation, 17u);
              atomic_init(&slot.timer_witness_deadline_ps, 989u);
              atomic_init(&slot.timer_witness_deadline_tick, 62u);
              atomic_init(&slot.timer_witness_armed_raw_icount, 60u);
              atomic_init(&slot.timer_witness_fired_expire_ps, 989u);
              atomic_init(&slot.timer_witness_fired_virtual_ps, 992u);
              atomic_init(&slot.timer_witness_fired_raw_icount, 60u);
              atomic_init(&slot.timer_witness_completed, 1u);
              atomic_init(&slot.timer_witness_reserved, 0u);
              atomic_init(&slot.settled_ceiling_tick, 256u);
              atomic_init(&slot.settled_publication_sequence, 5u);
              atomic_init(&slot.answered_advance_sequence, 4u);
              atomic_init(&slot.host_publication_signal, 3u);
              atomic_init(&slot.host_publication_waiters, 1u);

              crucible_shmem_ring_header ring;
              memset(&ring, 0, sizeof(ring));
              atomic_init(&ring.read_idx, 5u);
              atomic_init(&ring.write_idx, 9u);
              atomic_init(
                  &ring.producer_state,
                  (UINT64_C(1) << 63) | UINT64_C(3)
              );

              crucible_shmem_frame_entry frame;
              memset(&frame, 0, sizeof(frame));
              frame.delivery_icount = 777u;
              frame.src_node = 2u;
              frame.seq = 42u;
              frame.len = 4u;
              atomic_init(&frame.delivery_state, CRUCIBLE_SHMEM_FRAME_DELIVERY_RETAINED);
              atomic_init(&frame.delivery_attempts, 3u);
              atomic_init(&frame.last_delivery_attempt_icount, 777u);
              memcpy(frame.data, "PING", 4);

              crucible_shmem_coverage_entry coverage;
              memset(&coverage, 0, sizeof(coverage));
              coverage.current_icount = 901u;
              coverage.guest_pc = 0x4010u;
              coverage.map_index = 17u;
              coverage.vcpu_index = 2u;
              coverage.block_len = 4u;

              crucible_shmem_whitebox_marker_entry marker;
              memset(&marker, 0, sizeof(marker));
              marker.current_icount = 913u;
              marker.vcpu_index = 2u;
              marker.kind = 4u;
              marker.payload_len = 4u;
              memcpy(marker.payload, "MARK", 4);

              static const uint8_t close_record[20] = {
                  'C', 'R', 'G', 'I', 1u, 0u, 7u, 0u,
                  1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u,
                  0u, 0u, 0u, 0u,
              };
              crucible_shmem_guest_introspection_entry guest_introspection;
              memset(&guest_introspection, 0, sizeof(guest_introspection));
              guest_introspection.sequence = 19u;
              guest_introspection.len = sizeof(close_record);
              memcpy(
                  guest_introspection.data,
                  close_record,
                  sizeof(close_record)
              );

              crucible_shmem_accelerator_entry accelerator;
              memset(&accelerator, 0, sizeof(accelerator));
              accelerator.sequence = 23u;
              accelerator.generation = 5u;
              memset(accelerator.device_id, 0xa5, sizeof(accelerator.device_id));
              accelerator.class_id = 2u;
              accelerator.job_kind = 1u;
              accelerator.queue_id = 7u;
              accelerator.protocol_version = 1u;
              accelerator.data_len = 4u;
              accelerator.service_units = 16u;
              accelerator.submit_icount = 512u;
              memcpy(accelerator.data, "TENS", 4);

              int failed = 0;
              uint32_t request_ring = UINT32_MAX;
              uint32_t response_ring = UINT32_MAX;
              crucible_shmem_guest_introspection_layout guest_layout;
              if (crucible_shmem_guest_introspection_ring_index(
                      1u,
                      CRUCIBLE_SHMEM_GUEST_INTROSPECTION_REQUEST_RING_OFFSET,
                      &request_ring
                  ) != 0
                  || crucible_shmem_guest_introspection_ring_index(
                      1u,
                      CRUCIBLE_SHMEM_GUEST_INTROSPECTION_RESPONSE_RING_OFFSET,
                      &response_ring
                  ) != 0
                  || request_ring != 2u
                  || response_ring != 3u
                  || crucible_shmem_guest_introspection_layout_compute(
                      9984u,
                      12u,
                      8u,
                      CRUCIBLE_SHMEM_FRAME_ENTRY_SIZE,
                      2u,
                      CRUCIBLE_FAULT_DEFAULT_PAYLOAD_ARENA_BYTES,
                      42026112u,
                      &guest_layout
                  ) != 0
                  || guest_layout.ring_count != 4u
                  || guest_layout.queue_capacity
                      != CRUCIBLE_SHMEM_GUEST_INTROSPECTION_QUEUE_CAPACITY
                  || guest_layout.ring_hdr_off != 38394624u
                  || guest_layout.ring_data_off != 38395136u
                  || guest_layout.entry_stride
                      != CRUCIBLE_SHMEM_GUEST_INTROSPECTION_ENTRY_SIZE
                  || guest_layout.selectable_reply_ring_count != 2u
                  || guest_layout.selectable_reply_queue_capacity
                      != CRUCIBLE_SHMEM_SELECTABLE_REPLY_QUEUE_CAPACITY
                  || guest_layout.selectable_reply_ring_hdr_off != 42016512u
                  || guest_layout.selectable_reply_ring_data_off != 42016768u
                  || guest_layout.selectable_reply_entry_stride
                      != CRUCIBLE_SHMEM_WHITEBOX_MARKER_ENTRY_SIZE
                  || guest_layout.region_size != 42026112u
                  || crucible_shmem_guest_introspection_layout_compute(
                      9984u,
                      12u,
                      8u,
                      CRUCIBLE_SHMEM_FRAME_ENTRY_SIZE,
                      2u,
                      0u,
                      42026112u,
                      &guest_layout
                  ) == 0
                  || crucible_shmem_guest_introspection_layout_compute(
                      9984u,
                      12u,
                      8u,
                      CRUCIBLE_SHMEM_FRAME_ENTRY_SIZE,
                      2u,
                      CRUCIBLE_FAULT_DEFAULT_PAYLOAD_ARENA_BYTES,
                      42026111u,
                      &guest_layout
                  ) == 0) {
                  fprintf(stderr, "guest-introspection geometry validation failed\n");
                  failed = 1;
              }
              failed |= write_exact(out, &header, sizeof(header), "region header");
              failed |= write_exact(out, &slot, sizeof(slot), "node slot");
              failed |= write_exact(out, &ring, sizeof(ring), "ring header");
              failed |= write_exact(out, &frame, sizeof(frame), "frame entry");
              failed |= write_exact(out, &coverage, sizeof(coverage), "coverage entry");
              failed |= write_exact(out, &marker, sizeof(marker), "white-box marker entry");
              failed |= write_exact(
                  out,
                  &guest_introspection,
                  sizeof(guest_introspection),
                  "guest-introspection entry"
              );
              failed |= write_exact(
                  out,
                  &accelerator,
                  sizeof(accelerator),
                  "accelerator entry"
              );
              if (fclose(out) != 0) {
                  perror("fclose");
                  failed = 1;
              }
              return failed;
          }
          C_EOF
          cc -std=c11 -Wall -Wextra -Werror \
            -I crates/crucible/crucible-qemu-shmem/include \
            "$TMPDIR/crucible-shmem-c-encode.c" \
            -o "$TMPDIR/crucible-shmem-c-encode"
          "$TMPDIR/crucible-shmem-c-encode" "$TMPDIR/shmem_abi_c_encoded.bin"
          cmp "$TMPDIR/shmem_abi_golden.bin" "$TMPDIR/shmem_abi_c_encoded.bin"

          cat > "$TMPDIR/crucible-shmem-c-roundtrip.c" <<'C_EOF'
          #include "crucible_shmem_abi.h"

          #include <stdatomic.h>
          #include <stdint.h>
          #include <stdio.h>
          #include <string.h>

          static int read_exact(FILE *in, void *ptr, size_t len, const char *label) {
              if (fread(ptr, 1, len, in) != len) {
                  fprintf(stderr, "failed to read %s\n", label);
                  return 1;
              }
              return 0;
          }

          static int write_exact(FILE *out, const void *ptr, size_t len, const char *label) {
              if (fwrite(ptr, 1, len, out) != len) {
                  fprintf(stderr, "failed to write %s\n", label);
                  return 1;
              }
              return 0;
          }

          int main(int argc, char **argv) {
              if (argc != 3) {
                  fprintf(stderr, "usage: crucible-shmem-c-roundtrip IN OUT\n");
                  return 2;
              }

              FILE *in = fopen(argv[1], "rb");
              if (in == NULL) {
                  perror("fopen input");
                  return 1;
              }

              crucible_shmem_region_header header;
              crucible_shmem_node_slot slot;
              crucible_shmem_ring_header ring;
              crucible_shmem_frame_entry frame;
              crucible_shmem_coverage_entry coverage;
              crucible_shmem_whitebox_marker_entry marker;
              crucible_shmem_guest_introspection_entry guest_introspection;
              crucible_shmem_accelerator_entry accelerator;

              int failed = 0;
              failed |= read_exact(in, &header, sizeof(header), "region header");
              failed |= read_exact(in, &slot, sizeof(slot), "node slot");
              failed |= read_exact(in, &ring, sizeof(ring), "ring header");
              failed |= read_exact(in, &frame, sizeof(frame), "frame entry");
              failed |= read_exact(in, &coverage, sizeof(coverage), "coverage entry");
              failed |= read_exact(in, &marker, sizeof(marker), "white-box marker entry");
              failed |= read_exact(
                  in,
                  &guest_introspection,
                  sizeof(guest_introspection),
                  "guest-introspection entry"
              );
              failed |= read_exact(
                  in,
                  &accelerator,
                  sizeof(accelerator),
                  "accelerator entry"
              );
              if (fclose(in) != 0) {
                  perror("fclose input");
                  failed = 1;
              }
              if (failed != 0) {
                  return failed;
              }

              if (atomic_load_explicit(&header.magic, memory_order_acquire) != CRUCIBLE_SHMEM_REGION_MAGIC
                  || atomic_load_explicit(&header.abi_version, memory_order_acquire) != CRUCIBLE_SHMEM_ABI_VERSION
                  || atomic_load_explicit(&header.node_count, memory_order_acquire) != CRUCIBLE_SHMEM_MAX_NODES
                  || atomic_load_explicit(&header.queue_capacity, memory_order_acquire) != 8u
                  || atomic_load_explicit(&header.ring_count, memory_order_acquire) != 12u
                  || atomic_load_explicit(&header.ring_hdr_off, memory_order_acquire) != 8448u
                  || atomic_load_explicit(&header.ring_data_off, memory_order_acquire) != 9984u
                  || atomic_load_explicit(&header.entry_stride, memory_order_acquire) != CRUCIBLE_SHMEM_FRAME_ENTRY_SIZE
                  || atomic_load_explicit(&header.region_size, memory_order_acquire) != 42026112u
                  || atomic_load_explicit(&header.ticks_per_ns, memory_order_acquire) != CRUCIBLE_SHMEM_TICKS_PER_NS
                  || atomic_load_explicit(&header.pause_requested, memory_order_acquire) != 1u
                  || atomic_load_explicit(&header.shutdown_requested, memory_order_acquire) != 0u
                  || atomic_load_explicit(
                      &header.fault_payload_arena_bytes,
                      memory_order_acquire
                  ) != CRUCIBLE_FAULT_DEFAULT_PAYLOAD_ARENA_BYTES) {
                  fprintf(stderr, "region header validation failed\n");
                  return 1;
              }

              if (atomic_load_explicit(&slot.current_icount, memory_order_acquire) != 128u
                  || atomic_load_explicit(&slot.current_ns, memory_order_acquire) != 2048u
                  || atomic_load_explicit(&slot.max_advance_icount, memory_order_acquire) != 256u
                  || atomic_load_explicit(&slot.idle_wake_icount, memory_order_acquire) != 180u
                  || atomic_load_explicit(&slot.wake_signal, memory_order_acquire) != 7u
                  || atomic_load_explicit(&slot.status, memory_order_acquire) != CRUCIBLE_SHMEM_STATUS_IDLE
                  || atomic_load_explicit(&slot.kind, memory_order_acquire) != CRUCIBLE_SHMEM_KIND_VM
                  || atomic_load_explicit(&slot.device_io_active, memory_order_acquire) != 1u
                  || atomic_load_explicit(&slot.publish_gen, memory_order_acquire) != 4u
                  || atomic_load_explicit(&slot.control_boundary_ack, memory_order_acquire) != 11u
                  || atomic_load_explicit(&slot.preemption_at_tick, memory_order_acquire) != 160u
                  || atomic_load_explicit(&slot.preemption_deadline_tick, memory_order_acquire) != 128u
                  || atomic_load_explicit(&slot.preemption_ceiling_tick, memory_order_acquire) != 256u
                  || atomic_load_explicit(&slot.preemption_published_sequence, memory_order_acquire) != 9u
                  || atomic_load_explicit(&slot.preemption_consumed_sequence, memory_order_acquire) != 8u
                  || atomic_load_explicit(&slot.preemption_arg0, memory_order_acquire) != 0u
                  || atomic_load_explicit(&slot.preemption_arg1, memory_order_acquire) != 1u
                  || atomic_load_explicit(&slot.preemption_kind, memory_order_acquire)
                      != CRUCIBLE_SHMEM_PREEMPTION_KIND_VCPU_SWITCH
                  || atomic_load_explicit(&slot.logical_time_raw_icount, memory_order_acquire) != 96u
                  || atomic_load_explicit(&slot.logical_time_restore_target, memory_order_acquire) != 128u
                  || atomic_load_explicit(&slot.logical_time_restore_request, memory_order_acquire) != 13u
                  || atomic_load_explicit(&slot.logical_time_restore_ack, memory_order_acquire) != 13u
                  || atomic_load_explicit(
                      &slot.control_boundary_fault_command_frontier,
                      memory_order_acquire
                  ) != 9u
                  || atomic_load_explicit(
                      &slot.control_boundary_capture_request,
                      memory_order_acquire
                  ) != 3u
                  || atomic_load_explicit(
                      &slot.timer_witness_generation,
                      memory_order_acquire
                  ) != 17u
                  || atomic_load_explicit(
                      &slot.timer_witness_deadline_ps,
                      memory_order_acquire
                  ) != 989u
                  || atomic_load_explicit(
                      &slot.timer_witness_deadline_tick,
                      memory_order_acquire
                  ) != 62u
                  || atomic_load_explicit(
                      &slot.timer_witness_armed_raw_icount,
                      memory_order_acquire
                  ) != 60u
                  || atomic_load_explicit(
                      &slot.timer_witness_fired_expire_ps,
                      memory_order_acquire
                  ) != 989u
                  || atomic_load_explicit(
                      &slot.timer_witness_fired_virtual_ps,
                      memory_order_acquire
                  ) != 992u
                  || atomic_load_explicit(
                      &slot.timer_witness_fired_raw_icount,
                      memory_order_acquire
                  ) != 60u
                  || atomic_load_explicit(
                      &slot.timer_witness_completed,
                      memory_order_acquire
                  ) != 1u
                  || atomic_load_explicit(
                      &slot.timer_witness_reserved,
                      memory_order_acquire
                  ) != 0u
                  || atomic_load_explicit(
                      &slot.settled_ceiling_tick,
                      memory_order_acquire
                  ) != 256u
                  || atomic_load_explicit(
                      &slot.settled_publication_sequence,
                      memory_order_acquire
                  ) != 5u
                  || atomic_load_explicit(
                      &slot.answered_advance_sequence,
                      memory_order_acquire
                  ) != 4u
                  || atomic_load_explicit(
                      &slot.host_publication_signal,
                      memory_order_acquire
                  ) != 3u
                  || atomic_load_explicit(
                      &slot.host_publication_waiters,
                      memory_order_acquire
                  ) != 1u) {
                  fprintf(stderr, "node slot validation failed\n");
                  return 1;
              }

              if (atomic_load_explicit(&ring.read_idx, memory_order_acquire) != 5u
                  || atomic_load_explicit(&ring.write_idx, memory_order_acquire) != 9u) {
                  fprintf(stderr, "ring header validation failed\n");
                  return 1;
              }

              if (frame.delivery_icount != 777u
                  || frame.src_node != 2u
                  || frame.seq != 42u
                  || frame.len != 4u
                  || atomic_load_explicit(&frame.delivery_state, memory_order_acquire)
                      != CRUCIBLE_SHMEM_FRAME_DELIVERY_RETAINED
                  || atomic_load_explicit(&frame.delivery_attempts, memory_order_acquire) != 3u
                  || memcmp(frame.data, "PING", 4) != 0) {
                  fprintf(stderr, "frame entry validation failed\n");
                  return 1;
              }

              if (coverage.current_icount != 901u
                  || coverage.guest_pc != 0x4010u
                  || coverage.map_index != 17u
                  || coverage.vcpu_index != 2u
                  || coverage.block_len != 4u) {
                  fprintf(stderr, "coverage entry validation failed\n");
                  return 1;
              }

              if (marker.current_icount != 913u
                  || marker.vcpu_index != 2u
                  || marker.kind != 4u
                  || marker.payload_len != 4u
                  || memcmp(marker.payload, "MARK", 4) != 0) {
                  fprintf(stderr, "white-box marker entry validation failed\n");
                  return 1;
              }

              static const uint8_t close_record[20] = {
                  'C', 'R', 'G', 'I', 1u, 0u, 7u, 0u,
                  1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u,
                  0u, 0u, 0u, 0u,
              };
              if (guest_introspection.sequence != 19u
                  || guest_introspection.len != sizeof(close_record)
                  || memcmp(
                      guest_introspection.data,
                      close_record,
                      sizeof(close_record)
                  ) != 0) {
                  fprintf(stderr, "guest-introspection entry validation failed\n");
                  return 1;
              }

              if (accelerator.sequence != 23u
                  || accelerator.generation != 5u
                  || accelerator.class_id != 2u
                  || accelerator.job_kind != 1u
                  || accelerator.queue_id != 7u
                  || accelerator.protocol_version != 1u
                  || accelerator.data_len != 4u
                  || accelerator.service_units != 16u
                  || accelerator.submit_icount != 512u
                  || memcmp(accelerator.data, "TENS", 4) != 0) {
                  fprintf(stderr, "accelerator entry validation failed\n");
                  return 1;
              }
              for (size_t index = 0; index < sizeof(accelerator.device_id); ++index) {
                  if (accelerator.device_id[index] != 0xa5u) {
                      fprintf(stderr, "accelerator device identity validation failed\n");
                      return 1;
                  }
              }

              FILE *out = fopen(argv[2], "wb");
              if (out == NULL) {
                  perror("fopen output");
                  return 1;
              }
              failed |= write_exact(out, &header, sizeof(header), "region header");
              failed |= write_exact(out, &slot, sizeof(slot), "node slot");
              failed |= write_exact(out, &ring, sizeof(ring), "ring header");
              failed |= write_exact(out, &frame, sizeof(frame), "frame entry");
              failed |= write_exact(out, &coverage, sizeof(coverage), "coverage entry");
              failed |= write_exact(out, &marker, sizeof(marker), "white-box marker entry");
              failed |= write_exact(
                  out,
                  &guest_introspection,
                  sizeof(guest_introspection),
                  "guest-introspection entry"
              );
              failed |= write_exact(
                  out,
                  &accelerator,
                  sizeof(accelerator),
                  "accelerator entry"
              );
              if (fclose(out) != 0) {
                  perror("fclose output");
                  failed = 1;
              }
              return failed;
          }
          C_EOF
          cc -std=c11 -Wall -Wextra -Werror \
            -I crates/crucible/crucible-qemu-shmem/include \
            "$TMPDIR/crucible-shmem-c-roundtrip.c" \
            -o "$TMPDIR/crucible-shmem-c-roundtrip"
          "$TMPDIR/crucible-shmem-c-roundtrip" \
            "$TMPDIR/shmem_abi_golden.bin" \
            "$TMPDIR/shmem_abi_c_roundtrip.bin"
          cmp "$TMPDIR/shmem_abi_golden.bin" "$TMPDIR/shmem_abi_c_roundtrip.bin"
        '';
      }
      {
        name = "write-result";
        script = ''
          set -eu
          mkdir -p "$out"
          cp crates/crucible/crucible-qemu-shmem/include/crucible_shmem_abi.h "$out/crucible_shmem_abi.h"
          cp crates/crucible/crucible-qemu-shmem/tests/fixtures/shmem_abi_golden.fixture "$out/shmem_abi_golden.fixture"
          cat > "$out/result" <<'RESULT'
          PASS
          check=${attrPath}
          gate=gate:abi-conformance
          rust_tests=crucible_qemu_shmem::gate_abi_conformance,crucible_qemu_shmem::preemption_mailbox,crucible_qemu_shmem::hot_fork_ring_image
          generated_header_diff=checked
          bilateral_static_asserts=compiled
          golden_vector_roundtrip=rust,c
          golden_vector_fixture=shmem_abi_golden.fixture
          RESULT
        '';
      }
    ];
  }
