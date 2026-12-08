{pkgs}:
# A diskless Linux initramfs whose PID 1 runs a deterministic two-role
# application networking workload over raw Ethernet (EtherType 0x88b5):
#
#   - `spatial-role-tx` (`sat-tx`): token-bucket paced sender with a 2-class
#     strict-priority queue (Class 0 telemetry/control strictly ahead of
#     Class 1 bulk frames).
#   - `spatial-role-rx` (`ground-rx`): receiver tracking per-class delivery,
#     loss, out-of-order arrivals, virtual-time one-way delay, and a
#     deterministic FNV-1a arrival transcript digest on `ttyS0`.
#
# Also produces an immutable 1 MiB zeroed raw root image in the store so
# `ProductionVmLifecycleConfig` can pair `rdinit=/init` with a content-
# addressed store backing image without extra guest packages.
pkgs.mkDerivation {
  pname = "crucible-spatial-pacing-guest";
  version = "0";
  src = null;

  buildDeps = [
    pkgs.coreutils
    pkgs.cpio
    pkgs.pigz
  ];

  phases = [
    {
      name = "build-spatial-pacing-initramfs";
      script = ''
        set -eu
        cat > init.c <<'INIT_C'
        #include <arpa/inet.h>
        #include <errno.h>
        #include <linux/if_packet.h>
        #include <net/ethernet.h>
        #include <net/if.h>
        #include <stdint.h>
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>
        #include <sys/ioctl.h>
        #include <sys/socket.h>
        #include <time.h>
        #include <unistd.h>

        #define FRAME_LEN 256
        #define PAYLOAD_OFFSET 14
        #define CRUCIBLE_ETHERTYPE 0x88b5

        #define MSG_DATA 0x02
        #define MSG_EOS 0x03

        #define CLASS_HIGH 0
        #define CLASS_BULK 1

        #define NUM_EPOCHS 8
        #define CLASS0_PER_EPOCH 4
        #define CLASS1_PER_EPOCH 8
        #define CLASS0_TOTAL (NUM_EPOCHS * CLASS0_PER_EPOCH)
        #define CLASS1_TOTAL (NUM_EPOCHS * CLASS1_PER_EPOCH)
        #define QUEUE_CAPACITY 64

        #define BOOT_SETTLE_NS 1500000000ULL
        #define CLASS0_PACE_NS 30000000ULL
        #define BULK_BURST_SIZE 4
        #define BULK_BURST_PAUSE_NS 40000000ULL
        #define DRAIN_WAIT_NS 150000000ULL
        #define EOS_REPEAT_COUNT 10
        #define EOS_INTERVAL_NS 30000000ULL

        static const uint8_t frame_magic[8] = {
          'S', 'P', 'A', 'T', 'P', 'C', '0', '1'
        };

        typedef struct {
          uint8_t traffic_class;
          uint32_t class_seq;
          uint32_t epoch;
        } QueuedPacket;

        typedef struct {
          QueuedPacket items[QUEUE_CAPACITY];
          size_t head;
          size_t tail;
          size_t count;
        } PacketQueue;

        static void write_all(int fd, const char *buf, size_t len) {
          size_t written = 0;
          while (written < len) {
            ssize_t n = write(fd, buf + written, len - written);
            if (n < 0) {
              if (errno == EINTR) {
                continue;
              }
              return;
            }
            if (n == 0) {
              return;
            }
            written += (size_t)n;
          }
        }

        static void emit_console(const char *line) {
          write_all(STDOUT_FILENO, line, strlen(line));
        }

        static void sleep_ns(uint64_t ns) {
          struct timespec req;
          struct timespec rem;
          req.tv_sec = (time_t)(ns / 1000000000ULL);
          req.tv_nsec = (long)(ns % 1000000000ULL);
          while (nanosleep(&req, &rem) != 0) {
            if (errno != EINTR) {
              break;
            }
            req = rem;
          }
        }

        static void park_forever(void) {
          for (;;) {
            sleep_ns(20000000ULL);
          }
        }

        static uint64_t monotonic_ns(void) {
          struct timespec ts;
          if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
            return 0;
          }
          return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
        }

        static void put_be32(uint8_t *dst, uint32_t value) {
          dst[0] = (uint8_t)((value >> 24) & 0xff);
          dst[1] = (uint8_t)((value >> 16) & 0xff);
          dst[2] = (uint8_t)((value >> 8) & 0xff);
          dst[3] = (uint8_t)(value & 0xff);
        }

        static uint32_t get_be32(const uint8_t *src) {
          return ((uint32_t)src[0] << 24) |
                 ((uint32_t)src[1] << 16) |
                 ((uint32_t)src[2] << 8) |
                 (uint32_t)src[3];
        }

        static void put_be64(uint8_t *dst, uint64_t value) {
          put_be32(dst, (uint32_t)(value >> 32));
          put_be32(dst + 4, (uint32_t)(value & 0xffffffffULL));
        }

        static uint64_t get_be64(const uint8_t *src) {
          return ((uint64_t)get_be32(src) << 32) | (uint64_t)get_be32(src + 4);
        }

        static int queue_push(PacketQueue *q, QueuedPacket pkt) {
          if (q->count >= QUEUE_CAPACITY) {
            return -1;
          }
          q->items[q->tail] = pkt;
          q->tail = (q->tail + 1) % QUEUE_CAPACITY;
          q->count += 1;
          return 0;
        }

        static int queue_pop(PacketQueue *q, QueuedPacket *out) {
          if (q->count == 0) {
            return -1;
          }
          *out = q->items[q->head];
          q->head = (q->head + 1) % QUEUE_CAPACITY;
          q->count -= 1;
          return 0;
        }

        static int bring_up(int fd, const char *name) {
          struct ifreq req;
          memset(&req, 0, sizeof(req));
          strncpy(req.ifr_name, name, IFNAMSIZ - 1);
          if (ioctl(fd, SIOCGIFFLAGS, &req) != 0) {
            return -1;
          }
          req.ifr_flags |= IFF_UP;
          return ioctl(fd, SIOCSIFFLAGS, &req);
        }

        static int open_eth0(int *out_ifindex, uint8_t out_mac[6]) {
          int fd = socket(AF_PACKET, SOCK_RAW, htons(CRUCIBLE_ETHERTYPE));
          if (fd < 0) {
            return -1;
          }

          /* Bind before IFF_UP so no peer frame is missed after link-up. */
          struct sockaddr_ll addr;
          memset(&addr, 0, sizeof(addr));
          addr.sll_family = AF_PACKET;
          addr.sll_protocol = htons(CRUCIBLE_ETHERTYPE);
          addr.sll_ifindex = 0;
          if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            close(fd);
            return -1;
          }

          if (bring_up(fd, "eth0") != 0) {
            close(fd);
            return -1;
          }

          struct ifreq req;
          memset(&req, 0, sizeof(req));
          strncpy(req.ifr_name, "eth0", IFNAMSIZ - 1);
          if (ioctl(fd, SIOCGIFINDEX, &req) != 0) {
            close(fd);
            return -1;
          }
          *out_ifindex = req.ifr_ifindex;

          memset(&req, 0, sizeof(req));
          strncpy(req.ifr_name, "eth0", IFNAMSIZ - 1);
          if (ioctl(fd, SIOCGIFHWADDR, &req) != 0) {
            close(fd);
            return -1;
          }
          memcpy(out_mac, req.ifr_hwaddr.sa_data, 6);
          return fd;
        }

        static void build_wire_frame(
            uint8_t frame[FRAME_LEN],
            const uint8_t src_mac[6],
            uint8_t msg_kind,
            uint8_t traffic_class,
            uint32_t class_seq,
            uint32_t global_seq,
            uint64_t send_tick_ns,
            uint32_t epoch_or_c0_total,
            uint32_t c1_total) {
          static const uint8_t broadcast[6] = {
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff
          };
          memset(frame, 0, FRAME_LEN);
          memcpy(frame, broadcast, 6);
          memcpy(frame + 6, src_mac, 6);
          frame[12] = 0x88;
          frame[13] = 0xb5;
          memcpy(frame + 14, frame_magic, 8);
          frame[22] = msg_kind;
          frame[23] = traffic_class;
          put_be32(frame + 24, class_seq);
          put_be32(frame + 28, global_seq);
          put_be64(frame + 32, send_tick_ns);
          put_be32(frame + 40, epoch_or_c0_total);
          put_be32(frame + 44, c1_total);
          for (size_t i = 48; i < FRAME_LEN; ++i) {
            frame[i] = (uint8_t)((class_seq ^ ((uint32_t)traffic_class << 4) ^ (uint32_t)i) & 0xff);
          }
        }

        static int send_raw_frame(int fd, int ifindex, const uint8_t frame[FRAME_LEN]) {
          struct sockaddr_ll dst;
          memset(&dst, 0, sizeof(dst));
          dst.sll_family = AF_PACKET;
          dst.sll_protocol = htons(CRUCIBLE_ETHERTYPE);
          dst.sll_ifindex = ifindex;
          dst.sll_halen = 6;
          memcpy(dst.sll_addr, frame, 6);
          ssize_t sent = sendto(fd, frame, FRAME_LEN, 0,
                                (struct sockaddr *)&dst, sizeof(dst));
          return sent == (ssize_t)FRAME_LEN ? 0 : -1;
        }

        static void run_sat_tx(int fd, int ifindex, const uint8_t mac[6]) {
          emit_console("SPATIAL_PACING_BOOT_READY role=sat-tx\n");

          /* Quiet window after boot so the host can capture a clean
             post-boot hot-fork template boundary before traffic begins. */
          sleep_ns(BOOT_SETTLE_NS);

          PacketQueue q_high;
          PacketQueue q_bulk;
          memset(&q_high, 0, sizeof(q_high));
          memset(&q_bulk, 0, sizeof(q_bulk));

          uint32_t next_c0_seq = 0;
          uint32_t next_c1_seq = 0;
          uint32_t global_seq = 0;
          uint8_t frame[FRAME_LEN];

          /* Token-bucket paced 2-class strict-priority transmitter.
             Class 0 control/telemetry frames drain strictly ahead of Class 1
             at a conservative pacing rate; Class 1 bulk frames drain in
             back-to-back bursts once Class 0 is empty, exposing bulk traffic
             to degraded link queue tail-drop while preserving Class 0. */
          for (uint32_t epoch = 0; epoch < NUM_EPOCHS; ++epoch) {
            for (uint32_t i = 0; i < CLASS0_PER_EPOCH; ++i) {
              QueuedPacket pkt = {CLASS_HIGH, next_c0_seq++, epoch};
              (void)queue_push(&q_high, pkt);
            }
            for (uint32_t i = 0; i < CLASS1_PER_EPOCH; ++i) {
              QueuedPacket pkt = {CLASS_BULK, next_c1_seq++, epoch};
              (void)queue_push(&q_bulk, pkt);
            }

            uint32_t bulk_burst_sent = 0;
            while (q_high.count > 0 || q_bulk.count > 0) {
              QueuedPacket pkt;
              if (queue_pop(&q_high, &pkt) == 0) {
                uint64_t now_ns = monotonic_ns();
                build_wire_frame(frame, mac, MSG_DATA, pkt.traffic_class,
                                 pkt.class_seq, global_seq++, now_ns,
                                 pkt.epoch, 0);
                if (send_raw_frame(fd, ifindex, frame) != 0) {
                  park_forever();
                }
                sleep_ns(CLASS0_PACE_NS);
                bulk_burst_sent = 0;
              } else if (queue_pop(&q_bulk, &pkt) == 0) {
                uint64_t now_ns = monotonic_ns();
                build_wire_frame(frame, mac, MSG_DATA, pkt.traffic_class,
                                 pkt.class_seq, global_seq++, now_ns,
                                 pkt.epoch, 0);
                if (send_raw_frame(fd, ifindex, frame) != 0) {
                  park_forever();
                }
                bulk_burst_sent += 1;
                if (bulk_burst_sent >= BULK_BURST_SIZE) {
                  sleep_ns(BULK_BURST_PAUSE_NS);
                  bulk_burst_sent = 0;
                }
              }
            }
          }

          sleep_ns(DRAIN_WAIT_NS);

          for (uint32_t eos = 0; eos < EOS_REPEAT_COUNT; ++eos) {
            uint64_t now_ns = monotonic_ns();
            build_wire_frame(frame, mac, MSG_EOS, 0xff, eos, global_seq++,
                             now_ns, CLASS0_TOTAL, CLASS1_TOTAL);
            if (send_raw_frame(fd, ifindex, frame) != 0) {
              park_forever();
            }
            sleep_ns(EOS_INTERVAL_NS);
          }

          char done_line[128];
          int len = snprintf(done_line, sizeof(done_line),
                             "SPATIAL_PACING_TX_DONE class0_tx=%u class1_tx=%u\n",
                             (unsigned)CLASS0_TOTAL, (unsigned)CLASS1_TOTAL);
          if (len > 0 && len < (int)sizeof(done_line)) {
            emit_console(done_line);
          }
          park_forever();
        }

        static uint64_t fnv1a_step(uint64_t hash, uint8_t byte) {
          hash ^= (uint64_t)byte;
          hash *= 1099511628211ULL;
          return hash;
        }

        static void run_ground_rx(int fd, int ifindex, const uint8_t mac[6]) {
          emit_console("SPATIAL_PACING_BOOT_READY role=ground-rx\n");

          uint8_t seen_c0[CLASS0_TOTAL];
          uint8_t seen_c1[CLASS1_TOTAL];
          memset(seen_c0, 0, sizeof(seen_c0));
          memset(seen_c1, 0, sizeof(seen_c1));

          uint32_t c0_rx = 0;
          uint32_t c1_rx = 0;
          uint32_t c0_ooo = 0;
          uint32_t c1_ooo = 0;
          int c0_has_max = 0;
          int c1_has_max = 0;
          uint32_t c0_max_seq = 0;
          uint32_t c1_max_seq = 0;
          uint64_t delay_sum_ns = 0;
          uint64_t delay_samples = 0;
          uint64_t transcript_hash = 14695981039346656037ULL;

          uint8_t frame[FRAME_LEN];
          for (;;) {
            struct sockaddr_ll incoming;
            socklen_t incoming_len = sizeof(incoming);
            memset(&incoming, 0, sizeof(incoming));
            ssize_t received = recvfrom(fd, frame, sizeof(frame), 0,
                                        (struct sockaddr *)&incoming,
                                        &incoming_len);
            if (received < 0) {
              if (errno == EINTR) {
                continue;
              }
              park_forever();
            }
            if (received < 48 || frame[12] != 0x88 || frame[13] != 0xb5 ||
                incoming.sll_ifindex != ifindex ||
                incoming.sll_pkttype == PACKET_OUTGOING ||
                memcmp(frame + 6, mac, 6) == 0 ||
                memcmp(frame + 14, frame_magic, 8) != 0) {
              continue;
            }

            uint8_t msg_kind = frame[22];
            uint8_t traffic_class = frame[23];
            uint32_t class_seq = get_be32(frame + 24);
            uint64_t send_tick_ns = get_be64(frame + 32);

            if (msg_kind == MSG_DATA) {
              uint64_t now_ns = monotonic_ns();
              if (now_ns >= send_tick_ns) {
                delay_sum_ns += (now_ns - send_tick_ns);
              }
              delay_samples += 1;

              transcript_hash = fnv1a_step(transcript_hash, traffic_class);
              transcript_hash = fnv1a_step(transcript_hash, (uint8_t)(class_seq >> 24));
              transcript_hash = fnv1a_step(transcript_hash, (uint8_t)(class_seq >> 16));
              transcript_hash = fnv1a_step(transcript_hash, (uint8_t)(class_seq >> 8));
              transcript_hash = fnv1a_step(transcript_hash, (uint8_t)(class_seq & 0xff));

              if (traffic_class == CLASS_HIGH && class_seq < CLASS0_TOTAL) {
                if (!seen_c0[class_seq]) {
                  seen_c0[class_seq] = 1;
                  c0_rx += 1;
                  if (c0_has_max && class_seq < c0_max_seq) {
                    c0_ooo += 1;
                  }
                  if (!c0_has_max || class_seq > c0_max_seq) {
                    c0_max_seq = class_seq;
                    c0_has_max = 1;
                  }
                }
              } else if (traffic_class == CLASS_BULK && class_seq < CLASS1_TOTAL) {
                if (!seen_c1[class_seq]) {
                  seen_c1[class_seq] = 1;
                  c1_rx += 1;
                  if (c1_has_max && class_seq < c1_max_seq) {
                    c1_ooo += 1;
                  }
                  if (!c1_has_max || class_seq > c1_max_seq) {
                    c1_max_seq = class_seq;
                    c1_has_max = 1;
                  }
                }
              }
            } else if (msg_kind == MSG_EOS) {
              uint32_t expected_c0 = get_be32(frame + 40);
              uint32_t expected_c1 = get_be32(frame + 44);
              uint32_t c0_drop = expected_c0 >= c0_rx ? expected_c0 - c0_rx : 0;
              uint32_t c1_drop = expected_c1 >= c1_rx ? expected_c1 - c1_rx : 0;
              uint64_t mean_delay_us = delay_samples > 0
                ? (delay_sum_ns / delay_samples) / 1000ULL
                : 0;

              char summary[256];
              int len = snprintf(
                  summary, sizeof(summary),
                  "SPATIAL_PACING_SUMMARY class0_tx=%u class0_rx=%u class0_drop=%u class0_ooo=%u "
                  "class1_tx=%u class1_rx=%u class1_drop=%u class1_ooo=%u "
                  "mean_delay_us=%llu transcript_hash=%016llx\n",
                  (unsigned)expected_c0, (unsigned)c0_rx, (unsigned)c0_drop, (unsigned)c0_ooo,
                  (unsigned)expected_c1, (unsigned)c1_rx, (unsigned)c1_drop, (unsigned)c1_ooo,
                  (unsigned long long)mean_delay_us,
                  (unsigned long long)transcript_hash);
              if (len > 0 && len < (int)sizeof(summary)) {
                emit_console(summary);
              }
              park_forever();
            }
          }
        }

        int main(int argc, char **argv) {
          int is_tx = 0;
          int is_rx = 0;
          for (int i = 1; i < argc; ++i) {
            if (strcmp(argv[i], "spatial-role-tx") == 0) {
              is_tx = 1;
            } else if (strcmp(argv[i], "spatial-role-rx") == 0) {
              is_rx = 1;
            }
          }

          int ifindex = 0;
          uint8_t mac[6];
          int fd = open_eth0(&ifindex, mac);
          if (fd < 0) {
            park_forever();
          }

          if (is_tx && !is_rx) {
            run_sat_tx(fd, ifindex, mac);
          } else {
            run_ground_rx(fd, ifindex, mac);
          }
          return 0;
        }
        INIT_C

        cc -static -O2 -Wall -Wextra -Werror -o init init.c
        strip --strip-all init

        mkdir -p root
        cp init root/init
        chmod 0755 root/init

        mkdir -p "$out"
        (
          cd root
          find . -print0 \
            | LC_ALL=C sort -z \
            | cpio --quiet -o -H newc -R +0:+0 --reproducible --null \
            | pigz -9 -n > "$out/initrd.img"
        )
        test -s "$out/initrd.img"

        dd if=/dev/zero of="$out/empty-root.raw" bs=4096 count=256 status=none
        test -s "$out/empty-root.raw"

        cat > "$out/evidence.env" <<'EVIDENCE'
        guest_format=diskless-linux-initramfs
        guest_init=pid1-spatial-pacing-2class-priority
        guest_roles=sat-tx,ground-rx
        guest_protocol=ethertype-88b5-spatpc01
        guest_interface=virtio-net-eth0
        EVIDENCE
      '';
    }
  ];
}
