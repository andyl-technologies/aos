//! Network-link construction, fault configuration, and frame emission.

use super::*;

impl NetLink {
    /// Builds a link with a source id, base latency, floor, and faults.
    ///
    /// The base latency MUST be strictly positive and at or above
    /// `floor_ticks`, and `floor_ticks` MUST itself be strictly positive: the
    /// base latency is what supplies the scheduler's conservative lookahead
    /// bound, so a zero-latency link is rejected rather than silently
    /// collapsing parallelism.
    ///
    /// # Errors
    ///
    /// Returns [`DeviceError::LinkLatencyBelowFloor`] when `floor_ticks` is zero or
    /// `base_latency_ticks < floor_ticks`.
    pub fn new(
        src_node: u32,
        base_latency_ticks: u64,
        floor_ticks: u64,
        faults: LinkFaults,
    ) -> Result<Self, DeviceError> {
        if floor_ticks == 0 || base_latency_ticks < floor_ticks {
            return Err(DeviceError::LinkLatencyBelowFloor {
                base_latency_ticks,
                floor_ticks,
            });
        }
        Ok(Self {
            clock: VirtualClock::new(),
            inflight: InflightQueue::new(),
            src_node,
            base_latency_ticks,
            floor_ticks,
            faults,
            next_seq: 0,
            lookahead_recompute_pending: false,
            rng_position: 0,
            tx_free_at: 0,
        })
    }

    /// Returns the link's current (consumer-frontier) icount.
    #[must_use]
    pub fn current_icount(&self) -> u64 {
        self.clock.current_icount()
    }

    /// Returns the link's base latency in exact virtual ticks.
    #[must_use]
    pub fn base_latency_ticks(&self) -> u64 {
        self.base_latency_ticks
    }

    /// Returns the strictly-positive minimum link-latency floor.
    #[must_use]
    pub fn floor_ticks(&self) -> u64 {
        self.floor_ticks
    }

    /// Returns a read-only view of the effective fault table.
    #[must_use]
    pub fn faults(&self) -> &LinkFaults {
        &self.faults
    }

    /// Returns the per-device RNG stream cursor (draws consumed so far).
    #[must_use]
    pub fn rng_position(&self) -> u64 {
        self.rng_position
    }

    /// Returns the per-link FIFO transmitter serialization frontier in ticks.
    #[must_use]
    pub fn tx_free_at(&self) -> u64 {
        self.tx_free_at
    }

    /// Repositions the deterministic cursor after an explorer-injected draw set.
    ///
    /// This setter is intentionally narrow: the engine supplies a cursor derived
    /// from the exact draw vector consumed by [`NetLink::emit`]. General callers
    /// should use [`NetLink::emit_with_rng_draws`].
    pub fn set_rng_position_for_branch(&mut self, position: u64) {
        self.rng_position = position;
    }

    /// Returns the number of frames in flight (resolved but not yet delivered).
    #[must_use]
    pub fn inflight_len(&self) -> usize {
        self.inflight.len()
    }

    /// Returns the in-flight head's delivery icount: the next exact local event.
    ///
    /// The scheduler reads this to bound the destination's horizon; `None` when no
    /// frame is in flight.
    #[must_use]
    pub fn next_exact_local_event(&self) -> Option<u64> {
        self.inflight.next_exact_local_event()
    }

    /// Returns the link's effective latency in ticks: base + added, clamped to the floor.
    ///
    /// A latency fault that *raises* the effective latency is honored as-is (it
    /// only widens lookahead); a fault that would push it below the floor is
    /// clamped up to the floor. This is the value the scheduler's lookahead
    /// uses; it is always at or above the strictly-positive floor.
    #[must_use]
    pub fn effective_latency_ticks(&self) -> u64 {
        let raised = self
            .base_latency_ticks
            .saturating_add(self.faults.added_latency_ticks);
        raised.max(self.floor_ticks)
    }

    /// Replaces the effective fault table, flagging a lookahead recompute if needed.
    ///
    /// If the new table changes the link's conservative minimum effective latency
    /// -- currently the `added_latency_ticks` component -- the link sets the
    /// lookahead-recompute flag so the scheduler recomputes its lookahead/horizon
    /// at the **next quantum boundary**, never mid-RUN. The signal is exposed via
    /// [`NetLink::take_lookahead_recompute`]; this method cannot call the
    /// scheduler (it lives in another crate), so it records the flag for the
    /// integration layer (CS-INT) to consume.
    ///
    /// Jitter, reorder, bandwidth, loss, duplicate, and corrupt changes do not
    /// raise the flag ([`LinkFaults::affects_latency`]). They may shift or alter
    /// individual frames, but they do not raise the scalar lower bound consumed by
    /// the scheduler's lookahead graph.
    ///
    /// The recompute predicate compares the fields that can change the scalar
    /// bound, not the full per-frame latency profile.
    pub fn set_faults(&mut self, faults: LinkFaults) {
        if Self::latency_profile_changed(&self.faults, &faults) {
            self.lookahead_recompute_pending = true;
        }
        self.faults = faults;
    }

    /// Returns whether two fault tables differ in the conservative latency bound.
    ///
    /// The bound-relevant fields are exactly those
    /// [`LinkFaults::affects_latency`] reports. Other fields can perturb a
    /// specific delivery after EMIT, but their minimum additional delay is zero
    /// and therefore they do not change the lookahead edge the scheduler reads.
    pub(super) fn latency_profile_changed(before: &LinkFaults, after: &LinkFaults) -> bool {
        before.added_latency_ticks != after.added_latency_ticks
    }

    /// Takes and clears the pending lookahead-recompute signal.
    ///
    /// Returns `true` exactly once after any conservative latency-bound change,
    /// then resets to `false`. The integration layer (CS-INT) consumes this at
    /// the quantum boundary to trigger the scheduler's lookahead/horizon
    /// recompute.
    pub fn take_lookahead_recompute(&mut self) -> bool {
        core::mem::replace(&mut self.lookahead_recompute_pending, false)
    }

    /// Returns whether a lookahead recompute is pending without clearing it.
    #[must_use]
    pub fn lookahead_recompute_pending(&self) -> bool {
        self.lookahead_recompute_pending
    }

    /// Resolves and enqueues one emitted frame, applying the effective fault table.
    ///
    /// Computes the delivery icount from the base latency (clamped to the
    /// floor) plus bandwidth serialization and seeded jitter/reorder shifts,
    /// then applies the probabilistic effects from `draws`: loss drops the
    /// frame (zero deliveries), duplicate emits a second delivery at a
    /// deterministically-derived later icount, and corrupt mutates payload
    /// bytes. Each produced delivery is inserted into the delivery-ordered
    /// in-flight queue and is also returned in the [`ResolveOutcome`].
    ///
    /// The `draws` are injected here for unit testing;
    /// [`NetLink::emit_from_rng`] draws them from the seeded per-device RNG.
    /// The same `frame` and `draws` always yield byte-identical deliveries.
    ///
    /// # Errors
    ///
    /// Returns [`DeviceError::TickOverflow`] when exact time overflows,
    /// [`DeviceError::ResponseSequenceOverflow`] when delivery ordering exhausts
    /// its sequence width, and -- when `policy` is
    /// [`PastDeliveryPolicy::FailLoud`] --
    /// [`DeviceError::DeliveryReorderedIntoPast`] if a jitter/reorder shift would
    /// move the delivery to at or before the consumer's current frontier. On any
    /// error no delivery is enqueued (the frame is fully rejected).
    pub fn emit(
        &mut self,
        frame: &Frame,
        draws: &FrameDraws,
        policy: PastDeliveryPolicy,
    ) -> Result<ResolveOutcome, DeviceError> {
        let mut outcome = ResolveOutcome::default();

        // --- partition: drop the frame, no delivery ---
        if self.faults.partitioned {
            return Ok(outcome);
        }
        if frame.resolved_effects.is_dropped() {
            return Ok(outcome);
        }

        // Compose every authored delay in exact ticks, preserving the emission phase.
        let base_latency = self.effective_latency_ticks();
        let adjusted_latency = i128::from(base_latency)
            .checked_add(i128::from(frame.resolved_effects.latency_delta_ticks()))
            .ok_or(DeviceError::TickOverflow {
                base_tick: frame.emit_icount,
                delta_ticks: base_latency,
            })?;
        let eff_latency_ticks = u64::try_from(adjusted_latency.max(i128::from(self.floor_ticks)))
            .map_err(|_| DeviceError::TickOverflow {
            base_tick: frame.emit_icount,
            delta_ticks: base_latency,
        })?;
        let len = frame.payload.len() as u64;
        let base_serialization = if frame.resolved_effects.serialization_is_accounted() {
            0
        } else {
            self.faults.serialization_delay_ticks(len)
        };
        let serialization = match frame.resolved_effects.serialization_rate_cap_bps() {
            _ if frame.resolved_effects.serialization_is_accounted() => 0,
            Some(rate) => {
                base_serialization.max(checked_serialization_delay_bits_per_sec(len, rate).ok_or(
                    DeviceError::TickOverflow {
                        base_tick: frame.emit_icount,
                        delta_ticks: base_latency,
                    },
                )?)
            }
            None => base_serialization,
        };
        let jitter = jitter_shift_ticks(draws.jitter, self.faults.jitter_window_ticks);
        let reorder = reorder_shift_ticks(draws.reorder, self.faults.reorder_window_ticks);

        // Serialize frames through the per-link FIFO transmitter queue before
        // adding propagation latency, jitter, and reorder shifts.
        let tx_start = self.tx_free_at.max(frame.emit_icount);
        let tx_end = tx_start
            .checked_add(serialization)
            .ok_or(DeviceError::TickOverflow {
                base_tick: tx_start,
                delta_ticks: serialization,
            })?;
        let delivery_delay_ticks =
            jitter
                .checked_add(reorder)
                .ok_or(DeviceError::TickOverflow {
                    base_tick: frame.emit_icount,
                    delta_ticks: base_latency,
                })?;
        let after_latency = self.clock.add_ticks(tx_end, eff_latency_ticks)?;
        let after_link_delay = self.clock.add_ticks(after_latency, delivery_delay_ticks)?;
        // Retain the unguarded tick so duplicate gaps survive future clamping.
        let delivery_icount_raw = after_link_delay
            .checked_add(frame.resolved_effects.additional_delay_ticks())
            .ok_or(DeviceError::TickOverflow {
                base_tick: after_link_delay,
                delta_ticks: frame.resolved_effects.additional_delay_ticks(),
            })?;

        // --- into-the-past guard: never silently deliver late ---
        let delivery_icount = self.guard_future(delivery_icount_raw, policy)?;

        // --- loss: drop the frame, no delivery ---
        if self.faults.loss_fires(draws.loss, &draws.additional_loss) {
            return Ok(outcome);
        }

        // --- corrupt: mutate payload bytes deterministically ---
        let mut payload = frame.payload.clone();
        if self.faults.corrupt.fires(draws.corrupt) {
            corrupt_link_payload(&self.faults, &mut payload, &draws.corruption_selectors);
        }

        let mut planned = vec![(delivery_icount, payload.clone())];

        // --- duplicate: emit a second delivery at a later icount ---
        if self.faults.duplicate.fires(draws.duplicate) {
            let dup_icount_raw = self
                .clock
                .add_ticks(delivery_icount_raw, self.faults.duplicate_gap_ticks)?;
            // The duplicate must also stay in the consumer's future.
            let dup_icount_guarded = self.guard_future(dup_icount_raw, policy)?;
            // Preserve the duplicate gap under ClampToFuture: if both the primary
            // and the duplicate were clamped into the consumer's past, naively
            // clamping both to frontier+1 would collapse them onto one icount and
            // lose `duplicate_gap_ticks`. Re-derive the gap in icounts from the
            // *unguarded* raw values and keep the duplicate at least that far past
            // the guarded primary (and always strictly after it). This is a no-op
            // on the normal path where neither was clamped.
            let gap_icount = dup_icount_raw
                .checked_sub(delivery_icount_raw)
                .ok_or(DeviceError::TickOverflow {
                    base_tick: frame.emit_icount,
                    delta_ticks: self.faults.duplicate_gap_ticks,
                })?
                .max(1);
            let dup_floor =
                delivery_icount
                    .checked_add(gap_icount)
                    .ok_or(DeviceError::TickOverflow {
                        base_tick: frame.emit_icount,
                        delta_ticks: self.faults.duplicate_gap_ticks,
                    })?;
            let dup_icount = dup_icount_guarded.max(dup_floor);
            planned.push((dup_icount, payload.clone()));
        }

        for gap_ticks in frame.resolved_effects.duplicate_gaps_ticks() {
            let duplicate_icount_raw =
                delivery_icount_raw
                    .checked_add(*gap_ticks)
                    .ok_or(DeviceError::TickOverflow {
                        base_tick: frame.emit_icount,
                        delta_ticks: base_latency,
                    })?;
            let duplicate_icount_guarded = self.guard_future(duplicate_icount_raw, policy)?;
            let gap_icount = duplicate_icount_raw
                .checked_sub(delivery_icount_raw)
                .ok_or(DeviceError::TickOverflow {
                    base_tick: frame.emit_icount,
                    delta_ticks: *gap_ticks,
                })?
                .max(1);
            let duplicate_floor =
                delivery_icount
                    .checked_add(gap_icount)
                    .ok_or(DeviceError::TickOverflow {
                        base_tick: frame.emit_icount,
                        delta_ticks: *gap_ticks,
                    })?;
            let duplicate_icount = duplicate_icount_guarded.max(duplicate_floor);
            planned.push((duplicate_icount, payload.clone()));
        }

        let planned_count =
            u32::try_from(planned.len()).map_err(|_| DeviceError::ResponseSequenceOverflow {
                sequence: self.next_seq,
            })?;
        self.next_seq
            .checked_add(planned_count)
            .ok_or(DeviceError::ResponseSequenceOverflow {
                sequence: self.next_seq,
            })?;
        self.tx_free_at = tx_end;
        for (delivery_icount, delivery_payload) in planned {
            outcome.deliveries.push(self.enqueue_delivery(
                delivery_icount,
                frame.frame_id,
                delivery_payload,
            ));
        }

        Ok(outcome)
    }

    /// Resolves one emitted frame, drawing its faults from the seeded RNG.
    ///
    /// Identical to [`NetLink::emit`] except the [`FrameDraws`] are produced by the
    /// seeded per-device RNG in the fixed model order
    /// ([`FrameDraws::from_rng_for_faults`]) rather than injected, and the link's
    /// RNG cursor ([`NetLink::rng_position`]) advances to match. The cursor is
    /// captured in the snapshot so a fork resumes the same draw sequence. The draws
    /// are taken before any early-out so the cursor stays aligned whether or not
    /// the frame is lost.
    ///
    /// # Errors
    ///
    /// Same as [`NetLink::emit`].
    pub fn emit_from_rng(
        &mut self,
        frame: &Frame,
        rng: &mut DeviceRng,
        policy: PastDeliveryPolicy,
    ) -> Result<ResolveOutcome, DeviceError> {
        let (outcome, _draws) = self.emit_with_rng_draws(frame, rng, policy)?;
        Ok(outcome)
    }

    /// Resolves one emitted frame from the seeded RNG and returns the consumed draws.
    ///
    /// This is the recording-friendly twin of [`NetLink::emit_from_rng`]: it
    /// draws the frame's [`FrameDraws`] from `rng`, resolves the frame through
    /// [`NetLink::emit`], advances [`NetLink::rng_position`], and returns both the
    /// [`ResolveOutcome`] and the raw draws. The engine uses this to record the
    /// same draw stream as engine `RngDraw` decisions without re-deriving link
    /// effect choices from the final payload.
    ///
    /// # Errors
    ///
    /// Same as [`NetLink::emit`].
    pub fn emit_with_rng_draws(
        &mut self,
        frame: &Frame,
        rng: &mut DeviceRng,
        policy: PastDeliveryPolicy,
    ) -> Result<(ResolveOutcome, FrameDraws), DeviceError> {
        let draws = FrameDraws::from_rng_for_faults(rng, &self.faults);
        let outcome = self.emit(frame, &draws, policy)?;
        self.rng_position = rng.position();
        Ok((outcome, draws))
    }

    /// Resolves one frame from its event-keyed draws on a shared link stream.
    ///
    /// `rng` was opened for this frame alone ([`DeviceRng::for_event`]), so its
    /// values do not depend on other frames. The link's cursor still advances
    /// from `cursor` by the number of draws consumed, keeping
    /// [`NetLink::rng_position`] a count of draws taken on the logical stream.
    ///
    /// # Errors
    ///
    /// Same as [`NetLink::emit`].
    pub fn emit_with_event_rng_draws(
        &mut self,
        frame: &Frame,
        rng: &mut DeviceRng,
        cursor: u64,
        policy: PastDeliveryPolicy,
    ) -> Result<(ResolveOutcome, FrameDraws), DeviceError> {
        let draws = FrameDraws::from_rng_for_faults(rng, &self.faults);
        let outcome = self.emit(frame, &draws, policy)?;
        self.rng_position = cursor.saturating_add(rng.position());
        Ok((outcome, draws))
    }

    /// Builds a seeded RNG positioned at this link's captured cursor.
    ///
    /// Opens the link's counter-addressed stream from the engine's decision-RNG
    /// `root_seed` in `domain` for `name` at the captured cursor, so the
    /// returned RNG's next draw is byte-identical to the uninterrupted run's.
    /// The caller supplies the engine root seed and the link's stable stream
    /// domain and name. A link shared by two scheduled directions opens each
    /// frame's draws with [`DeviceRng::for_event`] instead.
    #[must_use]
    pub fn rng(&self, root_seed: u64, domain: &str, name: &str) -> DeviceRng {
        DeviceRng::restore(root_seed, domain, name, self.rng_position)
    }

    /// Enforces that a delivery icount is in the consumer's strict future.
    ///
    /// A delivery at or before the current frontier can never be made visible at
    /// its exact icount; per `policy` the link either fails loudly or clamps up to
    /// `frontier + 1`. Never silently delivers late.
    ///
    /// # Errors
    ///
    /// Returns [`DeviceError::DeliveryReorderedIntoPast`] when `policy` is
    /// [`PastDeliveryPolicy::FailLoud`] and the delivery is not strictly in the
    /// future.
    pub(super) fn guard_future(
        &self,
        delivery_icount: u64,
        policy: PastDeliveryPolicy,
    ) -> Result<u64, DeviceError> {
        let frontier = self.clock.current_icount();
        if delivery_icount > frontier {
            return Ok(delivery_icount);
        }
        match policy {
            PastDeliveryPolicy::FailLoud => Err(DeviceError::DeliveryReorderedIntoPast {
                delivery_icount,
                consumer_frontier: frontier,
            }),
            // Clamp to the next deliverable future icount. `frontier` is below
            // u64::MAX in any real run; saturating keeps it total.
            PastDeliveryPolicy::ClampToFuture => Ok(frontier.saturating_add(1)),
        }
    }

    /// Inserts one delivery into the in-flight queue and returns it.
    ///
    /// Assigns the next per-frame sequence number so coincident deliveries break
    /// ties deterministically by `(delivery_icount, src_node, seq)`. The delivery
    /// is carried as a [`PendingResponse`] over the reused in-flight machinery;
    /// the [`Response`] payload is the (possibly corrupted) frame bytes.
    pub(super) fn enqueue_delivery(
        &mut self,
        delivery_icount: u64,
        frame_id: u32,
        payload: Vec<u8>,
    ) -> Delivery {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let key = FrameDeliveryKey {
            delivery_icount,
            src_node: self.src_node,
            seq,
        };
        let response = Response::new(frame_id, ResponseStatus::Ok, payload.clone());
        self.inflight.insert(PendingResponse::new(key, response));
        Delivery {
            key,
            frame_id,
            payload,
        }
    }
}
