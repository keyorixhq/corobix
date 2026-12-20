# resguard invariants

Standard library only, own go.mod (`github.com/keyorixhq/fuzz-harness/resguard`). Used
by fuzz targets of this repo through a `replace` directive; no `internal`, no keyorix or
dashdiag imports. Run `go test ./...` and `bash redproof.sh` in this directory.

1. **Unmeasured is not zero.** A meter that was not sampled for an input (off-cadence
   allocation, a window shared with another input) is skipped by `Budget.Check`; it is
   never read as a measured 0 that would pass every budget. (`TestUnsampledMeterIsSkippedNotZero`)
2. **Live heap is a per-input delta.** `Cost.LiveHeap` = post-GC heap after the input minus
   post-GC heap before it. The absolute value (`LiveHeapAbs`) feeds `Drift` only.
   (`TestLiveHeapIsPerInputDelta`)
3. **RESGUARD-PAR-1: measurement is serialised.** Allocation and live-heap meters are
   whole-process deltas, so every `Probe.Measure` holds one process-wide lock for its
   window. The wait is bounded; on timeout the input runs unserialised, is marked
   `WindowShared` and its alloc/live-heap meters are left unmeasured (rule 1), so a hung
   input cannot wedge the target. (`TestConcurrent*`, `TestStuckWindowDoesNotWedgeLaterInputs`)
4. **Budget = p99 x factor of the calibration corpus**, a slope (`Floor + PerByte*N`) for
   parsers or an absolute ceiling (`AbsMax`) for decompression-shaped targets; the
   per-byte slope is capped by `MaxBytesPerInputByte`. A budget file without a positive
   factor is refused by `LoadBudget` (it would disarm every slope meter).
   (`TestBudgetJSONRoundTripAndFactorGuard`, `TestMaxBytesPerInputByteCapsSlope`)
5. **Drift** needs a sustained run-up over a warmup window; benign churn must not fire.
   (`TestPlantedGrowingHeapFailsDrift`, `TestPlantedFDLeakFailsDrift`, `TestBenignFDChurnPassesDrift`,
   `TestSteadyHeapPassesDrift`)
6. **Seams never touch the real world.** `NetMeter` counts dials and fails non-loopback
   ones with `ErrAirGap`; `SleepClock` sums requested sleeps without sleeping; `LogMeter`
   counts bytes and lines.

Every guard has a red proof in `redproof.sh`: the module is copied to a scratch directory,
a defect is planted in the COPY, and the named tests must fail there and pass on the tree.
