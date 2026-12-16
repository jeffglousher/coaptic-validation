"""Second fixed-throughput control with a gradual, reversible change in release phase."""
import pace_protocol as original
from replay import require

SEED = 0xB3920000
POLICY = dict(original.POLICY,
    id="WIN-PACED-GET-2", seed=SEED,
    procedure=original.POLICY["procedure"]+" For group number g from zero, let d be the distance "
              "in groups to the nearest multiple of 1,024. Delay nominal release by d/512 group periods. "
              "Round the combined target down to nanoseconds. Evaluate each deadline at the next actual "
              "scheduled target. No change in total duration, verified count, barriers, sampling or guard.",
    hypothesis="If launch cadence influences CPU accounting, shifting phase may change the number of windows "
               "with zero ticks and the number clearing the 20-tick floor despite similar cycle counts. "
               "Report both directions of every difference and paired repeat ranges. Keep incomplete and "
               "late windows visible. The first experiment ran before the second. They are not randomized. "
               "Small differences in spacing, token values and host conditions preclude causal attribution.")


def target(index, width):
    require(width in (1, 4) and 0 <= index <= original.COUNT and index % width == 0,
            "invalid phase-control group")
    g = index//width % 1024
    distance = min(g, 1024-g)
    return (index*512+width*distance)*original.SECOND//(original.RATE*512)


def packet(slot, index):
    raw = original.packet(slot, index)
    return raw[:4]+((SEED >> 16) ^ slot).to_bytes(2, "big")+raw[6:]
