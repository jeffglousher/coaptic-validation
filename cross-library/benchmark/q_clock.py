"""Cross-check worker wall-clock birth times against monotonic launch intervals."""
from replay import require


def check_births(pairs):
    # One unknown wall-minus-monotonic offset for the entire cohort.
    # Allow 20 ms per Windows process timestamp for clock quantization.
    slack = 20_000_000
    lower, upper = -10**20, 10**20
    for row, binding in pairs:
        if binding is None:
            continue
        birth = binding["birth_us"] * 1000
        lower = max(lower, birth - row["ready"] - slack)
        upper = min(upper, birth - row["start"] + slack)
        require(lower <= upper, "inconsistent process birth times")
