"""Read the line-oriented libtest output used by the local CoAP test commands."""
from collections import Counter
import re

from replay import require

START = re.compile(r"running (\d+) tests?")
CASE = re.compile(r"test (.+?) \.\.\. (ok|FAILED|ignored)(, .+)?")
END = re.compile(r"test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;"
                 r" 0 measured; \d+ filtered out; finished in \d+(?:\.\d+)?s")
FIELDS = {"ok": "passed", "FAILED": "failed", "ignored": "skipped"}


def parse(text, *, on_output=None):
    """Close each binary at its own trailer before combining any counts."""
    size = owner = None
    units = []
    names = {key: [] for key in FIELDS.values()}
    for line in text.splitlines():
        if line.startswith("running "):
            match = START.fullmatch(line)
            require(match and size is None, "missing or ambiguous Rust test start")
            size = int(match[1])
            rows = {}
            owners = set()
            section = None
        elif line.startswith("test result:"):
            match = END.fullmatch(line)
            require(match and size is not None and len(rows) == size, "ambiguous binary result")
            counts = Counter(rows.values())
            require(tuple(counts[k] for k in FIELDS) == tuple(map(int, match.groups()[1:]))
                    and (match[1] == "FAILED") == bool(counts["FAILED"]), "per-binary Rust verdict")
            units.append({key: counts[status] for status, key in FIELDS.items()})
            for name, status in rows.items():
                names[FIELDS[status]].append(name)
            size = owner = None
        elif line.startswith("test ") and " ... " in line:
            match = CASE.fullmatch(line)
            require(size is not None and section is None and match and match[1] not in rows and
                    " ... " not in match[1] and
                    (not match[3] or match[2] == "ignored"), "ambiguous Rust test verdict")
            rows[match[1]] = match[2]
        elif on_output is not None:
            if line.startswith("---- "):
                marker = re.fullmatch(r"---- (.+) stdout ----", line)
                require(size is not None and section is not None and marker and
                        rows.get(marker[1]) == section and marker[1] not in owners,
                        "ambiguous Rust stdout owner")
                owner = marker[1]
                owners.add(owner)
            elif line in ("successes:", "failures:"):
                require(size is not None and len(rows) == size, "early Rust output section")
                section = "ok" if line == "successes:" else "FAILED"
                owner = None
            else:
                on_output(owner, line)
    require(size is None and units, "missing Rust binary result")
    return names, units


def rust_units(text):
    return parse(text)[1]
