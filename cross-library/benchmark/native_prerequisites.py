"""Report prerequisites for a reviewed native schedule without assigning endpoint grades."""


def pending(row, *, missing=(), physical=False):
    """Return fields for one open position after source and build review.

    Each missing item is an (implementation, version, capability) tuple from
    that review. The caller binds the exact schedule, build and evidence.
    An adapter error or an unanswered packet cannot establish native absence.
    A physical test requires a native path before equipment becomes relevant.
    """
    if row["disposition"] != "Open" or row["grade"] != "NOT TESTED" or row["exclusion"] is not False:
        raise ValueError("expected an open, ungraded position")
    pair = row["role"] == "pair"
    if row["role"] not in ("client", "server", "pair"):
        raise ValueError("unknown scheduled role")
    endpoints = [(row["actor"], row["version"])]
    if pair:
        endpoints.append((row["server"], row["server_version"]))
    elif row["server"] or row["server_version"]:
        raise ValueError("unexpected second endpoint")
    if not all(isinstance(s, str) and s and s == s.strip() for endpoint in endpoints for s in endpoint):
        raise ValueError("missing endpoint identity")
    labels = []
    for item in missing:
        if not isinstance(item, tuple) or len(item) != 3:
            raise ValueError("expected a reviewed prerequisite tuple")
        implementation, version, feature = item
        if (implementation, version) not in endpoints:
            raise ValueError("missing feature attributed to an unscheduled build")
        if not isinstance(feature, str) or not feature or feature != feature.strip():
            raise ValueError("missing feature name")
        label = f"{implementation} {version} {feature}"
        if label in labels:
            raise ValueError("duplicate prerequisite")
        labels.append(label)
    if type(physical) is not bool or physical == bool(labels):
        raise ValueError("select either missing native features or a physical test")
    if physical:
        return dict(execution="AWAITING HARDWARE", capability="", testability="PHYSICAL TEST REQUIRED",
                    missing_native=[])
    return dict(execution="BLOCKED", capability="UNIMPLEMENTED", testability="UNTESTABLE",
                missing_native=labels)
