"""Report prerequisites for a reviewed native schedule without assigning endpoint grades."""


def _field(value):
    return isinstance(value, str) and bool(value) and value.isprintable() and value == value.strip()


def _endpoints(row):
    pair = row["role"] == "pair"
    if row["role"] not in ("client", "server", "pair"):
        raise ValueError("unknown scheduled role")
    endpoints = [(row["actor"], row["version"])]
    if pair:
        endpoints.append((row["server"], row["server_version"]))
    elif row["server"] or row["server_version"]:
        raise ValueError("unexpected second endpoint")
    if not all(_field(s) for endpoint in endpoints for s in endpoint):
        raise ValueError("missing endpoint identity")
    return endpoints


def _decode(label, endpoints):
    if not _field(label):
        raise ValueError("invalid native prerequisite")
    matches = []
    for actor, version in endpoints:
        prefix = f"{actor} {version} "
        if label.startswith(prefix):
            matches.append((actor, version, label[len(prefix):]))
    if len(matches) != 1 or not _field(matches[0][2]):
        raise ValueError("missing or ambiguous scheduled build in prerequisite")
    return matches[0]


def check_pending(row):
    """Validate a serialized open position using the same rules as the review."""
    labels = row["missing_native"]
    if not isinstance(labels, list):
        raise ValueError("invalid prerequisite list")
    endpoints = _endpoints(row)
    missing = [_decode(label, endpoints) for label in labels]
    result = pending(row, missing=missing, physical=row["execution"] == "AWAITING HARDWARE")
    if any(row[key] != value for key, value in result.items()):
        raise ValueError("prerequisite fields disagree with review")


def pending(row, *, missing=(), physical=False):
    """Return fields for one open position after source and build review.

    Each missing item is an (implementation, version, capability) tuple from
    that review. The caller binds the exact schedule, build and evidence.
    An adapter error or an unanswered packet cannot establish native absence.
    A physical test requires a native path before equipment becomes relevant.
    """
    if row["disposition"] != "Open" or row["grade"] != "NOT TESTED" or row["exclusion"] is not False:
        raise ValueError("expected an open, ungraded position")
    endpoints = _endpoints(row)
    labels = []
    for item in missing:
        if not isinstance(item, tuple) or len(item) != 3:
            raise ValueError("expected a reviewed prerequisite tuple")
        implementation, version, feature = item
        if (implementation, version) not in endpoints:
            raise ValueError("missing feature attributed to an unscheduled build")
        if not _field(feature):
            raise ValueError("missing feature name")
        label = f"{implementation} {version} {feature}"
        # A label must identify the same build after the report reads it.
        if _decode(label, endpoints) != item:
            raise ValueError("ambiguous prerequisite")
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


def attributed(row):
    """Identify the endpoint that lacks each feature, independent of pair direction."""
    check_pending(row)
    endpoints = _endpoints(row)
    result = []
    for label in row["missing_native"]:
        actor, version, feature = _decode(label, endpoints)
        side = row["role"]
        if side == "pair":
            side = "client" if actor == row["actor"] else "server"
        result.append(dict(implementation=actor, version=version, role=side, feature=feature))
    return result
