"""Fixed source and build controls for this historical experiment."""

PINS = (
    ("41df7b75a38667ab0bb181267b3eb94d7104c0d2", "e8392ef7154c2c634fa1c39678d598d9ff5f2e5a"),
    ("2733735af355543bbe5a339af338837a0f56e86c", "df28d985b98188efac6ab0bf2f4610c55f1f6cc8"),
)


def check(baseline, candidate, stock):
    for build, pins in zip((baseline, candidate), PINS):
        if build["passed"] is not True or tuple(
                build["sources"][name]["commit"] for name in ("core", "suite")) != pins:
            raise ValueError("failed preparation or incorrect source")
    for key in ("harness", "host", "compiler", "cargo", "flags", "tools", "server_manifest_sha256"):
        if baseline[key] != candidate[key]:
            raise ValueError("mismatched " + key)
    if baseline["lock"]["selected_sha256"] != candidate["lock"]["selected_sha256"]:
        raise ValueError("mismatched lock")
    if (stock["commit"] != "851533c3cf63d16984d370ce39d586ecb3694971"
            or stock["source"] != "tools/benchmark/peers/libcoap/server.c"
            or not all(stock[key] for key in ("compiler", "backend", "suite_commit", "sha256"))):
        raise ValueError("incomplete stock build receipt")
