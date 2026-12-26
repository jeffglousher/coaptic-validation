"""Windows process observations at the native driver's CPU gates, in bytes."""
from statistics import median


def memory_rows(host):
    groups = {}
    for row in host["rows"]:
        if row["status"] != "PASS":
            continue
        raw = row["raw"]
        ledger = raw["server_resources"]
        if row["server"] == "coaptic-async":
            if (ledger["server_kind"] != row["server"]
                    or ledger["response_exchange"] != row["exchange"]
                    or not 0 < ledger["udp_scratch_bytes"] <= ledger["adapter_inline_bytes"]
                    <= ledger["app_including_adapter_bytes"]
                    or ledger["loop_future_borrowing_app_bytes"] <= 0):
                raise ValueError("inconsistent nested server ledger")
        for endpoint in ("client", "server"):
            before, after = (raw[gate][endpoint]["memory"] for gate in ("before", "after"))
            for sample in (before, after):
                if (any(type(sample[k]) is not int or sample[k] <= 0
                        for k in ("rss", "private", "peak_wset"))
                        or sample["peak_wset"] < sample["rss"]):
                    raise ValueError("invalid Windows memory observation")
            if before["peak_wset"] > after["peak_wset"]:
                raise ValueError("decreasing process high water")
            groups.setdefault((row["case"], row["server"], endpoint), []).append(
                (before["private"], after["private"], after["peak_wset"]))
    for key, samples in groups.items():
        first, last, peak = zip(*samples)
        yield (*key, len(samples), int(median(first)), min(last), int(median(last)), max(last), max(peak))
