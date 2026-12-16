"""Message exchange and deduplication rules linked to the diagnostic controls."""


def populate(add):
    add("7252/4.4","1324","ACK or Reset recipient","Match message ID and responding endpoint to the sent message.",
        "A matching Empty Reset probes only the positive case. Check wrong sources and IDs independently. "
        "Rejected EID 5429 changes no obligation.")
    def dedup(pos,actor,rule,limit):
        add("7252/4.5",pos,actor,rule,limit)
    con = "Match source endpoint and MID during EXCHANGE_LIFETIME. Consider the conditional relaxation below."
    dedup("1333","CON recipient","Prefer repeating the same ACK or Reset for each duplicate.",con)
    dedup("1335","CON recipient","Prefer processing a duplicate request or response only once.",
          con+" Count application effects separately from reply bytes.")
    dedup("1336","CON recipient","The duplicate rule may be relaxed for idempotent requests or idempotent handling.",
          "Distinguish a test contract requiring one application effect from a general protocol obligation.")
    non = "Identify duplicate NON messages by source endpoint and MID during NON_LIFETIME."
    dedup("1369","NON recipient","Message semantics can permit relaxing the duplicate handling rule.",non)
    dedup("1371","NON recipient","Prefer silently ignoring duplicate NON messages.",non)
    dedup("1372","NON recipient","Prefer processing each request or response only once.",
          non+" A missing reply does not establish the number of effects.")
    add("7252/4.6","1381","UDP sender","Prefer one IP packet without fragmentation. Fit within a single UDP datagram.",
        "Account for lower-layer and security overhead. Host delivery does not demonstrate the actual path MTU.")
    add("7252/4.6","1385","UDP sender","Prefer an IP MTU of 1280 bytes when path MTU is unknown.",
        "1152 message bytes and 1024 payload bytes are suggested bounds when header sizes are also unknown.")


def context():
    return [dict(section="7252/4.2",first=1183,last=1189,role="CON sender",
                 expectation="Cancel transmission on a matching Reset or exhaustion of retries and inform the application of failure.",
                 boundary="An observed Reset write cannot prove reception. Distinguish notification by the library from adapter handling."),
            dict(section="7252/4.4",first=1318,last=1320,role="Message ID generator",
                 expectation="Prefer a randomized starting point for the message ID sequence.",
                 boundary="Deterministic fixture seeds cannot qualify deployed behavior."),
            dict(section="7252/4.5",first=1351,last=1365,role="Constrained server",
                 expectation="Assess the application semantics when considering repeated processing, including short-lived effects.",
                 boundary="The example does not grant a blanket exemption for non-idempotent requests.")]
