"""Adversarial checks for the source review queue."""
from copy import deepcopy
from hashlib import sha256
import unittest
from unittest.mock import patch

import requirement_language as language
import source_view


class LanguageTests(unittest.TestCase):
    def test_methods_rate_limit_and_proxy(self):
        data = language.current()
        for doc,n in (("8132",11),("8516",4),("8768",16)):
            rows = [r for r in language.records(data) if r["document"]=="RFC"+doc]
            self.assertEqual(len(rows),n+11)
            self.assertEqual(sum(r["review"]=="Terminology" for r in rows),11)
            self.assertFalse(any(r["review"]=="Unreviewed reference" for r in rows))
        for marker,phrase in (("8132-379-1","Content-Format"),("8132-538-1","atomically"),
                              ("8516-161-1","similar requests"),("8768-138-1","4.00"),
                              ("8768-190-1","Stop forwarding"),("8768-192-1","5.08")):
            self.assertIn(phrase,data["readings"][marker]["expectation"])
        extra = {(r["section"],r["first"]):r["expectation"] for r in data["context"]}
        self.assertIn("cache key",extra["8132/2",300])
        self.assertIn("60 seconds",extra["8516/4",162])
        self.assertIn("HTTP 508",extra["8768/5",244])

    def test_echo_purpose_and_errata(self):
        audit = language.current()
        rows = {r["marker"]:r for r in language.records(audit) if r["document"] == "RFC9175"}
        self.assertFalse(any(r["review"] == "Unreviewed reference" for r in rows.values()))
        self.assertEqual(sum(r["review"] == "Terminology" for r in rows.values()),11)
        for pos,fragment in (("251","opaque"), ("267","Inner"), ("289","Stop"), ("315","issuing endpoint"),
                             ("410","integrity"), ("414","reachability"), ("444","unsafe"), ("444-2","503"),
                             ("551","piggybacked"), ("1105","request integrity"), ("1125-2","random offset"),
                             ("1127","before"), ("1200","link requests"), ("1402","client address")):
            key="9175-"+pos+("" if "-" in pos else "-1")
            self.assertIn(fragment,rows[key]["interpretation"])
        self.assertIn("9031", rows["9175-418-1"]["limitations"])
        self.assertFalse(rows["9175-418-1"]["verified_correction"])
        passages = {r["first"]:r for r in audit["context"] if r["section"].startswith("9175/")}
        self.assertIn("1–40",passages[234]["expectation"])
        self.assertIn("Reported",passages[467]["boundary"])
        self.assertIn("non-OSCORE",rows["9175-315-1"]["limitations"])
        self.assertIn("never as a separate",rows["9175-551-1"]["interpretation"])
        self.assertIn("Empty ACK",rows["9175-551-1"]["limitations"])
        self.assertIn("forgery",passages[609]["expectation"])
        self.assertIn("strongest",passages[638]["expectation"])
        self.assertIn("aliveness",passages[1406]["boundary"])

    def test_no_response_scope_and_oscore(self):
        audit = language.current()
        rows = {r["marker"]:r for r in language.records(audit) if r["document"]=="RFC7967" or
                (r["document"]=="RFC8613" and r["section"]=="4.1.3.6")}
        self.assertEqual(len(rows),39)
        self.assertFalse(any(r["review"]=="Unreviewed reference" for r in rows.values()))
        self.assertEqual(sum(r["review"]=="Terminology" for r in rows.values()),10)
        self.assertEqual(rows["7967-421-1"]["review"],"Method guidance")
        for key,text in (("7967-160-1","may omit"),("7967-300-1","outside"),("7967-307-1","Override"),
                         ("7967-493-1","NON_LIFETIME"),("7967-530-1","exceed"),("7967-551-1","RTT"),
                         ("7967-577-1","Cache"),("7967-577-2","Transmission"),("7967-604-1","expires"),
                         ("8613-1302-1","Inner"),("8613-1302-2","processing"),("8613-1304-1","omit"),
                         ("8613-1304-2","Ignore"),("8613-1305-1","Inner is 26"),("8613-1307-1","discard")):
            self.assertIn(text,rows[key]["interpretation"])
        passages = {r["first"]:r for r in audit["context"] if r["section"].startswith("7967/")}
        self.assertIn("258",passages[237]["expectation"])
        self.assertIn("Silence",passages[362]["expectation"])
        self.assertIn("26",passages[343]["expectation"])

    def test_full_phrases(self):
        data=language.current()
        rows={r["marker"]:r for r in language.records(data)}
        self.assertEqual(sum(r["literal"]!=r["phrase"] for r in rows.values()),495)
        self.assertEqual(sum(r["not_line"] not in (None,r["line"]) for r in rows.values()),21)
        self.assertEqual(rows["6282-921-1"]["phrase"],"MUST NOT")
        self.assertEqual(rows["7252-1160-1"]["not_line"],1161)
        self.assertEqual(rows["9147-891-1"]["phrase"],"NOT RECOMMENDED")
        self.assertEqual(rows["9147-891-1"]["not_line"],890)
        self.assertEqual(language.negation(["SHALL", "  NOT"],1,1,"SHALL"),2)
        self.assertIsNone(language.negation(["MUST NOTIFY"],1,1,"MUST"))
        self.assertIsNone(language.negation(["CANNOT RECOMMENDED"],1,8,"RECOMMENDED"))
        self.assertIsNone(language.negation(["MUST", "", "NOT"],1,1,"MUST"))
        self.assertEqual(language.negation(["NOT RECOMMENDED"],1,5,"RECOMMENDED"),1)
        data["negative_lines"].pop("6282-921-1")
        with self.assertRaisesRegex(ValueError,"changed requirement review"):
            language.check(data)

    def test_occurrences(self):
        data = language.current()
        rows = list(language.records(data))
        keys = {r["marker"]:r for r in rows}
        self.assertEqual(len(rows), len(keys))
        self.assertEqual(len(keys), 2831)
        self.assertEqual(sum(r["review"] != "Unreviewed reference" for r in rows), len(data["readings"]))
        for key, text in [("7252-1249-1","Empty NON"), ("7252-1249-2","Never acknowledge")]:
            self.assertEqual(keys[key]["literal"], "MUST")
            self.assertIn(text,keys[key]["interpretation"])
        self.assertLess(keys["7252-1249-1"]["column"], keys["7252-1249-2"]["column"])
        self.assertEqual(len(data["readings"]),len(rows))
        self.assertTrue(all(r["role"] and r["interpretation"] and r["limitations"] for r in rows))
        self.assertEqual("Non-proxy server", keys["7252-2053-1"]["role"])
        self.assertEqual("4949", keys["7252-3180-1"]["verified_correction"])
        self.assertEqual("5078", keys["7252-3597-1"]["verified_correction"])

    def test_observe_scope(self):
        data=language.current()
        rows={r["marker"]:r for r in language.records(data) if r["document"]=="RFC7641"}
        self.assertEqual(len(rows),81)
        self.assertEqual(sum(r["review"]=="Terminology" for r in rows.values()),10)
        self.assertTrue(all(r["review"]!="Unreviewed reference" for r in rows.values()))
        self.assertNotEqual(rows["7641-1132-1"]["role"],rows["7641-1132-2"]["role"])
        self.assertIn("unrecognized",rows["7641-687-1"]["interpretation"])
        self.assertIn("128",rows["7641-634-1"]["limitations"])
        self.assertIn("NSTART",rows["7641-981-1"]["interpretation"])
        self.assertIn("epoch",rows["7641-1187-1"]["interpretation"])
        self.assertIn("as lost",rows["7641-940-1"]["limitations"])
        self.assertIn("unchanged",rows["7641-870-1"]["limitations"])
        self.assertEqual({626,879,943,1171} - {r["first"] for r in data["context"]
                         if r["section"].startswith("7641/")},set())
        self.assertTrue(any(r["section"]=="7641/4.5.2" for r in data["context"]))

    def test_base_and_congestion(self):
        audit=language.current()
        readings=audit["readings"]
        for row in language.records(audit):
            if row["document"]=="RFC7252" and (row["section"].split(".")[0] in {"1","2","3","4"} or
                                               row["section"] in ("5.1","5.2.1")):
                self.assertNotEqual(row["review"],"Unreviewed reference",row["marker"])
        self.assertIn("8974",readings["7252-879-2"]["boundary"])
        self.assertIn("leading zero",readings["7252-1060-1"]["expectation"])
        self.assertIn("NSTART",readings["7252-1438-1"]["expectation"])
        self.assertIn("PROBING_RATE",readings["7252-1466-1"]["expectation"])
        self.assertIn("CORE_11",readings["7252-1813-1"]["boundary"])

    def test_methods_and_cache(self):
        audit=language.current()
        readings=audit["readings"]
        for row in language.records(audit):
            if row["document"]=="RFC7252" and row["section"].startswith("5."):
                self.assertNotEqual(row["review"],"Unreviewed reference",row["marker"])
        self.assertEqual(readings["7252-2324-1"]["correction"],"4948")
        self.assertIn("payload",readings["7252-2324-1"]["expectation"])
        self.assertIsNone(readings["7252-2495-1"]["correction"])
        self.assertIn("9245 is reported",readings["7252-2495-1"]["boundary"])
        self.assertIn("4.12",readings["7252-3209-1"]["expectation"])
        self.assertIn("4.06",readings["7252-3062-1"]["expectation"])
        self.assertIn("CORE_23",readings["7252-3234-1"]["boundary"])
        for line,phrase in [(2629,"deletion by POST"),(3016,"timeout"),(3062,"supported text"),
                            (3213,"CMID4")]:
            self.assertIn(phrase,readings[f"7252-{line}-1"]["boundary"])
        extra={r["first"]:r["expectation"] for r in audit["context"] if r["section"].startswith("7252/5.")}
        for line,phrase in [(2377,"invalidates"),(2701,"2.01"),(2711,"2.02"),(2737,"2.04"),
                            (2759,"2.05"),(2772,"cannot be validated"),(2847,"cannot be validated"),
                            (3127,"echo"),(3204,"normally"),(3244,"never")]:
            self.assertIn(phrase,extra[line])

    def test_updated_group_profile(self):
        audit=language.current()
        for row in language.records(audit):
            doc=row["document"]
            section=row["section"].split(".")
            if (doc=="RFC7252" and section[0] in {"6","7","8"} or
                    doc=="RFC10020" and section[:2] in (["3","1"],["3","2"],["3","6"],["3","7"])):
                self.assertNotEqual(row["review"],"Unreviewed reference",row["marker"])
        readings=audit["readings"]
        self.assertEqual(readings["7252-3731-1"]["kind"],"Updated rule")
        self.assertEqual(readings["10020-1513-1"]["kind"],"Quoted earlier rule")
        self.assertIn("GET or FETCH",readings["10020-1522-1"]["expectation"])
        self.assertIn("every member",readings["10020-1490-1"]["expectation"])
        self.assertIn("strictly longer",readings["10020-1362-1"]["expectation"])
        self.assertIn("random time",readings["7252-3670-2"]["expectation"])
        self.assertIn("5683",readings["7252-3551-1"]["expectation"])
        passages={(r["section"].split("/")[0],r["first"]):r for r in audit["context"]}
        self.assertEqual(len(passages),len(audit["context"]))
        self.assertIn("6.5 seconds",passages["10020",1948]["expectation"])
        self.assertIn("before decoding",passages["7252",3442]["expectation"])

    def test_strict_group_token_bounds(self):
        from group_readings import token_reuse_allowed as allowed
        for delay in (0,6500,10000,250000):
            for elapsed in (245000,247000,250000):
                self.assertFalse(allowed(elapsed+delay,delay))
            self.assertTrue(allowed(250001+delay,delay))
            self.assertFalse(allowed(247000+delay,delay,timers=(145000,100000)))
            self.assertFalse(allowed(400000+delay,delay,timers=(300000,100000)))
            self.assertTrue(allowed(400001+delay,delay,timers=(300000,100000)))
        for wrong in (None,-1,True,2.3):
            with self.assertRaises(ValueError):
                allowed(300000,wrong)
        audit=language.current()
        self.assertIn("Proxy freshness",audit["readings"]["10020-1490-1"]["boundary"])
        self.assertIn("later notifications",audit["readings"]["10020-2055-1"]["expectation"])
        self.assertIn("configured",next(r["expectation"] for r in audit["context"]
            if r["section"]=="10020/3.6.1" and r["first"]==1948))

    def test_base_security_proxy_and_registration_scopes(self):
        audit=language.current()
        for row in language.records(audit):
            if row["document"] in ("RFC7252","RFC9876"):
                self.assertNotEqual(row["review"],"Unreviewed reference",row["marker"])
        readings=audit["readings"]
        for line,phrase in [("3938-1","session"),("3938-2","epoch"),("3959-1","PSK_WITH"),
                            ("3991-1","ECDHE_ECDSA"),("4046-1","sha-256-120"),("4115-1","absent"),
                            ("4229-1","freshness"),("4340-1","freshness"),("4511-1","equivalent")]:
            self.assertIn(phrase,readings["7252-"+line]["expectation"])
        self.assertIsNone(readings["7252-5135-1"]["correction"])
        self.assertEqual(readings["7252-5135-1"]["kind"],"Replaced registry")
        self.assertIn("9876-245-1",readings["7252-5135-1"]["boundary"])
        self.assertIn("4.01 with Echo",readings["9175-667-1"]["expectation"])
        self.assertIn("9175-667-1",readings["7252-4557-1"]["boundary"])
        for line in (4227,4228,4338,4339):
            scope=readings[f"7252-{line}-1"]["boundary"]
            self.assertIn("2.03",scope)
            self.assertIn("OSCORE",scope)
        for line in (4229,4340):
            scope=readings[f"7252-{line}-1"]["boundary"]
            self.assertNotIn("transfer only",scope)
            self.assertIn("validation",scope)
        self.assertIn("Include payloadless 2.03",readings["7252-4229-1"]["boundary"])
        self.assertIn("60 s",readings["7252-4229-1"]["boundary"])
        self.assertIn("Omit CoAP Content-Format",readings["8613-2656-1"]["expectation"])
        for section,term in [("8613/11.2","AA"),("8613/11.3","AA"),("7252/9.1.1","mutual"),
                             ("7252/9.1.3.2","SHA-256/ECDSA"),("7252/11.2","access controls"),
                             ("7252/12.3","4954")]:
            self.assertTrue(any(r["section"]==section and term in r["expectation"] for r in audit["context"]))
        self.assertIn("65000",readings["9876-245-1"]["expectation"])
        self.assertTrue(any(r["section"]=="9876/4.3" and "64998" in r["expectation"] for r in audit["context"]))
        self.assertTrue(any(r["section"]=="7252/9" and "RawPublicKey" in r["expectation"] for r in audit["context"]))

    def test_discovery_scope(self):
        audit=language.current()
        rows=[r for r in language.records(audit) if r["document"]=="RFC6690"]
        self.assertEqual(len(rows),36)
        self.assertFalse(any(r["review"]=="Unreviewed reference" for r in rows))
        refs=audit["readings"]
        self.assertEqual(refs["7252-3597-1"]["correction"],"5078")
        self.assertEqual(refs["6690-922-1"]["kind"],"Repeated guidance")
        self.assertIn("5683",refs["6690-571-1"]["boundary"])
        self.assertIn("5684",refs["10020-1615-1"]["expectation"])
        for line,term in [(571,"default port"),(652,"separate"),(656,"unicast"),(661,"multicast"),
                          (546,"large"),(481,"automatically"),(483,"strings")]:
            self.assertIn(term,refs[f"6690-{line}-1"]["expectation"])
        for start,term in [(374,"nonempty"),(630,"existing"),(573,"zero-length"),(366,"commas")]:
            self.assertTrue(any(p["section"].startswith("6690/") and p["first"]==start
                                and term in p["expectation"] for p in audit["context"]))

    def test_delivery_context(self):
        data = language.current()
        rows = [r for r in language.records(data) if r["document"]=="RFC7252" and r["section"] in ("4.4","4.5","4.6")]
        self.assertEqual(len(rows),11)
        self.assertTrue(all(r["review"]=="Scoped interpretation" for r in rows))
        self.assertIn("5429",data["readings"]["7252-1324-1"]["boundary"])
        self.assertIn("idempotent",data["readings"]["7252-1336-1"]["expectation"])
        self.assertIn("MTU",data["readings"]["7252-1385-1"]["expectation"])
        self.assertTrue(any(r["first"]==1183 and r["last"]==1189 and r["section"]=="7252/4.2"
                            for r in data["context"]))

    def test_binding_update_and_echo(self):
        audit=language.current()
        readings=audit["readings"]
        self.assertIn("rejected",readings["7252-1915-1"]["boundary"])
        self.assertIn("inconclusive",readings["7252-1956-1"]["boundary"])
        self.assertEqual(readings["9175-1025-2"]["kind"],"Background")
        self.assertIn("Unprotected UDP",readings["9175-1049-1"]["boundary"])
        self.assertEqual(sum(r["section"]=="9175/5.1" for r in audit["context"]),3)
        self.assertIn("rekeyed",readings["9175-1055-1"]["expectation"])
        self.assertIn("separate",readings["7252-1958-1"]["expectation"])
        self.assertTrue(all(r["review"]!="Unreviewed reference" for r in language.records(audit)
                            if r["document"]=="RFC7252" and r["section"].startswith("5.3")))

    def test_extended_token_marker_scope(self):
        audit=language.current()
        markers={r["marker"]:r for r in language.records(audit) if r["document"]=="RFC8974"}
        self.assertEqual(len(markers),39)
        for line in (573,598):
            self.assertEqual(markers[f"8974-{line}-1"]["review"],"Repeated guidance")
        self.assertIn("If advertised",markers["8974-258-1"]["interpretation"])
        self.assertIn("full token",markers["8974-346-1"]["interpretation"])
        self.assertEqual(sum(r["review"]=="Terminology" for r in markers.values()),11)
        self.assertEqual(markers["8974-298-1"]["phrase"],"REQUIRED")
        self.assertEqual(markers["8974-304-1"]["phrase"],"RECOMMENDED")
        self.assertNotEqual(markers["8974-298-1"]["interpretation"],markers["8974-304-1"]["interpretation"])
        ranges={r["first"]:r for r in audit["context"] if r["section"].startswith("8974/")}
        self.assertEqual(len(ranges),47)
        self.assertIn("1,800",ranges[333]["expectation"])
        self.assertIn("example",ranges[325]["boundary"])
        self.assertIn("Reset",ranges[354]["boundary"])
        self.assertIn("WebSocket",ranges[903]["boundary"])
        self.assertTrue(all(r["review"]!="Unreviewed reference" for r in markers.values()))
        self.assertNotEqual(markers["8974-204-1"]["role"],markers["8974-204-2"]["role"])
        self.assertIn("reliable transports",markers["8974-269-1"]["limitations"])
        self.assertIn("state",markers["8974-449-1"]["interpretation"])

    def test_request_tag_conditions(self):
        audit=language.current()
        markers={r["marker"]:r for r in language.records(audit) if r["document"]=="RFC9175"
                 and r["section"].startswith("3.")}
        self.assertEqual(len(markers),11)
        self.assertTrue(all(r["review"]=="Scoped interpretation" for r in markers.values()))
        self.assertIn("Never put",markers["9175-834-1"]["interpretation"])
        self.assertIn("Empty ACK",markers["9175-863-1"]["limitations"])
        passages=[r for r in audit["context"] if r["section"]=="9175/1.1" or r["section"].startswith("9175/3.")]
        self.assertEqual(len(passages),9)
        self.assertTrue(any("active matchable" in r["expectation"] for r in passages))
        self.assertTrue(any("different Request-Tag lists" in r["expectation"] for r in passages))

    def test_qblock_positions_and_roles(self):
        doc = language.current()
        rows = {r["marker"]:r for r in language.records(doc) if r["document"]=="RFC9177"}
        self.assertEqual(len(rows),101)
        self.assertEqual(sum(r["review"]=="Terminology" for r in rows.values()),11)
        self.assertFalse(any(r["review"].startswith("Unreviewed") for r in rows.values()))
        for key,phrase in [("385","both Q-Block"),("436","missing-block"),
                           ("600","4.00"),("605","4.02"),("662-2","duplicate"),
                           ("691","at most once"),("795","Omit Observe"),
                           ("804","exact"),("810","Size2"),("821","multicast"),
                           ("843","duplicate"),("862","CBOR Sequence"),("981","one second"),
                           ("1060","Continue"),("1196","complete body"),("1725","NoSec")]:
            marker = "9177-"+key+("" if "-" in key else "-1")
            self.assertIn(phrase,rows[marker]["interpretation"])
        extra = {r["first"]:r for r in doc["context"] if r["section"].startswith("9177/")}
        self.assertEqual(len(extra),30)
        self.assertIn("Q-Block2",extra[289]["expectation"])
        self.assertIn("Content-Format",extra[372]["expectation"])
        self.assertIn("247",extra[1013]["expectation"])
        self.assertIn("fresh tag",extra[1180]["expectation"])
        self.assertIn("272",extra[1803]["expectation"])
        self.assertIn("suffix",extra[670]["expectation"])
        self.assertIn("whole body",extra[1033]["expectation"])

    def test_blockwise_language(self):
        rows = {r["marker"]:r for r in language.records(language.current()) if r["document"]=="RFC7959"}
        self.assertFalse(any(r["review"] == "Unreviewed reference" for r in rows.values()))
        passages = {r["first"]:r for r in language.current()["context"] if r["section"].startswith("7959/")}
        self.assertIn("no specified size",passages[529]["expectation"])
        self.assertIn("estimate",passages[1637]["expectation"])
        combined, = [r for r in language.current()["context"] if r["section"] == "7959/2.7"]
        self.assertIn("only for an atomic upload",combined["boundary"])
        self.assertEqual(sum(r["review"] == "Terminology" for r in rows.values()),11)
        self.assertEqual(rows["7959-1993-1"]["section"],"Acknowledgements")
        self.assertEqual(rows["7959-1994-1"]["review"],"Editorial")
        self.assertIn("final assembly",rows["7959-770-1"]["interpretation"])
        self.assertIn("may",rows["7959-770-2"]["interpretation"])
        self.assertIn("smaller",rows["7959-662-1"]["interpretation"])
        self.assertNotEqual(rows["7959-656-1"]["role"],rows["7959-657-1"]["role"])

    def test_reliable_transport_problem_and_registry_boundaries(self):
        audit=language.current()
        for doc,count in (("8323",60),("9290",19),("9423",14)):
            rows=[r for r in language.records(audit) if r["document"]=="RFC"+doc]
            self.assertEqual(len(rows),count)
            self.assertEqual(sum(r["review"]=="Terminology" for r in rows),11)
            self.assertFalse(any(r["review"]=="Unreviewed reference" for r in rows))
        refs=audit["readings"]
        for marker,fragment in (("8323-594-1","without waiting"),("8323-596-1","May wait"),
                                ("8323-849-1","zero"),("8323-1106-1","identical token"),
                                ("8323-1191-1","Avoid"),("8323-1535-1","Ignore"),
                                ("8323-1593-1","Explicitly"),("8323-1600-1","timeout"),
                                ("8323-1716-1","absent"),("8323-1723-1","no_application_protocol"),
                                ("9290-238-1","at generation"),("9290-282-1","unknown attributes"),
                                ("9290-389-1","Never dereference"),("9423-247-1","A-flagged")):
            self.assertIn(fragment,refs[marker]["expectation"])
        self.assertEqual(refs["9423-247-1"]["kind"],"Registry rule")
        self.assertEqual(refs["9290-340-1"]["kind"],"Quoted earlier rule")
        self.assertEqual(refs["8323-985-1"]["kind"],"Repeated guidance")
        passages={(r["section"],r["first"]):r["expectation"] for r in audit["context"]}
        self.assertIn("withdraws",passages["8323/5.3.2",1071])
        self.assertIn("1024",passages["8323/6",1407])
        self.assertIn("132",passages["9290/2",242])
        self.assertIn("at least two",passages["9290/3.1.1",316])
        self.assertIn("lowercase",passages["9423/2.2",152])

    def test_cbor_profiles_and_corrections(self):
        audit=language.current()
        rows=[r for r in language.records(audit) if r["document"]=="RFC8949"]
        self.assertEqual(len(rows),45)
        self.assertFalse(any(r["review"]=="Unreviewed reference" for r in rows))
        for line,phrase in ((431,"floating zero"),(869,"below 32"),(1098,"leading zero"),
                            (1145,"exponent"),(1398,"65535"),(1416,"lexicographic"),
                            (1540,"lengths first"),(1669,"unchanged"),(1878,"permutations")):
            self.assertIn(phrase,audit["readings"][f"8949-{line}-1"]["expectation"])
        refs={r["first"]:r for r in audit["context"] if r["section"].startswith("8949/")}
        self.assertIn("equal sign bits",refs[1906]["expectation"])
        self.assertIn("Reported 9408",refs[333]["boundary"])
        self.assertIn("9409",refs[1081]["boundary"])

    def test_edhoc_trace_examples(self):
        audit=language.current()
        rows=[r for r in language.records(audit) if r["document"]=="RFC9529"]
        self.assertEqual(len(rows),12)
        self.assertEqual(sum(r["review"]=="Terminology" for r in rows),11)
        self.assertIn("operational secrets",audit["readings"]["9529-2735-1"]["expectation"])
        self.assertEqual(sum(r["section"].startswith("9529/") for r in audit["context"]),6)

    def test_combined_profile_and_direction(self):
        audit=language.current()
        refs=audit["readings"]
        rows=[r for r in language.records(audit) if r["document"]=="RFC9668"]
        self.assertEqual(len(rows),57)
        extra={r["first"]:r for r in audit["context"] if r["section"].startswith("9668/")}
        self.assertEqual(len(extra),37)
        self.assertIn("non-normative",extra[153]["expectation"])
        self.assertIn("After message 2",extra[297]["expectation"])
        self.assertIn("compose message 3 before",extra[297]["boundary"])
        self.assertIn("46-byte",extra[661]["expectation"])
        self.assertFalse(any(r["review"]=="Unreviewed reference" for r in rows))
        for pos,phrase in (("389-1","empty"),("389-2","Ignore"),("514-1","non-first"),
                           ("523-1","exceeds"),("553-1","4.00"),("619-1","Do not install"),
                           ("720-1","distinct from the current C_I"),("743-1","abort"),
                           ("766-1","mandatory"),("864-1","without a value"),("865-1","Ignore"),
                           ("852-1","integer-looking"),("931-1","same access-control")):
            self.assertIn(phrase,refs["9668-"+pos]["expectation"])
        self.assertEqual(refs["9668-1025-1"]["kind"],"Registry rule")
        self.assertEqual(refs["9668-894-1"]["kind"],"Repeated guidance")

    def test_current_and_obsolete_groups(self):
        audit=language.current()
        rows=list(language.records(audit))
        for name,count in (("RFC10020",100),("RFC7390",38)):
            selected=[row for row in rows if row["document"]==name]
            self.assertEqual(len(selected),count)
            self.assertTrue(all(r["role"] for r in selected))
            if name=="RFC7390":
                self.assertTrue(all(r["review"] in ("Terminology","Superseded specification") for r in selected))
        refs=audit["readings"]
        self.assertEqual(refs["10020-2172-1"]["kind"],"Quoted earlier rule")
        self.assertIn("authorized clients",refs["10020-1675-1"]["expectation"])
        for pos,term in ((1738,"Stop"),(1739,"Do not propagate"),(1740,"4.00"),(1742,"diagnostic")):
            entry=refs[f"10020-{pos}-1"]
            self.assertIn(term,entry["expectation"])
            self.assertIn("non-Observe",entry["boundary"])
        context={r["first"]:r for r in audit["context"] if r["section"]=="10020/3.8"}
        self.assertIn("same size",context[2121]["boundary"])
        self.assertIn("smallest",context[2148]["expectation"])
        self.assertIn("unspecified",context[2158]["expectation"])
        self.assertIn("inner option",refs["10020-3041-1"]["expectation"])

    def test_oscore_inner_outer_and_freshness(self):
        audit=language.current()
        rows=[r for r in language.records(audit) if r["document"]=="RFC8613"]
        self.assertEqual(len(rows),188)
        self.assertTrue(all(r["role"] and r["limitations"] for r in rows))
        self.assertEqual(sum(r["review"]=="Terminology" for r in rows),11)
        refs=audit["readings"]
        self.assertIn("before",refs["8613-1105-1"]["expectation"])
        self.assertIn("discard",refs["8613-1137-1"]["expectation"])
        self.assertIn("optional",refs["8613-2034-1"]["expectation"])
        self.assertIn("atomic",refs["8613-2054-1"]["expectation"])
        self.assertIn("active observation",refs["8613-2153-1"]["expectation"])
        self.assertIn("timeout",refs["8613-2251-1"]["boundary"])
        self.assertIn("held",refs["8613-2361-1"]["boundary"])
        self.assertTrue(any("8229" in a["expectation"] and a["section"]=="8613/7.3" for a in audit["context"]))
        for id in ("8229","8230"):
            data=deepcopy(language.errata_review.expanded())
            next(r for r in data["items"] if r["errata_id"]==id)["errata_status_code"]="Reported"
            with self.subTest(erratum=id),patch.object(language.errata_review,"expanded",return_value=data):
                with self.assertRaisesRegex(ValueError,"OSCORE"):
                    language.current()

    def test_oscore_roles_and_limits(self):
        data=language.current()
        for key,part in (("360-2","proxy role"),("426-1","zero-length"),("641-1","SHA-256"),
                         ("961-2","instance order"),("1189-1","FETCH"),("1260-1","empty Inner"),
                         ("1368-1","POST"),("1397-1","CSM"),("1452-1","zero byte"),
                         ("1661-1","version 1"),("2063-1","oldest"),("2107-1","after recovery"),
                         ("2458-1","Ignore"),("2458-2","once"),("2516-1","Do not originate"),
                         ("3216-1","10001"),("3841-2","challenge"),("4082-1","rejection"),
                         ("5138-1","unprotected"),("5166-1","TLS")):
            with self.subTest(position=key):
                self.assertIn(part,data["readings"]["8613-"+key]["expectation"])
        extras={r["first"]:r for r in data["context"] if r["section"].startswith("8613/")}
        self.assertIn("nil",extras[681]["expectation"])
        self.assertIn("new sender sequence",extras[737]["expectation"])
        self.assertIn("lower bound",extras[3835]["expectation"])

    def test_group_oscore_modes_windows_and_generation(self):
        audit=language.current()
        rows={r["marker"]:r for r in language.records(audit) if r["document"]=="RFC10021"}
        self.assertEqual(len(rows),247)
        self.assertEqual(sum(r["review"]=="Scoped interpretation" for r in rows.values()),234)
        for line,text in ((672,"Master Salt"),(1124,"all new"),(1837,"oldest"),(2208,"context changed"),
                          (2373,"unexpected server"),(2777,"Partial IV"),(3228,"every peer"),(3337,"Birth Gid")):
            self.assertIn(text,rows[f"10021-{line}-1"]["interpretation"])
        self.assertEqual(rows["10021-3959-1"]["phrase"],"NOT RECOMMENDED")
        self.assertEqual(rows["10021-2978-1"]["role"],"Link parser")
        self.assertEqual(rows["10021-2978-2"]["role"],"Link publisher")
        extra={r["first"]:r for r in audit["context"] if r["section"].startswith("10021/")}
        self.assertEqual(len(extra),21)
        for pos,text in ((523,"greatest"),(676,"smallest"),(2875,"A128CTR"),(2937,"ECDH-SS")):
            self.assertIn(text,extra[pos]["expectation"])
        data=deepcopy(language.errata_review.expanded())
        data["items"].append({"doc-id":"RFC10021","errata_id":"new"})
        with patch.object(language.errata_review,"expanded",return_value=data):
            with self.assertRaisesRegex(ValueError,"Group OSCORE errata"):
                language.current()

    def test_passage_locations_and_overlaps(self):
        audit=language.current()
        self.assertIn("487 additional passages, 41 overlap",language.summary(audit))
        locations=language.passage_index(audit["context"],audit["markers"])
        self.assertEqual(locations["RFC4861"][854],(858,"3.1"))
        self.assertEqual(locations["RFC6775"][1689],(1695,"6.5.2"))
        self.assertEqual(locations["RFC7250"][737],(752,"7"))
        corpus=["1","1","2","2"]
        language.check_ranges("RFC7252",{1:(2,"1"),3:(4,"2")},corpus,corpus)
        for spans in ({1:(3,"1")},{3:(5,"2")},{1:(2,"2")}):
            with self.assertRaisesRegex(ValueError,"wrong section"):
                language.check_ranges("RFC7252",spans,corpus,corpus)
        with self.assertRaisesRegex(ValueError,"no source text"):
            language.check_ranges("RFC8613",{1:(4,"5.4")},["5.4"]*4,
                                  ["Author   [Page 30]","\f","RFC 8613   OSCORE",""])
        passages=deepcopy(language.extended_nd_readings.context())
        next(r for r in passages if r["first"]==1113)["last"]=1125
        with patch.object(language.extended_nd_readings,"context",return_value=passages):
            with self.assertRaisesRegex(ValueError,"recheck supplemental source ranges"):
                language.current()
        item=audit["context"][0]
        for change in ({},{"first":0},{"last":0},{"section":"1/2"},{"first":True},{"boundary":""},{"role":"  "},{"expectation":"\t"}):
            with self.assertRaises(ValueError):
                language.passage_index([item,dict(item,**change)],audit["markers"])

    def test_blank_keyword_review(self):
        for field in ("role","expectation","boundary","kind"):
            readings=language.review()
            readings["8505-1272-1"][field]="  "
            with patch.object(language,"review",return_value=readings):
                with self.assertRaisesRegex(ValueError,"missing marker review"):
                    language.current()

    def test_complete_keyword_index_does_not_silently_shrink(self):
        for key in ("10021-2208-1","6775-1089-1","8505-2377-1"):
            readings=language.review()
            del readings[key]
            with patch.object(language,"review",return_value=readings):
                with self.assertRaisesRegex(ValueError,"missing marker review"):
                    language.current()

    def test_ipv6_nd_link_and_neighbor_states(self):
        audit=language.current()
        rows={r["marker"]:r for r in language.records(audit) if r["document"]=="RFC4861"}
        self.assertEqual(len(rows),246)
        self.assertEqual(sum(r["review"]=="Scoped interpretation" for r in rows.values()),235)
        self.assertTrue(all(r["role"] and r["limitations"] and not r["verified_correction"]
                            for r in rows.values()))
        for line,text in ((2142,"8 ICMP"),(2174,"16 ICMP"),(3274,"24 ICMP"),(3321,"24 ICMP"),
                          (4097,"40 ICMP"),(3615,"demote REACHABLE"),(3629,"unchanged"),
                          (3873,"unsolicited NA"),(4011,"milliseconds"),(4057,"link-specific")):
            self.assertIn(text,rows[f"4861-{line}-1"]["interpretation"])
        self.assertIn("resolve units",rows["4861-3679-1"]["limitations"])
        self.assertEqual(rows["4861-5118-1"]["review"],"Summary of earlier rules")
        extra={r["first"]:r for r in audit["context"] if r["section"].startswith("4861/")}
        self.assertEqual(len(extra),13)
        for pos,eid in ((460,1595),(2280,3154),(2526,4461),(4450,6983),(4975,2709)):
            self.assertIn(str(eid),extra[pos]["boundary"])
        for eid in ("3367","7939","2709"):
            data=deepcopy(language.errata_review.expanded())
            next(r for r in data["items"] if r["errata_id"]==eid)["errata_status_code"]="Reported"
            with patch.object(language.errata_review,"expanded",return_value=data):
                with self.assertRaisesRegex(ValueError,"IPv6 ND errata"):
                    language.current()

    def test_base_nd_checklists_removals_and_unresolved_code(self):
        audit=language.current()
        rows={r["marker"]:r for r in language.records(audit) if r["document"]=="RFC6775"}
        self.assertEqual(len(rows),167)
        self.assertEqual(sum(r["review"]=="Informative checklist" for r in rows.values()),58)
        self.assertTrue(all(r["role"] and r["limitations"] for r in rows.values()))
        self.assertEqual({k:r["verified_correction"] for k,r in rows.items() if r["verified_correction"]},
                         {"6775-1087-1":"8338","6775-1089-1":"8338"})
        for line in (1087,1089):
            self.assertEqual(rows[f"6775-{line}-1"]["review"],"Removed by verified erratum")
        for line in (1163,2102):
            self.assertIn("Unresolved for nonzero Code",rows[f"6775-{line}-1"]["limitations"])
        for pos,term in (("973-1","compression"),("974-1","decompression"),("1557-1","00"),
                         ("1557-2","01"),("2059-1","tentative"),("2229-1","status zero")):
            self.assertIn(term,rows["6775-"+pos]["interpretation"])
        self.assertEqual([(rows["6775-2817-"+i]["role"],rows["6775-2817-"+i]["phrase"]) for i in "12"],
                         [("6LR deployment","SHOULD"),("6LR implementation","MUST")])
        self.assertEqual(sum(r["section"].startswith("6775/") for r in audit["context"]),15)
        data=deepcopy(language.errata_review.expanded())
        next(r for r in data["items"] if r["errata_id"]=="8338")["section"]="4.2"
        with patch.object(language.errata_review,"expanded",return_value=data):
            with self.assertRaisesRegex(ValueError,"base ND errata"):
                language.current()

    def test_extended_nd_role_scope(self):
        audit=language.current()
        rows={r["marker"]:r for r in language.records(audit) if r["document"]=="RFC8505"}
        self.assertEqual(len(rows),124)
        self.assertEqual(sum(r["review"]=="Non-normative appendix" for r in rows.values()),32)
        self.assertTrue(all(r["role"] and r["limitations"] and not r["verified_correction"]
                            for r in rows.values()))
        for pos,term in (("573-1","status 6"),("972-1","desynchronization"),("1139-1","own link"),
                         ("1379-1","binding"),("1379-2","legacy DAR"),("1492-1","minimum")):
            self.assertIn(term,rows["8505-"+pos]["interpretation"])
        self.assertEqual(rows["8505-2377-1"]["review"],"Non-normative appendix")
        extra={r["first"]:r for r in audit["context"] if r["section"].startswith("8505/")}
        self.assertEqual(len(extra),10)
        self.assertIn("8433",extra[1113]["boundary"])
        self.assertEqual(extra[1113]["last"],1136)
        self.assertEqual(extra[1407]["last"],1415)
        self.assertIn("incremented TID",rows["8505-1272-1"]["interpretation"])
        self.assertIn("saturation (9)",extra[1241]["expectation"])
        self.assertIn("5574 and 8484",extra[1580]["boundary"])
        data=deepcopy(language.errata_review.expanded())
        next(r for r in data["items"] if r["errata_id"]=="5557")["errata_status_code"]="Verified"
        with patch.object(language.errata_review,"expanded",return_value=data):
            with self.assertRaisesRegex(ValueError,"extended ND errata"):
                language.current()

    def test_dtls13_version_epoch_and_flight(self):
        audit=language.current()
        rows={r["marker"]:r for r in language.records(audit) if r["document"]=="RFC9147"}
        self.assertEqual(len(rows),197)
        self.assertEqual(sum(r["review"]=="Terminology" for r in rows.values()),11)
        self.assertTrue(all(r["role"] and r["limitations"] for r in rows.values()))
        self.assertEqual({k:v["verified_correction"] for k,v in rows.items() if v["verified_correction"]},
                         {"9147-549-1":"8100"})
        for pos,term in (("891","NOT RECOMMENDED"),("908","SHOULD NOT"),("1293","MUST NOT"),
                         ("1313","MUST"),("1707","MUST NOT"),("2219","MUST NOT")):
            self.assertEqual(rows["9147-"+pos+"-1"]["phrase"],term)
        for pos,term in (("366","2^48"),("556","Reject"),("785","2^14"),("1112","three times"),
                         ("1315","identical"),("1735","no trailing space"),("2101","union"),
                         ("2259","empty ID"),("2540","AEAD")):
            self.assertIn(term,rows["9147-"+pos+"-1"]["interpretation"])
        self.assertIn("whether replay detection is enabled",rows["9147-850-1"]["limitations"])
        extra={r["first"]:r for r in audit["context"] if r["section"].startswith("9147/")}
        self.assertEqual(len(extra),18)
        for start,term in ((338,"optional"),(518,"8141"),(1187,"8048"),(1868,"8051")):
            self.assertIn(term,extra[start]["boundary"])
        data=deepcopy(language.errata_review.expanded())
        next(r for r in data["items"] if r["errata_id"]=="8107")["errata_status_code"]="Verified"
        with patch.object(language.errata_review,"expanded",return_value=data):
            with self.assertRaisesRegex(ValueError,"DTLS 1.3 errata"):
                language.current()

    def test_edhoc_profiles_and_binding(self):
        audit=language.current()
        rows={r["marker"]:r for r in language.records(audit) if r["document"]=="RFC9528"}
        self.assertEqual(len(rows),172)
        self.assertEqual(sum(r["review"]=="Terminology" for r in rows.values()),11)
        self.assertTrue(all(r["role"] and r["limitations"] for r in rows.values()))
        self.assertTrue(all(not r["verified_correction"] for r in rows.values()))
        for marker,term in (("1789","SHOULD NOT"),("2168","MUST NOT"),("1930","MUST"),("1844","MUST")):
            self.assertEqual(rows["9528-"+marker+"-1"]["phrase"],term)
        self.assertIn("EID 8272",rows["9528-1784-1"]["limitations"])
        self.assertIn("EID 8258",rows["9528-2737-1"]["limitations"])
        self.assertIn("Support and use",rows["9528-1844-2"]["interpretation"])
        self.assertIn("Continuation",rows["9528-1933-1"]["interpretation"])
        self.assertIn("both cipher suites",rows["9528-2219-1"]["interpretation"])
        self.assertIn("Content-Format",rows["9528-3806-1"]["interpretation"])
        extra={r["first"]:r for r in audit["context"] if r["section"].startswith("9528/")}
        self.assertEqual(len(extra),26)
        self.assertIn("empty POST",extra[3741]["expectation"])
        self.assertIn("Content-Format is unnecessary",extra[4325]["expectation"])
        self.assertIn("callback",extra[1674]["boundary"])
        data=deepcopy(language.errata_review.expanded())
        next(r for r in data["items"] if r["errata_id"]=="8258")["errata_status_code"]="Verified"
        with patch.object(language.errata_review,"expanded",return_value=data):
            with self.assertRaisesRegex(ValueError,"EDHOC errata"):
                language.current()

    def test_resource_directory_roles_and_lifetimes(self):
        audit=language.current()
        rows={r["marker"]:r for r in language.records(audit) if r["document"]=="RFC9176"}
        self.assertEqual(len(rows),106)
        self.assertEqual(sum(r["review"]=="Terminology" for r in rows.values()),11)
        self.assertTrue(all(r["role"] and r["limitations"] for r in rows.values()))
        self.assertEqual(rows["9176-1066-1"]["phrase"],"SHOULD NOT")
        self.assertEqual(rows["9176-1128-1"]["phrase"],"MUST NOT")
        self.assertIn("Delete simple",rows["9176-1297-1"]["interpretation"])
        self.assertIn("retaining",rows["9176-1337-1"]["interpretation"])
        self.assertEqual(rows["9176-1571-2"]["phrase"],"MUST")
        self.assertIn("no other method",rows["9176-1571-2"]["interpretation"])
        self.assertIn("opaque",rows["9176-1939-1"]["interpretation"])
        self.assertIn("First Come",rows["9176-2134-1"]["limitations"])
        extra={r["first"]:r for r in audit["context"] if r["section"].startswith("9176/")}
        self.assertEqual(len(extra),21)
        for start,term in [(989,"replace"),(1254,"2.04"),(1273,"2.05"),
                           (1368,"expiry"),(1787,"page"),(1805,"empty"),(3262,"path-absolute")]:
            self.assertIn(term,extra[start]["expectation"])
        data=deepcopy(language.errata_review.expanded())
        data["items"].append({"errata_id":"900000","doc-id":"RFC9176"})
        with patch.object(language.errata_review,"expanded",return_value=data):
            with self.assertRaisesRegex(ValueError,"Resource Directory errata"):
                language.current()

    def test_lowpan_compression_and_fragmentation(self):
        audit=language.current()
        rows=[r for r in language.records(audit) if r["document"] in ("RFC4944","RFC6282")]
        self.assertEqual(len(rows),100)
        self.assertEqual(sum(r["review"]=="Terminology" for r in rows),20)
        self.assertTrue(all(r["role"] and r["limitations"] for r in rows))
        self.assertEqual([(r["marker"],r["verified_correction"]) for r in rows if r["verified_correction"]],
                         [("4944-715-1","6194")])
        refs=audit["readings"]
        self.assertIn("at most 60",refs["4944-685-2"]["expectation"])
        self.assertIn("different size or offset",refs["4944-663-1"]["expectation"])
        self.assertIn("authorization",refs["6282-981-1"]["expectation"])
        self.assertIn("Drop",refs["6282-1032-1"]["expectation"])
        self.assertIn("Do not use LOWPAN_NHC",refs["6282-921-1"]["expectation"])
        self.assertIn("Do not compress",refs["6775-1305-1"]["expectation"])
        self.assertIn("extension",next(r["expectation"] for r in audit["context"]
                                        if r["section"]=="4944/5.1" and r["first"]==499))
        data=deepcopy(language.errata_review.expanded())
        next(r for r in data["items"] if r["errata_id"]=="4814")["errata_status_code"]="Verified"
        with patch.object(language.errata_review,"expanded",return_value=data):
            with self.assertRaisesRegex(ValueError,"link-layer errata"):
                language.current()

    def test_raw_key_and_ecdsa_profiles(self):
        audit=language.current()
        rows=[r for r in language.records(audit) if r["document"] in ("RFC7250","RFC7251")]
        self.assertEqual(len(rows),49)
        self.assertEqual(sum(r["review"]=="Terminology" for r in rows),20)
        self.assertEqual([r["marker"] for r in rows if r["review"]=="Syntax"],["7250-266-1"])
        self.assertTrue(all(r["role"] and r["limitations"] and not r["verified_correction"] for r in rows))
        refs=audit["readings"]
        self.assertIn("configured",refs["7250-408-1"]["expectation"])
        self.assertIn("server credential",refs["7250-414-1"]["boundary"])
        self.assertIn("CertificateRequest",refs["7250-463-1"]["expectation"])
        self.assertIn("omit",refs["7250-472-1"]["expectation"].lower())
        self.assertIn("8422",refs["7251-216-1"]["boundary"])
        self.assertIn("illegal_parameter",refs["7251-275-1"]["expectation"])
        refs={r["section"]:r for r in audit["context"] if r["section"].startswith("7250/")}
        self.assertIn("5013",refs["7250/7"]["boundary"])
        self.assertIn("server-authentication",refs["7250/4.4"]["boundary"])
        data=deepcopy(language.errata_review.expanded())
        next(r for r in data["items"] if r["errata_id"]=="5013")["errata_status_code"]="Verified"
        with patch.object(language.errata_review,"expanded",return_value=data):
            with self.assertRaisesRegex(ValueError,"raw key"):
                language.current()

    def test_dtls12_and_ccm(self):
        audit=language.current()
        rows=[r for r in language.records(audit) if r["document"] in ("RFC6347","RFC6655")]
        self.assertEqual(len(rows),115)
        self.assertTrue(all(r["role"] and r["limitations"] for r in rows))
        self.assertEqual([(r["marker"],r["verified_correction"]) for r in rows if r["verified_correction"]],
                         [("6655-187-1","3761")])
        refs=audit["readings"]
        self.assertIn("optional",refs["6655-187-1"]["boundary"])
        self.assertIn("held",refs["6655-184-1"]["boundary"])
        self.assertIn("Prefer",refs["6347-1396-1"]["expectation"])
        self.assertIn("existing association",refs["6347-1396-2"]["expectation"])
        for n in (887,889,892,907,910):
            self.assertIn("4103",refs[f"6347-{n}-1"]["boundary"])
        self.assertIn("multiple",refs["6347-974-1"]["boundary"])
        self.assertIn("until",refs["6347-479-1"]["expectation"])
        self.assertIn("permitted",refs["6347-1052-2"]["expectation"])
        self.assertIn("one datagram",refs["6347-519-1"]["expectation"])
        self.assertIn("association",refs["6347-1408-1"]["expectation"])
        for id in ("4103","3760","3761"):
            data=deepcopy(language.errata_review.expanded())
            row=next(r for r in data["items"] if r["errata_id"]==id)
            row["errata_status_code"]="Rejected"
            with self.subTest(erratum=id),patch.object(language.errata_review,"expanded",return_value=data):
                with self.assertRaises(ValueError):
                    language.current()

    def test_titles(self):
        for line, section in [("1.1. Requirements Terminology", "1.1"), ("4.2.4.1. Timer Values", "4.2.4.1")]:
            self.assertEqual(language.TITLE.match(line)[1], section)
        self.assertIsNone(language.TITLE.match("1. Protect with         |      request #1      |"))
        keys = {r["marker"]:r for r in language.records(language.current())}
        self.assertEqual(language.TITLE.match("Appendix D: Summary of IsRouter Rules")[1],"D")
        self.assertIsNone(language.TITLE.match("D: message field"))
        self.assertEqual(keys["4861-5118-1"]["section"],"D")
        self.assertEqual(keys["8613-3997-1"]["section"],"B.2")
        self.assertEqual(keys["6347-233-1"]["section"], "1.1")
        self.assertEqual(keys["6347-1332-1"]["section"], "4.2.4.1")

    def test_rejects_wrong_position_and_erratum(self):
        for change in [dict(section="7252/4.2"), dict(correction="5078"), dict(correction="999999")]:
            readings=language.review()
            readings["7252-3180-1"].update(change)
            with patch.object(language, "review", return_value=readings), self.assertRaises(ValueError):
                language.current()
        readings=language.review()
        readings["7252-3180-2"] = readings.pop("7252-3180-1")
        with patch.object(language, "review", return_value=readings), self.assertRaises(ValueError):
            language.current()

    def test_no_replacement_register(self):
        with patch.object(language, "PIN", sha256(b"").hexdigest()), self.assertRaises(ValueError):
            language.current()
        data = language.current()
        data["context"].pop()
        with self.assertRaises(ValueError):
            language.check(data)
        for part in ["markers","readings"]:
            data=deepcopy(language.current())
            data[part].pop(next(iter(data[part])))
            with self.assertRaises(ValueError):
                language.check(data)

    def test_links_and_warning(self):
        data=language.current()
        html=source_view.language_table(data,lambda headings, rows, caption: str(rows))
        self.assertIn('href="requirements.csv"', html)
        self.assertIn('id="marker-7252-3180-1"', html)
        self.assertIn('errata/eid4949', html)
        self.assertIn(language.summary(data),html)
        self.assertIn("without these words",html)
        self.assertNotIn("#appendix-front matter",html)
        self.assertIn("rfc7967.txt\">RFC 7967 Abstract</a>",html)

    def test_source_block_partition(self):
        audit=language.current()
        blocks=language.source_blocks
        rows=list(blocks.rows(audit))
        self.assertEqual(len(rows),1790)
        self.assertEqual(len(list(blocks.totals(rows))),34)
        self.assertEqual(len({r["section_key"] for r in rows}),1790)
        self.assertEqual({(r["document"],r["heading_end"]) for r in rows if r["heading_end"]!=r["heading_line"]},
                         {("RFC7967",831),("RFC8949",3237),("RFC9876",522)})
        self.assertEqual(blocks.summary(audit)[0],["All documents","13,635","1,564","1,088","67","10,916"])
        self.assertEqual([sum(row[k] for row in rows)
                          for k in ("blocks","keyword_only","passage_only","both","unlinked")],
                         [13635,1564,1088,67,10916])
        self.assertEqual({r["section"] for r in rows if r["document"]=="RFC8974" and r["unlinked"]},
                         {"front matter","7.1","7.2","Acknowledgements","Authors' Addresses"})
        for row in rows:
            self.assertEqual(row["keyword_only"]+row["passage_only"]+row["both"]+row["unlinked"],row["blocks"])
            self.assertEqual(len(row["unlinked_lines"].split()),row["unlinked"])
        for change in (False,0.0):
            altered=deepcopy(audit)
            altered["blocks"]["RFC8974"][0][1]=change
            with self.assertRaises(ValueError):
                language.check(altered)
        broken=deepcopy(audit)
        broken["blocks"]["RFC8974"][2][3]=""
        with self.assertRaisesRegex(ValueError,"unlocated annotation"):
            list(blocks.rows(broken))

    def test_source_block_edges(self):
        blocks=language.source_blocks
        lines=["front","1.  Header","first","","second","third","2.  Next","2.1.  Last","body"]
        result=list(blocks.locate(lines,language.TITLE))
        self.assertEqual(result,[["front matter",0,1,"1"],["1",2,6,"3 5-6"],["2",7,7,""],["2.1",8,9,"9"]])
        for bad in ("4-3","2-3","3-7","3-5 4","5 3","3-5 6"):
            with self.assertRaises(ValueError):
                list(blocks.unpack(bad,2,6))
        audit=dict(blocks={"RFC1":result},markers={"RFC1":[["1",3,1,"MUST"],["1",5,1,"SHOULD"]]},
                   context=[dict(section="1/1",first=2,last=3)])
        row=list(blocks.rows(audit))[1]
        self.assertEqual((row["both"],row["keyword_only"],row["unlinked"]),(1,1,0))
        for key in ("blocks","markers"):
            with self.assertRaises(ValueError):
                list(blocks.rows(dict(audit,**{key:{}})))
