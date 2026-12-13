"""Offline Windows C build receipt tests. No downloads, subprocesses or compiler."""
from hashlib import sha256
from pathlib import PureWindowsPath
import subprocess
import unittest
from unittest.mock import patch

import bootstrap_limit as boot


ROOT = PureWindowsPath("C:/suite")
STAGE = PureWindowsPath("D:/stage with spaces")
INPUTS = {boot.LIMIT+"limit-libcoap.c": "1"*64, boot.LIMIT+"CMakeLists.txt": "2"*64}
FILES = {"Release/limit-libcoap.exe": "3"*64, "Release/common-libcoap.exe": "4"*64,
         boot.ARCHIVE: "5"*64}


def fixture():
    lines = [
        "cmake version 4.4.3",
        "-- The C compiler identification is MSVC 19.44.35228.0",
        "-- PACKAGE SOURCE...................851533c",
        "-- CMAKE_C_COMPILER:................C:/build tools/bin/cl.exe",
    ]
    for tool, args in boot.profile_actions(STAGE, ROOT):
        if tool == "lib.exe":
            # The librarian wraps every member after the first onto another line.
            args = args.replace(' "coap-3.dir', '\n  "coap-3.dir').replace('\n  "', ' "', 1)
        lines += (r"  C:\build tools\bin"+"\\"+tool+" "+args).splitlines()
        if tool == "link.exe":
            lines.append("Build succeeded.")
    for file in ("limit-libcoap.exe", "common-libcoap.exe"):
        lines.extend(["$ "+subprocess.list2cmdline([str(STAGE/"Release"/file), "version"]),
                      "libcoap 4.3.5"])
    lines.extend(["Source SHA256 "+"1"*64, "CMake SHA256 "+"2"*64, "Executable SHA256 "+"3"*64,
                  "Common executable SHA256 "+"4"*64,
                  "-- Built stock libcoap "+boot.REVISION+", archive SHA256 "+"5"*64])
    return lines


class SourceBuild(unittest.TestCase):
    def check(self, lines):
        boot.check_log(lines, INPUTS, FILES, STAGE, ROOT)

    def reject(self, old, new):
        lines = fixture()
        edited = [line.replace(old, new) for line in lines]
        self.assertNotEqual(lines, edited)
        with self.assertRaises(ValueError):
            self.check(edited)

    def test_profile_matches_recorded_actions(self):
        lines = fixture()
        self.check(lines)
        # Independently derived from the observed six tool invocations with
        # only checkout and stage roots substituted and object lines joined.
        text = "\n".join(tool+" "+args for tool, args in boot.logged_actions(lines))
        self.assertEqual(sha256(text.encode("ascii")).hexdigest(),
                         "0f88ba115cc0cd037c106fc9635f87384664045e32ef69c02ff01704cb1bb522")

    def test_reported_counterexamples(self):
        for old, new in (
            (r'"native\libcoap\Release\coap-3.lib"', r'"other\libcoap\Release\coap-3.lib"'),
            ("win32_compat.h", "other_win32_compat.h"),
            ("/O2 ", "/O2 -Od "),
            (r'\Release\common-libcoap.exe" /INCREMENTAL', r'\Release\wrong-common-libcoap.exe" /INCREMENTAL'),
            (r"D:\stage with spaces\stock\src", r"D:\other-checkout\src"),
        ):
            with self.subTest(old=old):
                self.reject(old, new)
        with self.assertRaises(ValueError):
            self.check([s for s in fixture() if s != boot.VERSION and not s.endswith(" version")])

    def test_both_programs_must_be_bound_to_their_own_version_and_digest(self):
        for name in boot.BINARIES:
            lines = fixture()
            i, = [i for i, s in enumerate(lines) if s.endswith(name+'.exe" version')]
            for change in (lines[:i]+lines[i+1:], lines[:i+1]+lines[i+2:], lines+[lines[i]]):
                with self.assertRaises(ValueError):
                    self.check(change)
            target = '/OUT:"'+str(STAGE/"Release"/(name+".exe"))+'"'
            self.reject(target, '/OUT:"wrong.exe" '+target)
            self.reject(target, target.replace(name, "wrong-"+name))
        self.reject("Common executable SHA256 "+"4"*64, "Common executable SHA256 "+"3"*64)
        self.reject("Executable SHA256 "+"3"*64, "Executable SHA256 "+"4"*64)

    def test_conflicts_and_substituted_source_header_archive_or_object(self):
        for old, new in (
            ("/MD ", "/MD /MT "), ("/Ob2 ", "/Ob2 /Ob0 "), ("/O2 ", "/O2 /Od "),
            ("/O2 ", "/O2 @override.rsp "), ("/D NDEBUG", "/D NDEBUG -UNDEBUG"),
            (r'/I"D:\stage with spaces\stock\include"', '/I"D:\\other\\include"'),
            (r'"libcoap\Release\coap-3.lib"', r'"other\Release\coap-3.lib"'),
            (r"\src\coap_net.c", r"\src\coap_io.c"),
            (r"\Release\coap_net.obj", r"\Release\coap_io.obj"),
            (r"\Release\limit-libcoap.obj", r"\Release\common-libcoap.obj"),
            (r"C:\suite\cross-library", r"C:\other\cross-library"),
            (r"/MACHINE:X64", r"/MACHINE:X86"),
            ('PACKAGE_BUILD=\\"851533c', 'PACKAGE_BUILD=\\"ed8c0d3'),
        ):
            with self.subTest(old=old, new=new):
                self.reject(old, new)
        for line in fixture():
            if "exe /OUT:" in line or "cl.exe /c " in line:
                with self.assertRaises(ValueError):
                    self.check(fixture()+[line])

    def test_generated_header_pin_enforced_even_when_cache_matches(self):
        stage = boot.Path("stage")
        cache = "\n".join(k+":STRING="+v for k, v in
                          {**boot.CACHE, "LIBCOAP_SOURCE": (stage/"stock").as_posix()}.items())
        with patch.object(boot.Path, "read_text", return_value=cache):
            for changed in (None, *boot.HEADERS):
                headers = dict(boot.HEADERS)
                if changed:
                    headers[changed] = "0"*64

                def generated(path, text):
                    self.assertTrue(text)
                    return headers[path.relative_to(stage).as_posix()]

                with patch.object(boot, "digest", side_effect=generated):
                    if changed:
                        with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "header"):
                            boot.check_cache(stage)
                    else:
                        boot.check_cache(stage)


if __name__ == "__main__":
    unittest.main()
