"""Match scheduled benchmark methods to the actual unittest lifecycle."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import unittest

HERE=Path(__file__).resolve().parent
BENCH="cross-library"


def digest(names):
    return sha256(json.dumps(sorted(names),separators=(",",":")).encode()).hexdigest()


def checked(modules,names):
    if (not names or len(names)!=len(set(names)) or len(modules)!=len(set(modules))
            or not all(re.fullmatch(r"\w+\.\w+\.test\w*",n) for n in names)
            or {n.split(".")[0] for n in names}!=set(modules)):
        raise ValueError("duplicate, malformed or empty test selection")
    return tuple(names)


def baseline(root=HERE):
    modules=(root/"audit_modules.txt").read_text(encoding="ascii").split()
    names=(root/"audit_methods.txt").read_text(encoding="ascii").splitlines()
    return checked(modules,names)


def header(family,names):
    n=len({item.split(".")[0] for item in names})
    label="Benchmark" if family==BENCH else "Portable"
    return f"{label} {family} {n} modules {digest(names)}"


def identity(test):
    # id() and the verbose display string are overridable. Bind a receipt
    # to the concrete case class and method even for inherited IPv6 tests.
    cls=type(test)
    method=test._testMethodName
    func=getattr(cls,method)
    owner=next(c for c in cls.__mro__ if method in vars(c))
    name=f"{cls.__module__}.{cls.__qualname__}.{method}"
    if (test.id()!=name or getattr(func,"__name__",None)!=method or
            func.__module__!=owner.__module__ or func.__qualname__!=owner.__qualname__+"."+method or
            getattr(getattr(test,method),"__func__",None) is not func):
        raise ValueError("aliased test or misleading identity "+name)
    return name


def methods(suite):
    for test in suite:
        if isinstance(test,unittest.TestSuite):
            yield from methods(test)
        else:
            yield identity(test)


def load(modules):
    loader=unittest.TestLoader()
    suite=loader.loadTestsFromNames(modules)
    if loader.errors:
        raise ValueError("unable to load benchmark tests "+str(loader.errors))
    return suite,checked(modules,list(methods(suite)))


def reconcile(scheduled,required,strict):
    missing=set(required)-set(scheduled)
    extra=set(scheduled)-set(required)
    if missing or (strict and extra):
        raise ValueError(f"benchmark roster changed. Missing {sorted(missing)}, additional {sorted(extra)}")


class Observed(unittest.TextTestResult):
    """Observe callbacks directly. A progress character is not a case receipt."""

    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.events=[]

    def getDescription(self,test):
        # Failure diagnostics can also describe a subtest or a class
        # fixture. Only the scheduled parent receives lifecycle credit.
        if isinstance(test,unittest.TestCase) and test._testMethodName.startswith("test"):
            return f"{test._testMethodName} ({identity(test)})"
        return super().getDescription(test)

    def startTest(self,test):
        self.events.append(("start",identity(test)))
        super().startTest(test)

    def addSuccess(self,test):
        self.events.append(("pass",identity(test)))
        super().addSuccess(test)

    def stopTest(self,test):
        self.events.append(("stop",identity(test)))
        super().stopTest(test)


def completed(result,planned):
    expected=[(event,name) for name in planned for event in ("start","pass","stop")]
    if (not result.wasSuccessful() or result.skipped or result.expectedFailures
            or result.testsRun!=len(planned) or result.events!=expected):
        raise ValueError("incomplete or inconsistent benchmark method receipts")
    return [name for event,name in result.events if event=="pass"]


FAMILIES = ("python-interop", "python-benchmark", "python-esphome",
            "python-qualification", "python-security-profile")


def schedule():
    jobs = json.loads((HERE / "portable_methods.json").read_text(encoding="ascii"))
    if set(jobs) != set(FAMILIES):
        raise ValueError("portable family mismatch")
    for family, names in jobs.items():
        checked(sorted({n.partition(".")[0] for n in names}), names)
    jobs[BENCH] = baseline()
    return jobs


def directory(family):
    if family == BENCH:
        return HERE
    if family not in FAMILIES:
        raise ValueError("unknown family")
    return HERE.parents[1] / "tools" / family.removeprefix("python-")


def run_family(family):
    work = directory(family)
    if Path.cwd() != work:
        raise ValueError("unexpected test directory")
    sys.path[0] = str(work)
    expected = schedule()[family]
    modules = sorted({name.partition(".")[0] for name in expected})
    if family == BENCH and modules != sorted(p.stem for p in HERE.glob("test_*.py")):
        raise ValueError("benchmark module inventory changed")
    suite, names = load(modules)
    reconcile(names, expected, strict=True)
    result = unittest.TextTestRunner(resultclass=Observed).run(suite)
    passed = completed(result, names)
    print(header(family, passed))


def verified_family(family, names):
    """Require the child to attest the exact method set after all callbacks."""
    import os
    from audit_process import checked_output

    env = dict(os.environ, PYTHONNOUSERSITE="1", PYTHONUTF8="1",
               PYTHONPATH=str(directory("python-interop")), PYTHONDONTWRITEBYTECODE="1")
    result = checked_output([sys.executable, "-B", str(Path(__file__).resolve()), "--family", family],
                            cwd=directory(family), env=env, timeout=360)
    receipt = header(family, names)
    if result.returncode or result.stdout.splitlines()[-1:] != [receipt]:
        sys.stderr.write(result.stdout + result.stderr)
        raise RuntimeError("missing or inconsistent test receipt for " + family)
    return receipt


def main():
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--family", choices=(*FAMILIES, BENCH))
    args = parser.parse_args()
    if args.family:
        run_family(args.family)
        return
    total = 0
    for family, names in schedule().items():
        print(verified_family(family, names), flush=True)
        total += len(names)
    print(f"Verified {total} test methods. No endpoint or performance grade.")


if __name__ == "__main__":
    main()
