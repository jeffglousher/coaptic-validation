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


def schedule():
    # Reuse the reviewed portable roster, including its explicit host-only
    # boundary. Compare every family separately, even at equal total counts.
    import portable_host
    jobs={}
    for family,_,modules,wanted in portable_host.batches():
        jobs[family]=sorted(checked(modules,sorted(wanted)))
    jobs[BENCH]=sorted(baseline())
    return jobs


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


def contradictory(line):
    return bool(re.search(r"(?:^|\.\.\.)\s*(?:(?:FAIL(?:ED)?|ERROR|skipped|expected failure|"
                          r"unexpected success)\b|OK\s*\()",line))


def completed(result,planned):
    expected=[(event,name) for name in planned for event in ("start","pass","stop")]
    if (not result.wasSuccessful() or result.skipped or result.expectedFailures
            or result.testsRun!=len(planned) or result.events!=expected):
        raise ValueError("incomplete or inconsistent benchmark method receipts")
    return [name for event,name in result.events if event=="pass"]


def main():
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list",action="store_true",help="Show collected method IDs without running tests")
    parser.add_argument("--strict",action="store_true",help="Require the exact reviewed inventory")
    parser.add_argument("--portable",metavar="FAMILY")
    parser.add_argument("modules",nargs="*")
    args=parser.parse_args()
    if args.portable:
        family=args.portable
        if not re.fullmatch(r"python-[a-z-]+",family) or Path.cwd()!=HERE.parents[1]/"tools"/family[7:]:
            raise ValueError("wrong portable test directory")
        # Match python -m unittest's module root. Do not put the benchmark
        # directory ahead of the tool family's own modules.
        sys.path[0]=str(Path.cwd())
        modules=args.modules
    else:
        import audit_release
        if args.modules:
            parser.error("only portable jobs take an explicit module list")
        family=BENCH
        modules=audit_release.benchmark_modules(HERE)
    suite,names=load(modules)
    if args.list:
        print(*sorted(names),sep="\n")
        return
    if family==BENCH:
        reconcile(names,baseline(),args.strict)
    result=unittest.TextTestRunner(resultclass=Observed,verbosity=2 if args.portable else 1).run(suite)
    passed=completed(result,names)
    print(header(family,passed),flush=True)


if __name__=="__main__":
    main()
