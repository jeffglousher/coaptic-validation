#!/usr/bin/env python3
"""Run the process manifest with the current Q-Block fixtures and record their identities."""
from argparse import ArgumentParser
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

import qblock_verified as q


def runner(non_server=None):
    # Historical campaigns pin run.py byte for byte. Load a private module instance
    # so no consumer of those imports can acquire the new rules by accident.
    source = Path(__file__).with_name("run.py")
    spec = spec_from_file_location("process_cli", source)
    cli = module_from_spec(spec)
    spec.loader.exec_module(cli)
    hooks = ("qblock1_missing", "qblock1_window", "qblock2_interop", "qblock2_reorder",
             "qblock2_window", "qblock2_missing", "qblock2_ipv6_loss")
    for name in hooks:
        if not callable(getattr(cli, name)):
            raise ValueError(f"unbound process hook {name}")
        setattr(cli, name, getattr(q, name))
    # Two manifest cases also explicitly require Empty ACK and a NON response train.
    if non_server is not None:
        def interop(client, server):
            return q.qblock2_interop(client, server, non_train=server == non_server)
        cli.qblock2_interop = interop
    # Both copies must use the same failure type for the manifest to retain raw evidence.
    cli.QBlockConGradeError = q.run.QBlockConGradeError
    identity = cli.source_identity
    paths = [source, Path(__file__), Path(q.__file__)]
    profile = dict(id=q.PROFILE, overrides={name: f"qblock_verified.py:{name}" for name in hooks},
                   sha256={path.name: sha256(path.read_bytes()).hexdigest() for path in paths})
    cli.source_identity = lambda: dict(identity(), process_profile=profile)
    return cli


if __name__ == "__main__":
    roles = ArgumentParser(add_help=False)
    roles.add_argument("--coaptic", type=Path)
    args, _ = roles.parse_known_args()
    raise SystemExit(runner(args.coaptic.resolve() if args.coaptic else None).main())
