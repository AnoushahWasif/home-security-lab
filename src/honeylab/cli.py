"""honeylab command line. Commands arrive with the pipeline (day 3 onwards)."""

import argparse

from honeylab import __version__


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="honeylab", description=__doc__)
    parser.add_argument("--version", action="version", version=f"honeylab {__version__}")
    parser.parse_args(argv)
    parser.print_help()
    return 0
