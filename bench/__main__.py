"""Manifest preparation only; intentionally no command to launch a pilot."""
import argparse
import json
from pathlib import Path

from bench.manifest import validate


def main():
    parser = argparse.ArgumentParser(description="Validate a pilot manifest (no workload is run)")
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    validate(json.loads(args.manifest.read_text(encoding="utf-8")))
    print("manifest valid; no pilot run")


if __name__ == "__main__":
    main()
