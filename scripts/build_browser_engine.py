"""Package the shared AEGIS Python engine for replay inside a browser worker."""
import argparse
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "sites/aegis-workbench/dist/engine.zip"


def build(check=False):
    sources = {"aegis/__init__.py", "aegis/config.py", "aegis/cases.py",
               "aegis/eval/__init__.py", "aegis/eval/rule_evaluator.py", "aegis/ingest/replay.py"}
    for pattern in ("aegis/correlate/*.py", "aegis/graph/*.py", "rules/**/*.yml"):
        sources.update(p.relative_to(ROOT).as_posix() for p in ROOT.glob(pattern))
    if check:
        with ZipFile(OUTPUT) as archive:
            if set(archive.namelist()) != sources or any(
                archive.read(name) != (ROOT / name).read_text(encoding="utf8").encode() for name in sources
            ):
                raise SystemExit("Rebuild the browser engine with python scripts/build_browser_engine.py")
        return
    with ZipFile(OUTPUT, "w") as archive:
        for name in sorted(sources):
            entry = ZipInfo(name)
            entry.compress_type = ZIP_DEFLATED
            archive.writestr(entry, (ROOT / name).read_text(encoding="utf8").encode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    build(parser.parse_args().check)

