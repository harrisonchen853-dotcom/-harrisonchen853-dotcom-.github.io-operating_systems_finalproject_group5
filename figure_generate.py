import argparse
import re
from collections import Counter
from pathlib import Path

import matplotlib.pyplot as plt


SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = (
    SCRIPT_DIR.parent if SCRIPT_DIR.name in {"src", "scripts"} else SCRIPT_DIR
)
RAW_DIR = PROJECT_ROOT / "data" / "raw"
OUTPUT = PROJECT_ROOT / "result" / "03_severity_distribution.png"

FULL_FILES = (
    "openstack_normal1.log",
    "openstack_normal2.log",
    "openstack_abnormal.log",
)

LOG_HEADER = re.compile(
    r"^(?:(?P<Logrecord>\S+)\s+)?(?P<Date>\d{4}-\d{2}-\d{2})\s+"
    r"(?P<Time>\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)\s+"
    r"(?P<Pid>\d+|-)\s+(?P<Level>[A-Z]+)\s+(?P<Component>\S+)"
    r"(?:\s+\[(?P<ADDR>[^\]]*)\])?(?:\s+(?P<Content>.*))?$"
)


def main():
    parser = argparse.ArgumentParser(description="Plot OpenStack log severity")
    parser.add_argument("--full", type=Path, default=RAW_DIR)
    args = parser.parse_args()

    counts = Counter()

    for filename in FULL_FILES:
        with (args.full / filename).open(encoding="utf-8-sig") as file:
            for line in file:
                match = LOG_HEADER.fullmatch(line.rstrip("\r\n"))
                if match:
                    counts[match["Level"]] += 1

    if not counts:
        parser.error("No OpenStack log entries could be parsed.")

    levels, event_counts = zip(*counts.most_common())

    fig, ax = plt.subplots(figsize=(8, 4))
    ax.bar(levels, event_counts, color="steelblue", width=0.5)
    ax.set_title("Log severity distribution (OpenStack full dataset)")
    ax.set_ylabel("Event count")
    ax.tick_params(axis="x", labelrotation=90)
    fig.tight_layout()

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUTPUT, dpi=160)
    plt.close(fig)


if __name__ == "__main__":
    main()