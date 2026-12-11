#!/usr/bin/env python3
"""Print a local, read-only host snapshot; do not contact any service."""

import argparse
import json
import os
import re
import shutil
from pathlib import Path


def uptime():
    try:
        return int(float(Path("/proc/uptime").read_text().split()[0]))
    except (OSError, ValueError, IndexError, OverflowError):
        return None


def memory():
    keys = {"MemTotal": "total_kib", "MemAvailable": "available_kib"}
    try:
        values = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            field, _, raw = line.partition(":")
            if field in keys:
                values[keys[field]] = int(raw.split()[0])
        return values or None
    except (OSError, ValueError, IndexError):
        return None


def snapshot():
    try:
        load = list(os.getloadavg())
    except (AttributeError, OSError):
        load = None
    try:
        disk = shutil.disk_usage("/")
        root_disk = {"total_bytes": disk.total, "free_bytes": disk.free}
    except OSError:
        root_disk = None
    return {
        "uptime_seconds": uptime(),
        "load_1_5_15_minutes": load,
        "memory": memory(),
        "root_disk": root_disk,
    }


MAX_BYTES = 1024 * 1024
CHECKS = (
    ("privileged container", r"^\s*privileged\s*:\s*true\s*(?:#.*)?$"),
    ("host network mode", r"""^\s*network_mode\s*:\s*["']?host["']?\s*(?:#.*)?$"""),
    ("Docker socket mount", r"/var/run/docker\.sock\b"),
    ("debug mode enabled", r"""^\s*-?\s*(?:DEBUG|FLASK_DEBUG|DJANGO_DEBUG|APP_DEBUG)\s*[:=]\s*["']?(?:true|1)["']?\s*(?:#.*)?$"""),
)


def read_local_text(path):
    path = Path(path)
    if not path.is_file():
        raise ValueError("use a regular local file")
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("file exceeds 1 MiB")
    return data.decode("utf-8").splitlines()


def config_notes(lines):
    return [
        {"line": index, "review": label}
        for index, line in enumerate(lines, 1)
        if not line.lstrip().startswith("#")
        for label, pattern in CHECKS
        if re.search(pattern, line, re.I)
    ]


def firewall_notes(lines):
    # Read an existing authorized text export; never invoke a firewall command.
    policy = re.compile(
        r"^\s*(?:-P\s+\S+\s+|:\S+\s+|.*\bpolicy\s+)(accept|drop|reject)\b", re.I)
    targets = re.compile(r"\b(?:drop|reject)\b", re.I)
    policies = []
    candidates = []
    for index, line in enumerate(lines, 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = policy.search(line)
        if match:
            policies.append({"line": index, "policy": match[1].lower()})
        elif targets.search(line):
            candidates.append(index)
    return {
        "recognized_default_policies": policies,
        "lines_mentioning_drop_or_reject": candidates,
        "note": "Text clues only. Includes inactive or unrelated rules; does not verify live traffic.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--config", metavar="FILE", help="review an own-team config copy")
    mode.add_argument("--firewall-export", metavar="FILE", help="review authorized firewall export text")
    args = parser.parse_args()
    try:
        if args.config:
            result = {"config_review": config_notes(read_local_text(args.config))}
        elif args.firewall_export:
            result = firewall_notes(read_local_text(args.firewall_export))
        else:
            result = snapshot()
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
