# ruff: noqa: T201, INP001, EM102, TRY003
"""Writes a CycloneDX 1.6 SBOM (JSON) for the released package to stdout.

The .deb ships 8 PyInstaller executables that bundle opsbox plus the runtime
dependency closure of uv.lock. uv.lock is parsed directly (tomllib, stdlib),
so this works with any uv on PATH - including the old one pinned in CI, which
predates "uv export".

Run inside the project environment, so versions and licenses come from the
installed distributions:

    uv run python scripts/sbom.py > dist/opsbox.cdx.json

With --check-dev, only the license gate runs, over the full CI environment
(runtime + dev extra + dev group); no SBOM is written:

    uv run python scripts/sbom.py --check-dev

SOURCE_DATE_EPOCH sets the SBOM timestamp (reproducible output).
"""

from __future__ import annotations

import json
import os
import re
import sys
import uuid
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path
from tomllib import load as toml_load

HERE = Path(__file__).resolve().parent.parent

# SPDX ids the shipped binaries may bundle. Anything else stops the build:
# check the license, then extend this list on purpose.
ALLOWED = frozenset(
    {
        "MIT",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "Apache-2.0",
        "ISC",
        "PSF-2.0",
        "Unlicense",  # email-validator: released into the public domain
        "MPL-2.0",  # certifi, pathspec (weak copyleft, file-level)
        "LGPL-3.0-or-later",  # envelope: copyleft, consciously bundled
        "GPL-2.0-or-later",  # dbus-python dual license; pyinstaller (dev only)
        "AFL-2.1",  # dbus-python dual license
    },
)

# Trove classifier -> SPDX id, for distributions without License-Expression.
# "BSD License" is missing on purpose: it does not say which BSD license.
SPDX = {
    "MIT License": "MIT",
    "Apache Software License": "Apache-2.0",
    "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "Python Software Foundation License": "PSF-2.0",
    "The Unlicense (Unlicense)": "Unlicense",
    "GNU Lesser General Public License v3 or later (LGPLv3+)": "LGPL-3.0-or-later",
    "GNU General Public License v2 (GPLv2)": "GPL-2.0-or-later",
}

# Packages whose metadata is ambiguous or missing, with the license verified
# from the license file shipped in the wheel (see file: ... reasons).
VERIFIED = {
    "dotenv": (
        "MIT",
        (
            "deprecated shim re-exporting python-dotenv; its LICENSE file "
            "(Pedro Buron, MIT) contradicts the 'UNKNOWN' metadata"
        ),
    ),
    "python-gnupg": (
        "BSD-3-Clause",
        (
            "classifier 'BSD License' is ambiguous; LICENSE.txt is a "
            "3-clause BSD (Vinay Sajip)"
        ),
    ),
    "nodeenv": (
        "BSD-3-Clause",
        (
            "classifier 'BSD License' is ambiguous; LICENSE file is a "
            "3-clause BSD (Eugene Kalinin)"
        ),
    ),
    "pyinstaller": (
        "GPL-2.0-or-later",
        (
            "dev-only build tool; its bootloader exception allows any license "
            "for the built executables, so the GPL does not extend to OpsBox"
        ),
    ),
}

EXES = (
    "notifier",
    "check_mails",
    "db_backup",
    "encrypted_mail",
    "restic_backup",
    "rsync_manager",
    "health_monitor",
    "kvm_snapshot_manager",
)


class LicenseError(Exception):
    """A dependency license is not on the allowlist."""


def read_lock() -> dict[str, dict]:
    """Map of package name -> uv.lock [[package]] entry."""
    with (HERE / "uv.lock").open("rb") as f:
        lock = toml_load(f)
    return {str(p["name"]): dict(p) for p in lock["package"]}


def walk_closure(lock: dict[str, dict], dev: bool) -> list[dict]:
    """Dependency closure of the project; dev adds the dev extra and group."""
    root = lock.get("opsbox")
    if root is None:
        print("opsbox is not in uv.lock", file=sys.stderr)
        return []
    seeds = [dict(d) for d in root.get("dependencies", [])]
    if dev:
        for group in ("optional-dependencies", "dev-dependencies"):
            for deps in root.get(group, {}).values():
                seeds += [dict(d) for d in deps]
    seen: set[str] = set()
    queue = seeds
    while queue:
        dep = queue.pop(0)
        name = str(dep["name"])
        if name in seen:
            continue
        seen.add(name)
        entry = lock.get(name)
        if entry is None:
            print(f"{name}: not found in uv.lock", file=sys.stderr)
            continue
        queue += [dict(d) for d in entry.get("dependencies", [])]
    return [lock[name] for name in sorted(seen)]


def licenses(dist: metadata.Distribution) -> list[dict]:
    """CycloneDX licenses of dist; LicenseError unless allowed."""
    name = dist.metadata["Name"]
    expr = dist.metadata.get("License-Expression")
    if expr:
        # Strict for "OR" too: every license named must be allowed.
        ids = [
            t for t in re.findall(r"[A-Za-z0-9.+-]+", expr) if t not in ("AND", "OR")
        ]
        bad = [i for i in ids if i not in ALLOWED]
        if not ids or bad:
            raise LicenseError(
                f"{name}: license expression {expr!r} is not on the allowlist",
            )
        return [{"expression": expr}]
    verified = VERIFIED.get(name)
    if verified:
        return [{"license": {"id": verified[0]}, "comment": verified[1]}]
    names = [
        c.split(" :: ")[-1]
        for c in dist.metadata.get_all("Classifier") or []
        if c.startswith("License ::")
    ]
    ids = [SPDX[n] for n in names if n in SPDX]
    if ids:
        if len(ids) != len(names) or any(i not in ALLOWED for i in ids):
            bad = [n for n in names if n not in SPDX or SPDX[n] not in ALLOWED]
            raise LicenseError(
                f"{name}: license classifier {', '.join(bad)!r} is not on the allowlist",
            )
        return [{"license": {"id": i}} for i in ids]
    field = (dist.metadata.get("License") or "").strip()
    if field in ALLOWED:
        return [{"license": {"id": field}}]
    raise LicenseError(
        f"{name}: no allowed License-Expression, classifier or license field",
    )


def check(locks: list[dict], bom: bool) -> list[tuple[str, str, list[dict]]]:
    """Validate versions and licenses; returns (name, version, licenses)."""
    rows: list[tuple[str, str, list[dict]]] = []
    errors = 0
    for entry in locks:
        name, version = str(entry["name"]), str(entry["version"])
        try:
            dist = metadata.distribution(name)
        except metadata.PackageNotFoundError:
            # Not installed on this platform (environment marker, e.g.
            # colorama on win32) - cannot be bundled into Linux binaries.
            print(f"{name}: not installed on this platform, skipped", file=sys.stderr)
            continue
        if dist.version != version:
            print(
                f"{name}: installed {dist.version}, locked {version} - run uv sync",
                file=sys.stderr,
            )
            errors += 1
            continue
        try:
            lic = licenses(dist)
        except LicenseError as exc:
            print(
                f"{exc} - check the license, then extend ALLOWED in scripts/sbom.py",
                file=sys.stderr,
            )
            errors += 1
            continue
        rows.append((name, version, lic))
    if errors:
        raise SystemExit(1)
    if not bom:
        for name, version, lic in rows:
            ids = "; ".join(
                choice["expression"]
                if "expression" in choice
                else choice["license"]["id"]
                for choice in lic
            )
            print(f"{name:26} {version:15} {ids}")
        print(f"{len(rows)} packages checked, all licenses allowed")
    return rows


def hashes(entry: dict) -> list[dict]:
    """CycloneDX SHA-256 hashes of the files uv.lock accepts."""
    artifacts = [entry.get("sdist"), *entry.get("wheels", [])]
    contents = {
        re.sub(r"^sha256:", "", str(a["hash"])) for a in artifacts if a and "hash" in a
    }
    return [{"alg": "SHA-256", "content": c} for c in sorted(contents)]


def main() -> int:
    """Emit the SBOM, or run the license gate only (--check-dev)."""
    dev = "--check-dev" in sys.argv[1:]
    lock = read_lock()
    rows = check(walk_closure(lock, dev), bom=not dev)
    if dev:
        return 0

    with (HERE / "pyproject.toml").open("rb") as f:
        version = toml_load(f)["project"]["version"]
    if str(lock["opsbox"]["version"]) != version:
        print(
            f"pyproject.toml version {version} != uv.lock version "
            f"{lock['opsbox']['version']}",
            file=sys.stderr,
        )
        return 1

    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0")) or int(
        datetime.now(UTC).timestamp(),
    )
    root_ref = f"pkg:deb/opsbox@{version}?arch=amd64"
    components = []
    for name, ver, lic in rows:
        purl = f"pkg:pypi/{name.lower().replace('_', '-')}@{ver}"
        components.append(
            {
                "type": "library",
                "bom-ref": purl,
                "name": name,
                "version": ver,
                "purl": purl,
                "licenses": lic,
                "description": f"bundled into the PyInstaller executables in opsbox {version}",
                # Hashes of the files uv.lock accepts (wheel/sdist) - not of the
                # files extracted into the executables.
                "externalReferences": [
                    {
                        "type": "distribution",
                        "url": f"https://pypi.org/project/{name}/{ver}/",
                        "hashes": hashes(lock[name]),
                    },
                ],
            },
        )
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, root_ref)}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.fromtimestamp(epoch, UTC).strftime(
                "%Y-%m-%dT%H:%M:%SZ",
            ),
            "tools": {
                "components": [
                    {"type": "application", "name": "opsbox scripts/sbom.py"},
                ],
            },
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": "opsbox",
                "version": version,
                "purl": root_ref,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "description": "Debian package with the PyInstaller executables "
                + ", ".join(EXES),
            },
        },
        "components": components,
        "dependencies": [
            {"ref": root_ref, "dependsOn": [c["bom-ref"] for c in components]},
            *({"ref": c["bom-ref"], "dependsOn": []} for c in components),
        ],
    }
    json.dump(bom, sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
