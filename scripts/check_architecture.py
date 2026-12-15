#!/usr/bin/env python3
"""Check declared dependency and feature boundaries without resolving packages."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
FACADE = "flow-lattice"
FOUNDATION = FACADE


def edge(name, cfg=None, optional=False, kind="normal"):
    return name, cfg, optional, kind


POLICY = {FACADE: set()}
FEATURES = {FACADE: {os: set() for os in ("linux", "windows", "macos")}}
DEP_FEATURES = {}
NO_DEFAULTS = set()


def violations(metadata):
    members = set(metadata["workspace_members"])
    packages = [p for p in metadata["packages"] if p["id"] in members]
    by_name = {p["name"]: p for p in packages}
    errors = []
    if len(by_name) != len(packages) or len(packages) != len(members):
        errors.append("workspace package identities are missing or ambiguous")
    for name in sorted(POLICY.keys() - by_name.keys()):
        errors.append(f"{name}: expected workspace member missing")
    for name in sorted(by_name.keys() - POLICY.keys()):
        errors.append(f"{name}: new workspace member needs boundary review")
    for name, package in sorted(by_name.items()):
        if name not in POLICY:
            continue
        seen = set()
        for dep in package["dependencies"]:
            other = dep["name"]
            key = edge(other, dep["target"], dep["optional"], dep["kind"] or "normal")
            if key not in POLICY[name]:
                errors.append(f"{name}: forbidden dependency {key!r} ({dep['kind']})")
                continue
            if key in seen:
                errors.append(f"{name}: duplicate dependency {key!r}")
            seen.add(key)
            if other in POLICY:
                if other not in by_name:
                    errors.append(f"{name}: missing workspace target {other}")
                else:
                    expected = Path(by_name[other]["manifest_path"]).parent
                    actual = dep.get("path")
                    if actual is None or Path(actual).resolve() != expected.resolve():
                        errors.append(f"{name}: {other} must refer to its workspace member")
            expected = DEP_FEATURES.get((name, key), set())
            if set(dep["features"]) != expected:
                errors.append(f"{name}: unexpected feature requests on {other}")
            if dep["uses_default_features"] != ((name, key) not in NO_DEFAULTS):
                errors.append(f"{name}: unexpected default feature policy on {other}")
        for key in sorted(POLICY[name] - seen, key=repr):
            errors.append(f"{name}: required dependency declaration missing: {key!r}")
        actual = {key: set(value) for key, value in package["features"].items()}
        if not actual.get("default"):
            actual.pop("default", None)
        expected = FEATURES.get(name, {})
        for feature in sorted(actual.keys() | expected.keys()):
            if actual.get(feature) != expected.get(feature):
                errors.append(f"{name}: feature {feature!r} differs from policy")
    return errors


def fixture():
    packages = [
        {
            "id": name, "name": name,
            "manifest_path": str(ROOT / "crates" / name / "Cargo.toml"),
            "dependencies": [
                {"name": dep, "kind": None if kind == "normal" else kind, "optional": opt, "target": cfg,
                 "features": sorted(DEP_FEATURES.get((name, edge(dep, cfg, opt, kind)), set())),
                 "uses_default_features": (name, edge(dep, cfg, opt, kind)) not in NO_DEFAULTS,
                 "path": str(ROOT / "crates" / dep) if dep in POLICY else None}
                for dep, cfg, opt, kind in sorted(edges, key=repr)
            ],
            "features": {key: sorted(value)
                         for key, value in FEATURES.get(name, {}).items()},
        }
        for name, edges in POLICY.items()
    ]
    return {"workspace_members": list(POLICY), "packages": packages}


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.data = fixture()

    def package(self, name):
        return next(p for p in self.data["packages"] if p["name"] == name)

    def dependency(self, name, other, kind=None, target=None):
        return next(d for d in self.package(name)["dependencies"]
                    if d["name"] == other and d["kind"] == kind and d["target"] == target)

    def test_allowed(self):
        self.assertEqual(violations(self.data), [])

    def test_unknown_member(self):
        self.data["packages"].append({"id": "extra", "name": "extra"})
        self.data["workspace_members"].append("extra")
        self.assertTrue(any("boundary review" in e for e in violations(self.data)))

    def test_unreviewed_runtime(self):
        self.package(FOUNDATION)["dependencies"].append({
            "name": "tokio", "kind": None, "optional": True, "target": None,
        })
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_new_build_dependency(self):
        self.package(FOUNDATION)["dependencies"].append({
            "name": "libc", "kind": "build", "optional": False, "target": None,
        })
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))

    def test_new_feature(self):
        self.package(FACADE)["features"]["unreviewed"] = ["linux"]
        self.assertTrue(any("feature 'unreviewed'" in e for e in violations(self.data)))

    def test_empty_default(self):
        self.package(FACADE)["features"]["default"] = []
        self.assertEqual(violations(self.data), [])

    def test_default_nonempty(self):
        self.package(FACADE)["features"]["default"] = ["linux"]
        self.assertTrue(any("feature 'default'" in e for e in violations(self.data)))

    def test_platform_selectors_empty(self):
        self.package(FACADE)["features"]["linux"] = ["windows"]
        self.assertTrue(any("feature 'linux'" in e for e in violations(self.data)))

    def test_dev_dependency(self):
        self.package(FACADE)["dependencies"].append({
            "name": "serde", "kind": "dev", "optional": False, "target": None,
        })
        self.assertTrue(any("forbidden" in e for e in violations(self.data)))



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(BoundaryTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=ROOT, text=True,
    ))
    errors = violations(metadata)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"Architecture boundaries verified for {len(POLICY)} workspace crates.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
