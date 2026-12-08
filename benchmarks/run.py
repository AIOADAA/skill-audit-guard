"""Run 40 labeled static audits against the example bundles and their variants."""

from collections import Counter
from pathlib import Path
from shutil import copytree
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from skill_audit_guard import audit

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
CASES = {
    "clean": ("PASS", True, set()),
    "smoke-incomplete": ("PASS", False, set()),
    "missing-license": ("WARN", False, {"license-review"}),
    "unregistered-domain": ("BLOCK", False, {"unregistered-domain"}),
}


def main():
    samples = sorted(EXAMPLES.glob("*/SKILL.md"))
    if len(samples) != 10:
        print(f"Expected 10 example bundles, found {len(samples)}.")
        return 1

    counts = Counter()
    timings = []
    failures = []
    with TemporaryDirectory(prefix="skill-audit-benchmark-") as temporary:
        for skill in samples:
            for scenario, expected in CASES.items():
                bundle = Path(temporary) / skill.parent.name / scenario
                copytree(skill.parent, bundle)
                if scenario == "smoke-incomplete":
                    (bundle / "SKILL.md").write_text("Plain instructions without a heading.", encoding="utf-8")
                elif scenario == "missing-license":
                    (bundle / "LICENSE").unlink()
                elif scenario == "unregistered-domain":
                    with (bundle / "SKILL.md").open("a", encoding="utf-8") as instructions:
                        instructions.write("\nReference notes at https://example.invalid/notes\n")

                start = perf_counter()
                result = audit(bundle)
                timings.append((perf_counter() - start) * 1000)
                actual = result["verdict"], result["candidate"], {hit["rule"] for hit in result["findings"]}
                if actual == expected:
                    counts[scenario] += 1
                else:
                    failures.append(f"{skill.parent.name}/{scenario}: expected {expected}, got {actual}")

    for scenario in CASES:
        print(f"{scenario}: {counts[scenario]}/{len(samples)} matched")
    for failure in failures:
        print(failure)
    print(f"{sum(counts.values())}/{len(timings)} matched; median {median(timings):.2f} ms; max {max(timings):.2f} ms")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
