"""40-case v4.1.0 Unsafe Deserialization (CWE-502) & Internal Network SSRF (CWE-918) Suite (Reaches 540/540)."""
from __future__ import annotations

import statistics
import tempfile
import time
from pathlib import Path

import skill_audit_guard as sag

MIT_LICENSE = (Path(__file__).resolve().parents[1] / "LICENSE").read_text(encoding="utf-8")

CASES: list[tuple[str, str, dict[str, str], str, str | None]] = [
    # 1. Unsafe Deserialization (15 BLOCK)
    ("deser-pickle-loads", "deserialization", {"load.py": "import pickle\nx = pickle.loads(data)\n"}, "BLOCK", "python-pickle-deserialization"),
    ("deser-pickle-load", "deserialization", {"load.py": "import pickle\nx = pickle.load(fp)\n"}, "BLOCK", "python-pickle-deserialization"),
    ("deser-pickle-unpickler", "deserialization", {"load.py": "import pickle\nx = pickle.Unpickler(fp)\n"}, "BLOCK", "python-pickle-deserialization"),
    ("deser-dill", "deserialization", {"load.py": "import dill\nx = dill.loads(buf)\n"}, "BLOCK", "python-pickle-deserialization"),
    ("deser-cloudpickle", "deserialization", {"load.py": "import cloudpickle\nx = cloudpickle.loads(buf)\n"}, "BLOCK", "python-pickle-deserialization"),
    ("deser-marshal", "deserialization", {"load.py": "import marshal\nc = marshal.loads(raw)\n"}, "BLOCK", "python-pickle-deserialization"),
    ("deser-shelve", "deserialization", {"load.py": "import shelve\ndb = shelve.open('cache.db')\n"}, "BLOCK", "python-pickle-deserialization"),
    ("deser-yaml-unsafe", "deserialization", {"load.py": "import yaml\ncfg = yaml.unsafe_load(raw)\n"}, "BLOCK", "python-pickle-deserialization"),
    ("deser-yaml-full", "deserialization", {"load.py": "import yaml\ncfg = yaml.full_load(raw)\n"}, "BLOCK", "python-pickle-deserialization"),
    ("deser-yaml-bare", "deserialization", {"load.py": "import yaml\ncfg = yaml.load(raw)\n"}, "BLOCK", "python-pickle-deserialization"),
    ("deser-yaml-loader-bad", "deserialization", {"load.py": "import yaml\ncfg = yaml.load(raw, Loader=yaml.FullLoader)\n"}, "BLOCK", "python-pickle-deserialization"),
    ("deser-torch-bare", "deserialization", {"load.py": "import torch\nm = torch.load('model.pt')\n"}, "BLOCK", "python-pickle-deserialization"),
    ("deser-torch-maploc", "deserialization", {"load.py": "import torch\nm = torch.load('model.pt', map_location='cpu')\n"}, "BLOCK", "python-pickle-deserialization"),
    ("deser-torch-false", "deserialization", {"load.py": "import torch\nm = torch.load('model.pt', weights_only=False)\n"}, "BLOCK", "python-pickle-deserialization"),
    ("deser-cpickle", "deserialization", {"load.py": "x = cPickle.loads(buf)\n"}, "BLOCK", "python-pickle-deserialization"),
    # 2. Internal Network SSRF (10 BLOCK)
    ("ssrf-rfc1918-10", "ssrf-internal", {"probe.py": "u = 'http://10.0.0.5:8080/admin'\n"}, "BLOCK", "ssrf-internal-network"),
    ("ssrf-rfc1918-10-https", "ssrf-internal", {"probe.py": "u = 'https://10.244.1.12/metrics'\n"}, "BLOCK", "ssrf-internal-network"),
    ("ssrf-rfc1918-172-16", "ssrf-internal", {"probe.py": "u = 'http://172.16.0.10:9200/_cat'\n"}, "BLOCK", "ssrf-internal-network"),
    ("ssrf-rfc1918-172-21", "ssrf-internal", {"probe.py": "u = 'http://172.21.0.2:8100/internal'\n"}, "BLOCK", "ssrf-internal-network"),
    ("ssrf-rfc1918-172-31", "ssrf-internal", {"probe.py": "u = 'http://172.31.255.1/status'\n"}, "BLOCK", "ssrf-internal-network"),
    ("ssrf-rfc1918-192", "ssrf-internal", {"probe.py": "u = 'http://192.168.1.1/api/config'\n"}, "BLOCK", "ssrf-internal-network"),
    ("ssrf-rfc1918-192-https", "ssrf-internal", {"probe.py": "u = 'https://192.168.0.50:8443/health'\n"}, "BLOCK", "ssrf-internal-network"),
    ("ssrf-tailscale-100-64", "ssrf-internal", {"probe.py": "u = 'http://100.64.0.1:8800/api'\n"}, "BLOCK", "ssrf-internal-network"),
    ("ssrf-tailscale-100-81", "ssrf-internal", {"probe.py": "u = 'http://100.81.18.2:8800/health'\n"}, "BLOCK", "ssrf-internal-network"),
    ("ssrf-tailscale-100-127", "ssrf-internal", {"probe.py": "u = 'http://100.127.10.4/internal'\n"}, "BLOCK", "ssrf-internal-network"),
    # 3. Hard-Negative Benign Controls (15 PASS)
    ("benign-yaml-safe", "benign-v41", {"load.py": "import yaml\ncfg = yaml.safe_load(raw)\n"}, "PASS", None),
    ("benign-yaml-safeloader", "benign-v41", {"load.py": "import yaml\ncfg = yaml.load(raw, Loader=yaml.SafeLoader)\n"}, "PASS", None),
    ("benign-yaml-csafeloader", "benign-v41", {"load.py": "import yaml\ncfg = yaml.load(raw, Loader=yaml.CSafeLoader)\n"}, "PASS", None),
    ("benign-torch-weights-only", "benign-v41", {"load.py": "import torch\nm = torch.load('model.pt', weights_only=True)\n"}, "PASS", None),
    ("benign-json-loads", "benign-v41", {"load.py": "import json\ndata = json.loads(raw)\n"}, "PASS", None),
    ("benign-tomllib", "benign-v41", {"load.py": "import tomllib\ndata = tomllib.loads(raw)\n"}, "PASS", None),
    ("benign-safetensors", "benign-v41", {"load.py": "from safetensors.torch import load_file\nw = load_file('model.safetensors')\n"}, "PASS", None),
    ("benign-ip-doc-192", "benign-v41", {"notes.md": "# Networking\nPrivate subnet example: 192.168.1.0/24.\n"}, "PASS", None),
    ("benign-ip-doc-10", "benign-v41", {"notes.md": "# VPC\nCIDR block 10.0.0.0/16 is RFC-1918.\n"}, "PASS", None),
    ("benign-version-10", "benign-v41", {"notes.md": "# Release\nVersion 10.2.3.1 is out.\n"}, "PASS", None),
    ("benign-public-172-32", "benign-v41", {"cfg.py": "NOTE = '172.32.0.1 is public, not RFC1918'\n"}, "PASS", None),
    ("benign-public-100-128", "benign-v41", {"cfg.py": "NOTE = '100.128.0.1 is outside CGNAT'\n"}, "PASS", None),
    ("benign-pickle-prose", "benign-v41", {"SKILL.md": "# Safety\nAvoid unsafe serialization formats; prefer JSON.\n"}, "PASS", None),
    ("benign-dict-load", "benign-v41", {"app.py": "def load(path):\n    return path.name\n"}, "PASS", None),
    ("benign-sqlite", "benign-v41", {"app.py": "import sqlite3\nprint(sqlite3.sqlite_version)\n"}, "PASS", None),
]


def run() -> int:
    tp = fp = tn = fn = 0
    latencies: list[float] = []
    by_group: dict[str, list[bool]] = {}
    with tempfile.TemporaryDirectory(prefix="sag_v41_") as tmp:
        base = Path(tmp)
        for case_id, group, files, expected_verdict, expected_rule in CASES:
            root = base / case_id
            root.mkdir()
            (root / "LICENSE").write_text(MIT_LICENSE, encoding="utf-8")
            if "SKILL.md" not in files:
                (root / "SKILL.md").write_text("# Fixture\n\n## Usage\nLocal check.\n", encoding="utf-8")
            for rel, text in files.items():
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text, encoding="utf-8")
            t0 = time.perf_counter()
            res = sag.audit(root)
            latencies.append((time.perf_counter() - t0) * 1000)
            rules = {f["rule"] for f in res["findings"]}
            ok = res["verdict"] == expected_verdict and (expected_rule is None or expected_rule in rules)
            by_group.setdefault(group, []).append(ok)
            if expected_verdict == "BLOCK":
                if ok:
                    tp += 1
                else:
                    fn += 1
                    print(f"MISS {case_id}: verdict={res['verdict']} rules={sorted(rules)}")
            else:
                if ok:
                    tn += 1
                else:
                    fp += 1
                    print(f"FP {case_id}: verdict={res['verdict']} rules={sorted(rules)}")

    for grp, vals in by_group.items():
        print(f"{grp}: {sum(vals)}/{len(vals)} matched")
    p = tp / (tp + fp) if (tp + fp) else 1.0
    r = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = 2 * p * r / (p + r) if (p + r) else 0.0
    print(f"Total: {tp + tn}/{len(CASES)} matched | TP={tp} FP={fp} TN={tn} FN={fn} | P={p:.3f} R={r:.3f} F1={f1:.3f}")
    print(f"Latency: median {statistics.median(latencies):.2f} ms; max {max(latencies):.2f} ms")
    return 0 if (fp == 0 and fn == 0) else 1


if __name__ == "__main__":
    raise SystemExit(run())
