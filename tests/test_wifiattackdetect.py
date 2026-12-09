import json
import os

import pytest

from wifiattackdetect import _wifi as wifi
from wifiattackdetect import _wificap as cap
from wifiattackdetect import cli

DATA = os.path.join(os.path.dirname(__file__), "data")
LAB = os.path.join(DATA, "wifi_lab.pcap")


def frames(name="wifi_lab.pcap"):
    return [f for f in (cap.decode(*p) for p in cap.read_file(os.path.join(DATA, name))) if f]


def run(tmp_path, *argv):
    out = tmp_path / "r.json"
    assert cli.main(["--pcap", LAB, "-q", "-o", str(out), "--format", "json"] + list(argv)) == 0
    return json.loads(out.read_text(encoding="utf-8"))


def checks(report):
    return sorted({f["check"] for f in report["findings"]})


ATT = os.path.join(DATA, "attacks.pcap")


def detect(*argv):
    import argparse
    p = cli.parser()
    args = p.parse_args(["--pcap", ATT] + list(argv))
    fr = frames("attacks.pcap")
    return cli.analyse(fr, wifi.bss_table(fr), args)


def test_every_attack_pattern():
    found, rows = detect()
    assert sorted(f.check for f in found) == ["wids-auth-flood", "wids-beacon-flood", "wids-bssid-clone", "wids-channel-switch",
                                              "wids-deauth-flood", "wids-karma", "wids-spoofed-deauth-pmf"]
    flood = next(f for f in found if f.check == "wids-deauth-flood")
    assert flood.evidence["target"] == "ff:ff:ff:ff:ff:ff" and flood.evidence["reasons"] == {7: 60}
    clone = next(f for f in found if f.check == "wids-bssid-clone")
    assert clone.evidence["channels"] == [11, 36]


def test_thresholds():
    found, _ = detect("--threshold", "100", "--beacon-flood", "100")
    got = {f.check for f in found}
    assert "wids-deauth-flood" not in got and "wids-beacon-flood" not in got and "wids-broadcast-deauth" in got


def test_quiet_lab_capture(tmp_path):
    r = run(tmp_path)
    assert r["findings"] == []


def test_bursts():
    assert cli.bursts([0, 1, 2, 3, 20], 5, 4) == (4, 3)
    assert cli.bursts([0, 10, 20], 5, 2) == (0, 0.0)
