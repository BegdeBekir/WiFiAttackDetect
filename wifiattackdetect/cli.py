"""WiFiAttackDetect — wireless attacks in progress, seen by a passive sensor.

A monitor-mode adapter (or a pcap) is watched for the traces that wireless attack tools leave in the air:
deauthentication / disassociation floods and broadcast deauthentication (the first step of handshake capture and
evil-twin attacks), spoofed deauthentication on networks that require PMF, authentication and association floods,
beacon floods (hundreds of fake networks), cloned BSSIDs (one access point address beaconing on two channels — an evil
twin copying the real one), karma / MANA responders that answer probes for any name, and channel-switch announcements
used to pull clients away. It is a detector: it transmits nothing and never interferes."""
from __future__ import annotations

import asyncio
from collections import defaultdict

from . import __version__
from . import _core as core
from . import _dot11 as d11
from . import _wifi as wifi
from . import _wificap as cap

COLUMNS = [("event", "EVENT"), ("source", "SOURCE"), ("target", "TARGET"), ("bssid", "BSSID"), ("count", "FRAMES"),
           ("window", "SECONDS"), ("detail", "DETAIL")]
BROADCAST = "ff:ff:ff:ff:ff:ff"
REASONS = {1: "unspecified", 2: "previous auth no longer valid", 3: "station leaving", 4: "inactivity", 5: "AP overloaded",
           6: "class 2 frame from nonauth STA", 7: "class 3 frame from nonassoc STA", 8: "station leaving BSS",
           15: "4-way handshake timeout"}


def bursts(times: list, window: float, threshold: int) -> tuple[int, float]:
    """Largest number of events inside any ``window`` seconds -> (count, span) if it reaches ``threshold``, else (0, 0)."""
    times = sorted(times)
    best, span, j = 0, 0.0, 0
    for i, t in enumerate(times):
        while t - times[j] > window:
            j += 1
        if i - j + 1 > best:
            best, span = i - j + 1, t - times[j]
    return (best, span) if best >= threshold else (0, 0.0)


def analyse(frames, bss: dict, args) -> tuple[list, list]:
    out, rows = [], []
    deauth = defaultdict(list)                                   # (src, dst, bssid, subtype) -> [ts]
    reasons = defaultdict(lambda: defaultdict(int))
    auth = defaultdict(list)                                     # bssid -> [(ts, src)]
    assoc = defaultdict(list)
    beacon_chan = defaultdict(lambda: defaultdict(list))         # bssid -> channel -> [ts]
    first_beacon = {}
    csa = defaultdict(int)
    probe_resp_names = defaultdict(set)
    for f in frames:
        if f.type != d11.MGMT:
            continue
        if f.subtype in (d11.DEAUTH, d11.DISASSOC):
            if f.protected:
                continue                                         # PMF-protected: genuine
            deauth[(f.addr2, f.addr1, f.addr3, f.subtype)].append(f.ts)
            if len(f.body) >= 2:
                reasons[(f.addr2, f.addr3)][int.from_bytes(f.body[:2], "little")] += 1
        elif f.subtype == d11.AUTH:
            if f.addr1 == f.addr3:
                auth[f.addr3].append((f.ts, f.addr2))
        elif f.subtype in (d11.ASSOC_REQ, d11.REASSOC_REQ):
            assoc[f.addr3].append((f.ts, f.addr2))
        elif f.subtype in (d11.BEACON, d11.PROBE_RESP) and len(f.body) >= 12:
            ie_list = d11.elements(f.body[12:])
            ch = next((v[0] for e, v in ie_list if e == 3 and v), 0) or d11.freq_to_channel(f.radio.freq)
            if f.subtype == d11.BEACON:
                beacon_chan[f.addr3][ch].append(f.ts)
                first_beacon.setdefault(f.addr3, f.ts)
            if any(e == 37 for e, _ in ie_list):
                csa[f.addr3] += 1
            if f.subtype == d11.PROBE_RESP:
                n, hidden = wifi.ssid_text(next((v for e, v in ie_list if e == 0), None))
                if not hidden:
                    probe_resp_names[f.addr2].add(n)
        elif f.subtype == d11.ACTION and len(f.body) >= 2 and f.body[0] == 0 and f.body[1] == 4:
            csa[f.addr3] += 1

    def add(check, title, sev, detail, ev, fix, host, row):
        out.append(core.Finding(host, None, check, title, sev, detail, ev, fix))
        rows.append(row)

    W, T = args.window, args.threshold
    pmf_required = {k for k, b in bss.items() if b["security"]["pmf"] == "required"}
    for (src, dst, bssid, sub), times in sorted(deauth.items(), key=lambda kv: -len(kv[1])):
        kind = "deauthentication" if sub == d11.DEAUTH else "disassociation"
        b = bss.get(bssid)
        name = (b["ssid"] if b else "") or bssid
        rs = reasons.get((src, bssid), {})
        why = ", ".join("%d (%s) x%d" % (r, REASONS.get(r, "?"), n) for r, n in sorted(rs.items(), key=lambda kv: -kv[1])[:3])
        n, span = bursts(times, W, T)
        ev = {"source": src, "target": dst, "bssid": bssid, "ssid": name, "frames": len(times), "reasons": dict(rs)}
        row = {"event": kind + (" flood" if n else ""), "source": src, "target": "broadcast" if dst == BROADCAST else dst,
               "bssid": bssid, "count": len(times), "window": round(span, 1), "detail": "reason %s" % why}
        if n:
            add("wids-deauth-flood", "%s flood against %s on '%s' (%d frames in %.0f s)" % (kind.capitalize(), "every client" if dst == BROADCAST else dst,
                                                                                         name, n, max(span, 1)), "high",
                "%d unprotected %s frames in %.1f seconds from %s. Access points do not disconnect clients like this: it is a "
                "jamming tool (aireplay-ng, mdk4) forcing clients to reconnect — to capture their handshake / PMKID for offline "
                "cracking, or to push them onto an evil twin." % (n, kind, span, src), ev,
                "Locate the transmitter; enable PMF (802.11w) — required on WPA3, at least optional on WPA2 — so spoofed "
                "management frames are dropped; turn on rogue / deauth detection on the WLAN controller.", name, row)
        elif sub == d11.DEAUTH and dst == BROADCAST and len(times) >= 3 and src == bssid:
            add("wids-broadcast-deauth", "Repeated broadcast deauthentication on '%s'" % name, "medium",
                "%d broadcast deauthentication frames from %s. An access point sends one when it shuts down; repeated ones "
                "are a jamming tool or a WIPS containing this access point." % (len(times), src), ev,
                "Check whether a WIPS is containing the access point; otherwise locate the transmitter.", name, row)
        if bssid in pmf_required and len(times) >= 2:
            add("wids-spoofed-deauth-pmf", "Unprotected %s frames on PMF-required network '%s'" % (kind, name), "high",
                "'%s' requires management-frame protection, so its access points never send unprotected %s frames: these %d "
                "frames are forged (clients that negotiated PMF ignore them; legacy ones do not)." % (name, kind, len(times)), ev,
                "Locate the transmitter.", name, dict(row, event="spoofed " + kind))
    for bssid, ev_list in auth.items():
        n, span = bursts([t for t, _ in ev_list], W, max(T * 2, 40))
        if n:
            srcs = {s for _, s in ev_list}
            b = bss.get(bssid)
            name = (b["ssid"] if b else "") or bssid
            add("wids-auth-flood", "Authentication flood against '%s' (%d requests, %d sources)" % (name, n, len(srcs)), "medium",
                "%d authentication requests in %.1f s from %d station addresses: an mdk-style flood that exhausts the access "
                "point's client table (denial of service), or SAE commit flooding that burns CPU on WPA3 access points." % (
                    n, span, len(srcs)), {"bssid": bssid, "requests": n, "sources": len(srcs)},
                "Enable SAE anti-clogging tokens and client-table limits; locate the transmitter.", name,
                {"event": "auth flood", "source": "%d stations" % len(srcs), "target": bssid, "bssid": bssid, "count": len(ev_list),
                 "window": round(span, 1), "detail": "%d distinct sources" % len(srcs)})
    for bssid, ev_list in assoc.items():
        n, span = bursts([t for t, _ in ev_list], W, max(T * 2, 40))
        if n:
            b = bss.get(bssid)
            name = (b["ssid"] if b else "") or bssid
            add("wids-assoc-flood", "Association flood against '%s'" % name, "medium",
                "%d association requests in %.1f s." % (n, span), {"bssid": bssid, "requests": n},
                "Locate the transmitter; limit clients per radio.", name,
                {"event": "assoc flood", "source": "%d stations" % len({s for _, s in ev_list}), "target": bssid, "bssid": bssid,
                 "count": len(ev_list), "window": round(span, 1), "detail": ""})
    # beacon flood: many short-lived, locally administered BSSIDs that only beacon
    fake = [k for k, b in bss.items() if b["random_bssid"] and not b["clients"] and b["probe_responses"] == 0]
    if len(fake) >= args.beacon_flood:
        starts = sorted(first_beacon[k] for k in fake if k in first_beacon)
        n, span = bursts(starts, max(W, 30), args.beacon_flood)
        if n:
            add("wids-beacon-flood", "Beacon flood: %d fake networks appeared within %.0f s" % (n, span), "medium",
                "%d access points with random (locally administered) addresses, no clients and no probe responses appeared "
                "within %.0f seconds — the signature of a beacon flooder (mdk4 'b' mode): it hides real networks, crashes "
                "some clients and drowns the WLAN's rogue detection." % (n, span),
                {"fake_bssids": len(fake), "examples": [bss[k]["ssid"] for k in fake[:10]]},
                "Locate the transmitter (all from one radio: similar signal).", "air",
                {"event": "beacon flood", "source": "%d BSSIDs" % len(fake), "target": "", "bssid": "", "count": len(fake),
                 "window": round(span, 1), "detail": ", ".join(bss[k]["ssid"] for k in fake[:5])})
    for bssid, chans in beacon_chan.items():
        real = {c: t for c, t in chans.items() if c and len(t) >= 3}
        if len(real) >= 2:
            overlap = []
            items = sorted(real.items())
            for i in range(len(items)):
                for j in range(i + 1, len(items)):
                    a, bb = items[i][1], items[j][1]
                    if min(max(a), max(bb)) - max(min(a), min(bb)) > 2:
                        overlap.append((items[i][0], items[j][0]))
            if overlap:
                b = bss.get(bssid)
                name = (b["ssid"] if b else "") or bssid
                add("wids-bssid-clone", "BSSID %s ('%s') beacons on channels %s at the same time" % (
                    bssid, name, "/".join(str(c) for c in sorted(real))), "high",
                    "One access point address cannot be on two channels at once: a second radio clones the real access point "
                    "(same BSSID and SSID) — an evil twin built to be indistinguishable in a scan, usually paired with a "
                    "deauthentication flood on the real channel.", {"bssid": bssid, "ssid": name, "channels": sorted(real)},
                    "Locate the transmitter on the unexpected channel; enable PMF and server-certificate validation on clients.",
                    name, {"event": "cloned BSSID", "source": bssid, "target": "", "bssid": bssid, "count": sum(len(t) for t in real.values()),
                           "window": 0, "detail": "channels %s" % sorted(real)})
    for tx, names in probe_resp_names.items():
        if len(names) >= 3:
            add("wids-karma", "Karma / MANA responder %s answered probes for %d names" % (tx, len(names)), "critical",
                "One radio answers probe requests with every network name clients ask for (%s): an attack platform luring clients "
                "that remember open networks." % ", ".join(sorted(names)[:8]), {"transmitter": tx, "names": sorted(names)},
                "Locate the device now; remove open networks from client profiles.", tx,
                {"event": "karma", "source": tx, "target": "", "bssid": tx, "count": len(names), "window": 0,
                 "detail": ", ".join(sorted(names)[:6])})
    for bssid, n in csa.items():
        b = bss.get(bssid)
        name = (b["ssid"] if b else "") or bssid
        add("wids-channel-switch", "Channel switch announcements for '%s' (%d)" % (name, n), "low",
            "The access point announced a channel switch. Legitimate after radar detection (DFS) or an RF-plan change; forged "
            "announcements move clients onto an attacker's channel (multi-channel man-in-the-middle, KRACK-style).",
            {"bssid": bssid, "frames": n}, "Correlate with the controller's channel changes; enable PMF so forged action frames are dropped.",
            name, {"event": "channel switch", "source": bssid, "target": "", "bssid": bssid, "count": n, "window": 0, "detail": ""})
    return out, rows


async def run(args) -> int:
    report = core.Report("wifiattackdetect", __version__, targets=1)
    try:
        frames, where = await asyncio.to_thread(cap.gather, args, "wifiattackdetect", core)
    except cap.CaptureError as e:
        raise core.TargetError(str(e))
    except (OSError, ValueError) as e:
        raise core.TargetError("cannot read %s: %s" % (args.pcap, e))
    bss = wifi.bss_table(frames)
    report.findings, report.results = analyse(frames, bss, args)
    if args.ssid:
        keep = {n.lower() for n in args.ssid}
        report.findings = [f for f in report.findings if any(k in f.host.lower() or k in str(f.evidence.get("ssid", "")).lower() for k in keep)]
    core.info("wifiattackdetect: %d management frame(s) watched, %d attack indicator(s)" % (
        sum(1 for f in frames if f.type == d11.MGMT), len(report.findings)), args.quiet)
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("wifiattackdetect", "Passive wireless intrusion detection: deauthentication / disassociation floods, spoofed "
                         "deauthentication on PMF networks, authentication and association floods, beacon floods, cloned "
                         "BSSIDs (evil twins), karma / MANA responders and channel-switch announcements. Transmits nothing.",
                         __version__,
                         epilog="examples:\n  sudo wifiattackdetect --monitor wlan0 --duration 900 -o wids.json\n"
                                "  sudo wifiattackdetect -i wlan0mon --channels 6 --no-hop --duration 3600\n"
                                "  wifiattackdetect --pcap incident.pcapng")
    cap.add_capture_args(p, duration=300)
    g = p.add_argument_group("detection")
    g.add_argument("--window", type=float, default=10.0, metavar="S", help="sliding window for flood detection (default %(default)s s)")
    g.add_argument("--threshold", type=int, default=20, metavar="N", help="deauth / disassoc frames per window that make a flood (default %(default)s)")
    g.add_argument("--beacon-flood", type=int, default=25, metavar="N", help="fake networks that make a beacon flood (default %(default)s)")
    p.set_defaults(no_targets_ok=True)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
