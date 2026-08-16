#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
 TIMESTAMPPROBE
 ICMP Timestamp Response Checker - CLI + Web App
--------------------------------------------------------------------------------
 Author  : Karanam Shrivasta
 GitHub  : https://github.com/mrshrivasta
 LinkedIn: https://www.linkedin.com/in/karanam-shrivasta/
 Version : 1.0.0
--------------------------------------------------------------------------------
 WHAT THIS IS ABOUT

   ICMP type 13 asks a host "what time is it?" and type 14 answers, in
   milliseconds since midnight UTC. It was designed in 1981 for clock
   synchronisation, a job NTP has done properly since 1985, and almost nothing
   needs it now. What it still does is answer questions nobody meant to publish:

     THE CLOCK        A reply reveals the host's clock to the millisecond. Skew
                      against your own clock is a stable fingerprint - two
                      addresses whose clocks agree to a few milliseconds and
                      drift together are very likely the same machine, which is
                      how load balancers and NAT pools get counted.
     THE TIMEZONE     The reply is supposed to be UTC. A host that answers in
                      local time - which many do - tells you roughly where it is.
     ALIVE            It answers even when echo (ordinary ping) is blocked, so it
                      is a liveness check that gets through firewalls tuned only
                      against ping.
     THE UPTIME       Successive replies give a clock rate. A clock running fast
                      or slow, or one that jumps, says something about the host.

   None of this is a vulnerability on its own. It is disclosure - information
   leaving a host that nobody decided to publish - and it is the sort of thing
   that ends up in a compliance finding (PCI DSS flags it) far more often than in
   an incident.

 *** IT PROBES. IT SENDS PACKETS TO HOSTS YOU NAME. ***
   This is not a passive tool. Every check transmits an ICMP timestamp request to
   the address you give it, so the target sees your address and may log it. Only
   run it against hosts you are responsible for or have permission to test. The
   tool asks before probing anything outside your own machine.

 *** A NON-ANSWER IS NOT A CLEAN RESULT ***
   Silence means one of several things: the host ignores type 13, a firewall
   dropped the request, a firewall dropped the reply, or the host is down. This
   tool cannot tell those apart from where it runs, and it never reports silence
   as "not disclosing".

 *** CLOCK SKEW IS A HINT, NOT AN IDENTITY ***
   Two hosts with similar skew may be one machine, or two machines synchronised
   to the same NTP server - which is most machines. Correlation here is a lead to
   follow, never a conclusion.

 READ-ONLY ON THIS MACHINE
   It changes no setting and no firewall rule. Where a fix exists it is printed
   for you to run.

 LEGAL DISCLAIMER
   Probing hosts you do not own may be illegal. Provided "as is" with no
   warranty; the author accepts no liability for any loss or damage.
================================================================================
"""

from __future__ import annotations

import argparse
import csv
import html as _html
import io
import ipaddress
import json
import math
import os
import platform
import random
import re
import select
import shutil
import socket
import sqlite3
import struct
import sys
import textwrap
import time
from datetime import datetime, timedelta, timezone

APP_NAME = "TimestampProbe"
APP_SHORT = "TSPROBE"
VERSION = "1.0.0"
AUTHOR = "Karanam Shrivasta"
GITHUB = "https://github.com/mrshrivasta"
LINKEDIN = "https://www.linkedin.com/in/karanam-shrivasta/"
DEFAULT_DB = os.environ.get("TSPROBE_DB", "tsprobe.db")

IT_PROBES = (
    "This is not a passive tool. Every check transmits an ICMP timestamp request to the "
    "address you give it, so the target sees your address and may log it. Only run it "
    "against hosts you are responsible for or have permission to test."
)
SILENCE_IS_AMBIGUOUS = (
    "A host that does not answer may be ignoring type 13, may be behind a firewall that "
    "dropped the request, may be behind one that dropped the reply, or may be down. This "
    "tool cannot tell those apart, and never reports silence as 'not disclosing'."
)
SKEW_IS_A_HINT = (
    "Clock skew is a hint, not an identity. Two addresses with similar skew may be one "
    "machine behind a load balancer, or two machines synchronised to the same NTP server - "
    "which is most machines. Correlation here is a lead to follow, never a conclusion."
)
NOT_A_VULNERABILITY = (
    "Answering a timestamp request is disclosure, not a vulnerability. Nothing is broken and "
    "nothing can be exploited directly; information simply leaves the host that nobody "
    "decided to publish. It appears in compliance findings far more often than in incidents."
)
DISCLAIMER_SHORT = (
    "Sends ICMP timestamp requests to hosts you name. A reply discloses the host's clock, "
    "often its timezone, and that it is alive even when ping is blocked. Silence is "
    "ambiguous and skew is a hint, not an identity."
)
DISCLAIMER_LONG = textwrap.dedent(
    """\
    IT PROBES. Every check transmits an ICMP timestamp request to the address you give it.
    The target sees your address and may log it. Probing hosts you do not own may be illegal
    - only run this against machines you are responsible for or have permission to test.

    A NON-ANSWER IS NOT A CLEAN RESULT. Silence means the host ignores type 13, or a firewall
    dropped the request, or a firewall dropped the reply, or the host is down. This tool
    cannot tell those apart from where it runs and never reports silence as "not
    disclosing".

    CLOCK SKEW IS A HINT, NOT AN IDENTITY. Two addresses with similar skew may be one machine
    behind a load balancer, or two machines synchronised to the same NTP server. Correlation
    is a lead, never a conclusion.

    ANSWERING IS DISCLOSURE, NOT A VULNERABILITY. Nothing is broken and nothing can be
    exploited directly. It appears in compliance findings far more often than in incidents.

    THE MEASUREMENT INCLUDES THE NETWORK. Skew computed from a single exchange contains the
    round trip, so a slow or asymmetric path shows up as apparent skew. Several samples and
    the minimum round trip are used to reduce that, and it is never removed entirely.

    READ-ONLY ON THIS MACHINE. It changes no setting and no firewall rule. Fixes are printed
    for you to run.

    Provided "as is" with no warranty; the author accepts no liability for any loss or
    damage."""
)

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_WEIGHT = {"critical": 35.0, "high": 18.0, "medium": 8.0, "low": 3.0, "info": 0.0}
SEV_COLOR = {"critical": "#e5484d", "high": "#f76808", "medium": "#ffb224",
             "low": "#3e9dd8", "info": "#8b8f9b"}
STATE_COLOR = {"discloses": "#f76808", "silent": "#8b8f9b", "unreachable": "#8b8f9b",
               "error": "#e5484d", "nonstandard": "#ffb224"}


def risk_band(score: float, checked: bool = True) -> tuple[str, str]:
    if not checked:
        return "not checked", "#8b8f9b"
    if score >= 30:
        return "disclosing plenty", "#f76808"
    if score >= 15:
        return "worth closing", "#ffb224"
    if score >= 6:
        return "minor disclosure", "#3e9dd8"
    if score > 0:
        return "minor notes", "#3e9dd8"
    return "nothing disclosed", "#30a46c"


# =============================================================================
# SECTION 1 - Utilities
# =============================================================================

def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def ts_pretty(iso: str | None) -> str:
    if not iso:
        return "-"
    try:
        return datetime.fromisoformat(iso).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return iso


def clamp(v, lo, hi):
    return max(lo, min(hi, v))


def html_escape(s) -> str:
    return _html.escape("" if s is None else str(s), quote=True)


def shorten(s, n=90) -> str:
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[:n - 1] + "\u2026"


def ago(iso: str | None) -> str:
    if not iso:
        return "never"
    try:
        delta = (datetime.now(timezone.utc) - datetime.fromisoformat(iso)).total_seconds()
    except Exception:
        return "-"
    if delta < 0:
        return "in the future"
    d, r = divmod(int(delta), 86400)
    h, r = divmod(r, 3600)
    m, s = divmod(r, 60)
    if d:
        return f"{d}d {h}h ago"
    if h:
        return f"{h}h {m}m ago"
    if m:
        return f"{m}m ago"
    return f"{s}s ago"


def is_root() -> bool:
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def F(category, title, severity, description, evidence="", advice="", fix=""):
    return {"category": category, "title": title, "severity": severity,
            "description": description, "evidence": str(evidence)[:2500],
            "advice": advice, "fix": fix}


class Result:
    def __init__(self, name: str):
        self.name = name
        self.data = None
        self.status = "ok"
        self.detail = ""

    def unavailable(self, detail):
        self.status, self.detail = "unavailable", detail
        return self

    def partial(self, detail):
        self.status = "partial"
        self.detail = " ".join((self.detail + "; " + detail).strip("; ").split())[:400]
        return self


# =============================================================================
# SECTION 2 - The packets
#   Timestamps are milliseconds since midnight UTC, in three 32-bit fields:
#   originate (written by us), receive (when the target got it) and transmit
#   (when the target answered). All the analysis comes out of those three
#   numbers plus the time we saw the reply.
# =============================================================================

ICMP_ECHO_REQUEST = 8
ICMP_ECHO_REPLY = 0
ICMP_TIMESTAMP_REQUEST = 13
ICMP_TIMESTAMP_REPLY = 14
ICMP_DEST_UNREACH = 3
ICMP_TIME_EXCEEDED = 11

MS_PER_DAY = 86_400_000
STANDARD_BIT = 0x80000000          # set = the host is NOT using UTC milliseconds

UNREACH_CODES = {
    0: "network unreachable", 1: "host unreachable", 2: "protocol unreachable",
    3: "port unreachable", 4: "fragmentation needed", 9: "network administratively "
    "prohibited", 10: "host administratively prohibited",
    13: "communication administratively prohibited - something filtered this deliberately",
}


def checksum16(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ms_since_midnight_utc(when: float | None = None) -> int:
    """Our own clock in the same units the protocol uses."""
    t = when if when is not None else time.time()
    dt = datetime.fromtimestamp(t, timezone.utc)
    return int((dt.hour * 3600 + dt.minute * 60 + dt.second) * 1000
               + dt.microsecond / 1000) % MS_PER_DAY


def build_timestamp_request(ident: int, seq: int, originate: int | None = None) -> bytes:
    """An ICMP timestamp request (type 13). 20 bytes, no payload."""
    orig = ms_since_midnight_utc() if originate is None else originate
    body = struct.pack("!BBHHH", ICMP_TIMESTAMP_REQUEST, 0, 0, ident & 0xFFFF,
                       seq & 0xFFFF)
    body += struct.pack("!III", orig & 0xFFFFFFFF, 0, 0)
    csum = checksum16(body)
    return body[:2] + struct.pack("!H", csum) + body[4:]


def build_echo_request(ident: int, seq: int) -> bytes:
    """An echo request, used only to tell 'ignores type 13' from 'host is down'."""
    body = struct.pack("!BBHHH", ICMP_ECHO_REQUEST, 0, 0, ident & 0xFFFF, seq & 0xFFFF)
    body += b"tsprobe" + bytes(9)
    csum = checksum16(body)
    return body[:2] + struct.pack("!H", csum) + body[4:]


def parse_icmp_reply(packet: bytes) -> dict | None:
    """An IPv4 packet from a raw socket, decoded if it is ICMP."""
    if len(packet) < 20:
        return None
    ihl = (packet[0] & 0x0F) * 4
    if len(packet) < ihl + 8 or packet[9] != 1:
        return None
    src = socket.inet_ntop(socket.AF_INET, packet[12:16])
    ttl = packet[8]
    body = packet[ihl:]
    icmp_type, code = body[0], body[1]
    out = {"src": src, "ttl": ttl, "type": icmp_type, "code": code,
           "checksum_ok": checksum16(body[:2] + b"\x00\x00" + body[4:])
           == struct.unpack("!H", body[2:4])[0]}
    if icmp_type in (ICMP_TIMESTAMP_REPLY, ICMP_TIMESTAMP_REQUEST):
        if len(body) < 20:
            return None
        ident, seq = struct.unpack("!HH", body[4:8])
        orig, recv, tx = struct.unpack("!III", body[8:20])
        out.update({"ident": ident, "seq": seq, "originate_raw": orig,
                    "receive_raw": recv, "transmit_raw": tx})
        return out
    if icmp_type in (ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST) and len(body) >= 8:
        ident, seq = struct.unpack("!HH", body[4:8])
        out.update({"ident": ident, "seq": seq})
        return out
    if icmp_type in (ICMP_DEST_UNREACH, ICMP_TIME_EXCEEDED) and len(body) >= 8:
        out["reason"] = UNREACH_CODES.get(code, f"code {code}")
        # the quoted packet says which of our probes it refers to
        quoted = body[8:]
        if len(quoted) >= 28:
            q_ihl = (quoted[0] & 0x0F) * 4
            if len(quoted) >= q_ihl + 8:
                out["quoted_type"] = quoted[q_ihl]
                out["quoted_ident"] = struct.unpack(
                    "!H", quoted[q_ihl + 4:q_ihl + 6])[0]
        return out
    return out


def interpret_timestamp(raw: int) -> dict:
    """A timestamp field, and whether the host is using the standard format.

    The high bit means "this is not milliseconds since midnight UTC". A host that
    sets it is being honest about using something else; a host that leaves it
    clear while sending local time is not, and that is the more common case.
    """
    non_standard = bool(raw & STANDARD_BIT)
    value = raw & 0x7FFFFFFF if non_standard else raw
    out = {"raw": raw, "non_standard_bit": non_standard, "value": value,
           "in_range": 0 <= value < MS_PER_DAY, "time_of_day": None}
    if out["in_range"]:
        hours, rem = divmod(value, 3_600_000)
        minutes, rem = divmod(rem, 60_000)
        seconds, millis = divmod(rem, 1000)
        out["time_of_day"] = f"{hours:02d}:{minutes:02d}:{seconds:02d}.{millis:03d}"
        out["hours"] = hours
    return out


def analyse_exchange(sent_at: float, received_at: float, reply: dict) -> dict:
    """Everything one request-and-reply pair reveals.

    The round trip is the honest limit here: the host's clock is read at some
    unknown point between our send and our receive, so the skew we compute
    carries up to half the round trip as error. That is reported rather than
    quietly ignored.
    """
    orig = interpret_timestamp(reply["originate_raw"])
    recv = interpret_timestamp(reply["receive_raw"])
    tx = interpret_timestamp(reply["transmit_raw"])
    rtt_ms = (received_at - sent_at) * 1000.0
    our_receive_ms = ms_since_midnight_utc(received_at)
    our_send_ms = ms_since_midnight_utc(sent_at)

    # midpoint of our two readings is the best estimate of "our clock when theirs
    # was read", which is the standard way of doing this
    midpoint = (our_send_ms + our_receive_ms) / 2.0
    remote = recv["value"] if recv["in_range"] else None
    skew_ms = None
    if remote is not None:
        skew_ms = remote - midpoint
        # a reading either side of midnight wraps; correct it rather than
        # reporting a 24-hour skew
        if skew_ms > MS_PER_DAY / 2:
            skew_ms -= MS_PER_DAY
        elif skew_ms < -MS_PER_DAY / 2:
            skew_ms += MS_PER_DAY

    processing_ms = None
    if recv["in_range"] and tx["in_range"]:
        processing_ms = tx["value"] - recv["value"]
        if processing_ms < 0:
            processing_ms += MS_PER_DAY
        if processing_ms > 60_000:
            processing_ms = None            # nonsense; the fields disagree

    out = {"rtt_ms": round(rtt_ms, 3), "skew_ms": round(skew_ms, 1)
           if skew_ms is not None else None,
           "skew_uncertainty_ms": round(rtt_ms / 2.0, 3),
           "processing_ms": processing_ms,
           "originate": orig, "receive": recv, "transmit": tx,
           "our_midpoint_ms": round(midpoint, 1),
           "echoed_originate_ok": None, "timezone_offset_hours": None,
           "non_standard": orig["non_standard_bit"] or recv["non_standard_bit"]
           or tx["non_standard_bit"]}
    if skew_ms is not None:
        out["timezone_offset_hours"] = _timezone_guess(skew_ms)
    return out


def _timezone_guess(skew_ms: float) -> dict | None:
    """A skew close to a whole number of hours usually means local time, not skew.

    A machine whose clock is genuinely wrong by exactly 5 hours and 30 minutes is
    far less likely than one in India answering in local time.
    """
    hours = skew_ms / 3_600_000.0
    nearest = round(hours * 4) / 4          # quarter-hour resolution covers all real zones
    if abs(nearest) < 0.2:
        return None
    residual_ms = abs(skew_ms - nearest * 3_600_000)
    # A host in a timezone can also have a slightly wrong clock, so some residual
    # has to be allowed - but 90s was loose enough to call an 8-second gap a
    # quarter-hour zone. 15s covers a host whose NTP is merely lagging while
    # refusing to invent a zone out of ordinary drift.
    if residual_ms > 15_000:
        return None
    return {"offset_hours": nearest, "residual_ms": round(residual_ms, 1),
            "label": f"UTC{'+' if nearest >= 0 else ''}{nearest:g}"}


def summarise_samples(samples: list[dict]) -> dict:
    """Several exchanges, reduced to what is actually defensible.

    The sample with the smallest round trip is the most trustworthy, because it
    contains the least network. That one is used for the skew rather than the
    mean, which a single slow packet would drag.
    """
    good = [s for s in samples if s.get("skew_ms") is not None]
    out = {"count": len(samples), "usable": len(good), "skew_ms": None,
           "skew_uncertainty_ms": None, "best_rtt_ms": None, "rtt_min": None,
           "rtt_max": None, "rtt_mean": None, "skew_spread_ms": None,
           "drift_ms_per_sec": None, "timezone": None, "non_standard": False}
    rtts = [s["rtt_ms"] for s in samples if s.get("rtt_ms") is not None]
    if rtts:
        out["rtt_min"] = round(min(rtts), 3)
        out["rtt_max"] = round(max(rtts), 3)
        out["rtt_mean"] = round(sum(rtts) / len(rtts), 3)
    if not good:
        return out
    best = min(good, key=lambda s: s["rtt_ms"])
    out["skew_ms"] = best["skew_ms"]
    out["skew_uncertainty_ms"] = best["skew_uncertainty_ms"]
    out["best_rtt_ms"] = best["rtt_ms"]
    skews = [s["skew_ms"] for s in good]
    out["skew_spread_ms"] = round(max(skews) - min(skews), 1)
    out["timezone"] = best.get("timezone_offset_hours")
    out["non_standard"] = any(s.get("non_standard") for s in good)
    # drift: how the skew moves across the samples, in ms per second of wall time
    if len(good) >= 3:
        times = [s.get("at_monotonic") for s in good]
        if all(t is not None for t in times):
            span = times[-1] - times[0]
            if span > 0.5:
                out["drift_ms_per_sec"] = round(
                    (good[-1]["skew_ms"] - good[0]["skew_ms"]) / span, 3)
    return out


# =============================================================================
# SECTION 3 - Probing
#   This is the part that transmits. Every path through it is reached only after
#   the caller has confirmed, and it never probes anything it was not given.
# =============================================================================

PRIVATE_NETS = [ipaddress.ip_network(x) for x in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                 "169.254.0.0/16")]
DOC_NETS = [ipaddress.ip_network(x) for x in
            ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def classify_target(host: str) -> dict:
    """What kind of address this is, so the tool can say when a probe leaves
    your own network."""
    out = {"host": host, "resolved": None, "kind": "unknown", "error": None,
           "is_local": False, "note": ""}
    try:
        addr = ipaddress.ip_address(host)
        out["resolved"] = str(addr)
    except ValueError:
        try:
            out["resolved"] = socket.gethostbyname(host)
            addr = ipaddress.ip_address(out["resolved"])
            out["note"] = f"'{host}' resolved to {out['resolved']}"
        except (socket.gaierror, ValueError) as e:
            out["error"] = f"'{host}' could not be resolved: {e}"
            return out
    if addr.version != 4:
        out["error"] = ("ICMP timestamps are IPv4 only - there is no IPv6 equivalent, "
                        "which is one of the few things IPv6 simplified")
        return out
    if addr.is_loopback:
        out["kind"], out["is_local"] = "loopback", True
        out["note"] += " This is this machine, so probing it is entirely local."
    elif any(addr in n for n in DOC_NETS):
        out["kind"] = "documentation"
        out["note"] += (" This is a documentation range (RFC 5737) - it is not a real host, "
                        "so a probe will simply go nowhere.")
    elif any(addr in n for n in PRIVATE_NETS):
        out["kind"], out["is_local"] = "private", True
        out["note"] += " A private address, so the probe stays inside your own network."
    elif addr.is_multicast:
        out["kind"] = "multicast"
        out["error"] = ("probing a multicast address would ask every host in the group to "
                        "answer, which this tool will not do")
    else:
        out["kind"] = "public"
        out["note"] += (" This is a PUBLIC address. The probe leaves your network and the "
                        "owner may log it.")
    return out


def probe_host(host: str, count: int = 4, timeout: float = 2.0,
               interval: float = 0.3, also_echo: bool = True,
               on_sample=None) -> Result:
    """Send timestamp requests and analyse whatever comes back.

    Also sends one echo request when the timestamp goes unanswered, purely to
    separate "this host ignores type 13" from "this host is not there" - which
    is the difference between a finding and nothing at all.
    """
    r = Result("probe")
    info = classify_target(host)
    r.data = {"host": host, "target": info, "samples": [], "summary": {},
              "state": "unknown", "transmitted": True, "sent": 0, "received": 0,
              "echo_replied": None, "errors": [], "started": now_iso()}
    if info.get("error"):
        return r.unavailable(info["error"])
    dest = info["resolved"]

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        sock.settimeout(0.2)
    except PermissionError:
        return r.unavailable(
            "sending ICMP requires root. Nothing was probed - which is not the same as the "
            "target not answering. Run with sudo, or grant CAP_NET_RAW.")
    except OSError as e:
        return r.unavailable(f"a raw socket could not be opened: {e}")

    ident = os.getpid() & 0xFFFF
    try:
        for seq in range(1, count + 1):
            packet = build_timestamp_request(ident, seq)
            sent_at = time.time()
            sent_mono = time.monotonic()
            try:
                sock.sendto(packet, (dest, 0))
                r.data["sent"] += 1
            except OSError as e:
                r.data["errors"].append(f"send {seq}: {e}")
                continue
            deadline = time.time() + timeout
            while time.time() < deadline:
                ready, _, _ = select.select([sock], [], [], 0.05)
                if not ready:
                    continue
                try:
                    packet_in, _addr = sock.recvfrom(2048)
                except OSError:
                    break
                received_at = time.time()
                reply = parse_icmp_reply(packet_in)
                if not reply or reply["src"] != dest:
                    continue
                if reply["type"] == ICMP_TIMESTAMP_REQUEST:
                    continue                     # our own packet on loopback
                if reply["type"] in (ICMP_DEST_UNREACH, ICMP_TIME_EXCEEDED):
                    if reply.get("quoted_ident") in (ident, None):
                        r.data["state"] = "unreachable"
                        r.data["errors"].append(
                            f"the network answered instead of the host: "
                            f"{reply.get('reason')}")
                        deadline = 0
                    continue
                if reply["type"] != ICMP_TIMESTAMP_REPLY:
                    continue
                if reply.get("ident") != ident:
                    continue
                sample = analyse_exchange(sent_at, received_at, reply)
                sample.update({"seq": seq, "at": now_iso(),
                               "at_monotonic": time.monotonic(),
                               "ttl": reply["ttl"],
                               "checksum_ok": reply["checksum_ok"],
                               "echoed_originate_ok":
                                   sample["originate"]["value"] ==
                                   (ms_since_midnight_utc(sent_at)
                                    if not sample["originate"]["non_standard_bit"]
                                    else sample["originate"]["value"])})
                r.data["samples"].append(sample)
                r.data["received"] += 1
                if on_sample:
                    on_sample(sample)
                break
            if seq < count:
                time.sleep(interval)

        if r.data["samples"]:
            r.data["state"] = "discloses"
        elif r.data["state"] != "unreachable":
            r.data["state"] = "silent"

        # only when it stayed quiet: is the host there at all?
        if also_echo and r.data["state"] == "silent":
            try:
                echo = build_echo_request(ident, 99)
                sock.sendto(echo, (dest, 0))
                r.data["sent"] += 1
                deadline = time.time() + timeout
                r.data["echo_replied"] = False
                while time.time() < deadline:
                    ready, _, _ = select.select([sock], [], [], 0.05)
                    if not ready:
                        continue
                    packet_in, _addr = sock.recvfrom(2048)
                    reply = parse_icmp_reply(packet_in)
                    if (reply and reply["src"] == dest
                            and reply["type"] == ICMP_ECHO_REPLY
                            and reply.get("ident") == ident):
                        r.data["echo_replied"] = True
                        break
            except OSError as e:
                r.data["errors"].append(f"echo: {e}")
    except KeyboardInterrupt:
        r.partial("interrupted before all samples were taken")
    finally:
        try:
            sock.close()
        except Exception:
            pass

    r.data["summary"] = summarise_samples(r.data["samples"])
    r.data["ended"] = now_iso()
    if r.data["errors"]:
        r.partial("; ".join(r.data["errors"][:3]))
    return r


def correlate(results: list[dict]) -> list[dict]:
    """Group targets whose clocks agree closely enough to be worth a look.

    This is the part most likely to be over-read, so the grouping is deliberately
    conservative and every group carries the reason it might mean nothing.
    """
    usable = [x for x in results
              if x.get("summary", {}).get("skew_ms") is not None]
    groups: list[dict] = []
    for item in usable:
        skew = item["summary"]["skew_ms"]
        placed = False
        for g in groups:
            # the tolerance has to cover the measurement error of both
            tolerance = max(50.0, g["uncertainty"] + item["summary"]
                            ["skew_uncertainty_ms"] + 20.0)
            if abs(skew - g["skew_ms"]) <= tolerance:
                g["members"].append(item)
                g["skew_ms"] = sum(x["summary"]["skew_ms"] for x in g["members"]) \
                    / len(g["members"])
                g["uncertainty"] = max(g["uncertainty"],
                                       item["summary"]["skew_uncertainty_ms"])
                placed = True
                break
        if not placed:
            groups.append({"skew_ms": skew, "members": [item],
                           "uncertainty": item["summary"]["skew_uncertainty_ms"]})
    out = []
    for g in groups:
        if len(g["members"]) < 2:
            continue
        out.append({
            "skew_ms": round(g["skew_ms"], 1),
            "tolerance_ms": round(g["uncertainty"] + 20.0, 1),
            "hosts": [x["host"] for x in g["members"]],
            "count": len(g["members"]),
        })
    return sorted(out, key=lambda g: -g["count"])


def local_settings() -> Result:
    """Whether THIS machine answers timestamp requests, and how to stop it."""
    r = Result("local")
    r.data = {"settings": {}, "available": False}
    checks = [
        ("/proc/sys/net/ipv4/icmp_echo_ignore_all", 0, "info",
         "Whether this host ignores ALL ICMP echo requests. Not the timestamp setting, "
         "shown because people often assume it covers everything - it does not."),
        ("/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts", 1, "low",
         "Whether broadcast pings are ignored. Should be on; answering them is an "
         "amplification vector."),
        ("/proc/sys/net/ipv4/icmp_ratelimit", None, None,
         "How aggressively ICMP replies are rate limited, in milliseconds."),
        ("/proc/sys/net/ipv4/icmp_ratemask", None, None,
         "Which ICMP types the rate limit applies to, as a bitmask."),
    ]
    for path, want, sev, why in checks:
        value = None
        try:
            with open(path) as fh:
                value = int(fh.read().strip())
        except (OSError, ValueError):
            pass
        r.data["settings"][os.path.basename(path)] = {
            "path": path, "value": value, "expected": want, "severity": sev,
            "why": why, "present": value is not None,
            "mismatch": want is not None and value is not None and value != want}
    r.data["available"] = any(v["present"] for v in r.data["settings"].values())
    if not r.data["available"]:
        return r.unavailable(
            "no ICMP sysctls could be read, so this machine's own behaviour was not "
            "checked. Note that Linux has NO sysctl to disable timestamp replies - the "
            "kernel always answers, and it has to be stopped at the firewall.")
    return r


# =============================================================================
# SECTION 4 - Findings
# =============================================================================

def analyse(results: list[Result], local: Result, groups: list[dict]) -> list[dict]:
    out: list[dict] = []
    ok = [r for r in results if r.status != "unavailable" and r.data]
    disclosing = [r for r in ok if r.data["state"] == "discloses"]
    silent = [r for r in ok if r.data["state"] == "silent"]
    unreachable = [r for r in ok if r.data["state"] == "unreachable"]
    failed = [r for r in results if r.status == "unavailable"]

    if not ok:
        out.append(F("Probe", "Nothing was probed", "info",
                     "; ".join(r.detail for r in failed)[:400] or "no targets given.",
                     "", "Nothing was checked, which is not the same as nothing being "
                         "disclosed."))
        return out

    # ---- hosts that answered ----
    if disclosing:
        out.append(F("Disclosure", f"{len(disclosing)} host(s) answer ICMP timestamp "
                     f"requests", "medium",
                     "Each reply gives away the host's clock to the millisecond.",
                     "\n".join(_host_line(r) for r in disclosing[:12]),
                     NOT_A_VULNERABILITY + " It is worth closing because nothing needs it: "
                     "NTP has done clock synchronisation properly since 1985.",
                     fix="# Linux has NO sysctl for this - the kernel always answers.\n"
                         "# It has to be dropped at the firewall:\n"
                         "sudo iptables -A INPUT -p icmp --icmp-type timestamp-request "
                         "-j DROP\n"
                         "sudo iptables -A OUTPUT -p icmp --icmp-type timestamp-reply "
                         "-j DROP"))
        for r in disclosing:
            d = r.data
            s = d["summary"]
            host = d["host"]
            first = d["samples"][0]

            if s.get("timezone"):
                tz = s["timezone"]
                out.append(F("Timezone", f"{host} appears to answer in local time "
                             f"({tz['label']})", "medium",
                             f"Its clock differs from ours by {tz['offset_hours']:g} hours, "
                             f"which is a whole timezone offset rather than drift.",
                             f"skew {s['skew_ms']:.0f} ms = {tz['offset_hours']:g}h "
                             f"+ {tz['residual_ms']:.0f} ms\n"
                             f"host clock reads {first['receive']['time_of_day']}",
                             "The protocol says timestamps are UTC. A host answering in "
                             "local time narrows down roughly where it is - a machine whose "
                             "clock is wrong by exactly this much is far less likely than "
                             "one in that timezone. It is a guess, not a location."))
            elif s.get("skew_ms") is not None:
                skew = abs(s["skew_ms"])
                if skew > 300_000:
                    sev, note = "medium", ("more than five minutes out. Kerberos and TLS "
                                           "both care about this, and certificate "
                                           "validation starts failing")
                elif skew > 5_000:
                    sev, note = "low", ("several seconds out, which usually means NTP is "
                                        "not running or cannot reach a server")
                else:
                    sev, note = "info", "closely synchronised with this machine"
                out.append(F("Clock", f"{host}'s clock is "
                             f"{_fmt_skew(s['skew_ms'])} against ours", sev,
                             f"Measured to within {s['skew_uncertainty_ms']:.1f} ms - "
                             f"{note}.",
                             f"host clock reads {first['receive']['time_of_day']} UTC\n"
                             f"skew {s['skew_ms']:.1f} ms "
                             f"(+/- {s['skew_uncertainty_ms']:.1f} ms from the round trip)\n"
                             f"round trip min/mean/max "
                             f"{s['rtt_min']}/{s['rtt_mean']}/{s['rtt_max']} ms",
                             "The uncertainty is half the round trip, because the host's "
                             "clock is read at an unknown moment between our send and our "
                             "receive. This uses the sample with the shortest round trip, "
                             "which carries the least network."))

            if s.get("non_standard"):
                out.append(F("Format", f"{host} sets the non-standard time bit", "low",
                             "The high bit of a timestamp field means the value is not "
                             "milliseconds since midnight UTC.",
                             f"originate raw 0x{first['originate']['raw']:08x}\n"
                             f"receive   raw 0x{first['receive']['raw']:08x}",
                             "The host is being honest that it uses some other "
                             "representation. Uncommon, and it means the clock reading "
                             "above should not be trusted as a time of day."))

            if s.get("drift_ms_per_sec") is not None \
                    and abs(s["drift_ms_per_sec"]) > 0.5:
                out.append(F("Clock", f"{host}'s clock is drifting measurably", "low",
                             f"The skew moved {s['drift_ms_per_sec']:.2f} ms per second "
                             f"across the samples.",
                             f"spread {s['skew_spread_ms']} ms over {s['count']} samples",
                             "A clock running visibly fast or slow within a few seconds of "
                             "sampling is not being disciplined by NTP. It can also just be "
                             "a noisy path - the spread against the round trip range is "
                             "what tells you which."))

            bad_echo = [x for x in d["samples"] if x.get("checksum_ok") is False]
            if bad_echo:
                out.append(F("Format", f"{host} sent {len(bad_echo)} reply(ies) with a bad "
                             f"checksum", "low",
                             "The ICMP checksum did not verify.",
                             f"{len(bad_echo)} of {len(d['samples'])} samples",
                             "Usually a middlebox rewriting packets, or an unusual stack. "
                             "Worth noting because it means something between you and the "
                             "host is not passing traffic untouched."))

            proc = [x["processing_ms"] for x in d["samples"]
                    if x.get("processing_ms") is not None]
            if proc and max(proc) > 100:
                out.append(F("Clock", f"{host} took up to {max(proc)} ms to turn the "
                             f"request around", "info",
                             "The gap between its receive and transmit timestamps.",
                             f"processing times: {', '.join(str(p) for p in proc[:6])} ms",
                             "A busy or rate-limiting host shows up here. It is also how "
                             "some stacks behave normally, so it is context rather than a "
                             "finding."))

    # ---- hosts that stayed quiet ----
    if silent:
        ignoring = [r for r in silent if r.data.get("echo_replied") is True]
        gone = [r for r in silent if r.data.get("echo_replied") is False]
        unknown = [r for r in silent if r.data.get("echo_replied") is None]
        if ignoring:
            out.append(F("Silent", f"{len(ignoring)} host(s) are up but do not answer "
                         f"timestamps", "info",
                         "They replied to an echo request but ignored type 13.",
                         "\n".join(f"  {r.data['host']}" for r in ignoring[:10]),
                         "This is the result you want. The host is reachable and simply "
                         "does not disclose its clock - either the stack does not implement "
                         "it or a firewall drops it."))
        if gone:
            out.append(F("Silent", f"{len(gone)} host(s) answered nothing at all", "info",
                         "Neither the timestamp request nor an echo request got a reply.",
                         "\n".join(f"  {r.data['host']}" for r in gone[:10]),
                         SILENCE_IS_AMBIGUOUS + " Since echo was also ignored, the most "
                         "likely explanations are that the host is down or that ICMP is "
                         "filtered entirely."))
        if unknown:
            out.append(F("Silent", f"{len(unknown)} host(s) did not answer", "info",
                         "No timestamp reply came back.",
                         "\n".join(f"  {r.data['host']}" for r in unknown[:10]),
                         SILENCE_IS_AMBIGUOUS))
    if unreachable:
        out.append(F("Unreachable", f"{len(unreachable)} host(s) - the network answered "
                     f"instead", "info",
                     "A router replied with an unreachable or time-exceeded message.",
                     "\n".join(f"  {r.data['host']}: "
                               f"{'; '.join(r.data['errors'][:2])}"
                               for r in unreachable[:8]),
                     "The probe did not reach the host, so nothing is known about whether "
                     "it would have answered. A 'communication administratively prohibited' "
                     "reply means something filtered it deliberately."))
    for r in failed:
        out.append(F("Probe", f"{r.name} could not run", "info", r.detail, "",
                     "Nothing was checked for this target."))

    # ---- correlation ----
    if groups:
        for g in groups:
            out.append(F("Correlation", f"{g['count']} addresses share a clock to within "
                         f"{g['tolerance_ms']:.0f} ms", "low",
                         f"Their skew clusters around {g['skew_ms']:.0f} ms.",
                         "\n".join(f"  {h}" for h in g["hosts"][:10]),
                         SKEW_IS_A_HINT + " If these are supposed to be separate machines, "
                         "the agreement is worth explaining - but NTP explains it most of "
                         "the time."))
    elif len([r for r in disclosing]) >= 2:
        out.append(F("Correlation", "No two hosts share a clock closely enough to group",
                     "info",
                     f"{len(disclosing)} host(s) answered and their skews differ.", "",
                     "Distinct clocks suggest distinct machines, though that is weak "
                     "evidence in the other direction too."))

    # ---- this machine ----
    if local.status == "unavailable":
        out.append(F("This machine", "Local ICMP settings were not read", "info",
                     local.detail, "", "Nothing was checked here."))
    else:
        self_probe = next((r for r in disclosing
                           if r.data["target"].get("kind") == "loopback"), None)
        if self_probe:
            out.append(F("This machine", "This machine answers timestamp requests",
                         "medium",
                         "A probe to its own loopback address got a reply, so it will "
                         "answer anything that can reach it.",
                         _host_line(self_probe),
                         "Linux has no sysctl to turn this off - the kernel always answers "
                         "and it has to be dropped at the firewall. Whether that matters "
                         "depends on who can reach this machine.",
                         fix="sudo iptables -A INPUT -p icmp --icmp-type "
                             "timestamp-request -j DROP"))
        for name, info in local.data["settings"].items():
            if info["mismatch"] and info["severity"]:
                out.append(F("This machine", f"{name} is {info['value']}",
                             info["severity"], info["why"],
                             f"{info['path']} = {info['value']} "
                             f"(expected {info['expected']})",
                             "Change it if this machine should not behave that way.",
                             fix=f"sudo sysctl -w "
                                 f"{info['path'].replace('/proc/sys/', '').replace('/', '.')}"
                                 f"={info['expected']}"))

    out.append(F("Summary", f"{len(ok)} host(s) probed: {len(disclosing)} disclosing, "
                 f"{len(silent)} silent, {len(unreachable)} unreachable", "info",
                 f"{sum(r.data['sent'] for r in ok)} packet(s) transmitted.",
                 "", IT_PROBES))
    return out


def _host_line(r: Result) -> str:
    d = r.data
    s = d["summary"]
    parts = [f"{d['host']}"]
    if d["target"].get("resolved") and d["target"]["resolved"] != d["host"]:
        parts.append(f"({d['target']['resolved']})")
    if s.get("skew_ms") is not None:
        parts.append(f"skew {_fmt_skew(s['skew_ms'])}")
    if s.get("best_rtt_ms") is not None:
        parts.append(f"rtt {s['best_rtt_ms']:.2f} ms")
    if d["samples"]:
        parts.append(f"clock {d['samples'][0]['receive']['time_of_day']}")
    return "  " + "  ".join(parts)


def _fmt_skew(ms: float) -> str:
    a = abs(ms)
    sign = "+" if ms >= 0 else "-"
    if a < 1000:
        return f"{sign}{a:.0f} ms"
    if a < 60_000:
        return f"{sign}{a / 1000:.1f} s"
    if a < 3_600_000:
        return f"{sign}{a / 60_000:.1f} min"
    return f"{sign}{a / 3_600_000:.2f} h"


def risk_score(findings: list[dict]) -> float:
    return round(clamp(sum(SEV_WEIGHT[f["severity"]] for f in findings), 0, 100), 1)


# =============================================================================
# SECTION 5 - Database
# =============================================================================

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL, hostname TEXT, mode TEXT, targets INTEGER DEFAULT 0,
    disclosing INTEGER DEFAULT 0, silent INTEGER DEFAULT 0,
    unreachable INTEGER DEFAULT 0, packets_sent INTEGER DEFAULT 0,
    groups_found INTEGER DEFAULT 0, score REAL DEFAULT 0, band TEXT,
    status TEXT, detail TEXT, elapsed_ms INTEGER, payload TEXT,
    critical INTEGER DEFAULT 0, high INTEGER DEFAULT 0, medium INTEGER DEFAULT 0,
    low INTEGER DEFAULT 0, info INTEGER DEFAULT 0, note TEXT
);
CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER NOT NULL,
    host TEXT, resolved TEXT, kind TEXT, state TEXT, samples INTEGER,
    skew_ms REAL, skew_uncertainty_ms REAL, best_rtt_ms REAL, rtt_min REAL,
    rtt_max REAL, timezone_offset REAL, clock_reads TEXT, non_standard INTEGER,
    drift REAL, echo_replied INTEGER,
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);
CREATE TABLE IF NOT EXISTS hosts (
    host TEXT PRIMARY KEY, resolved TEXT, first_seen TEXT, last_seen TEXT,
    times_seen INTEGER DEFAULT 0, last_state TEXT, last_skew_ms REAL,
    approved INTEGER DEFAULT 0, approved_at TEXT, label TEXT, note TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER NOT NULL,
    category TEXT, title TEXT, severity TEXT, description TEXT, evidence TEXT,
    advice TEXT, fix TEXT, FOREIGN KEY (scan_id) REFERENCES scans(id)
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL, level TEXT NOT NULL, source TEXT, message TEXT, scan_id INTEGER
);
CREATE INDEX IF NOT EXISTS idx_obs_scan ON observations(scan_id);
CREATE INDEX IF NOT EXISTS idx_find_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
"""

_DB_PATH = DEFAULT_DB


def set_db_path(p: str) -> None:
    global _DB_PATH
    _DB_PATH = p


def db_path() -> str:
    return _DB_PATH


def connect(path: str | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(path or _DB_PATH, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db(conn=None) -> None:
    own = conn is None
    conn = conn or connect()
    try:
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        if own:
            conn.close()


def q(sql: str, args: tuple = (), conn=None) -> list[sqlite3.Row]:
    own = conn is None
    conn = conn or connect()
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        if own:
            conn.close()


def q1(sql: str, args: tuple = (), conn=None):
    rows = q(sql, args, conn)
    return rows[0] if rows else None


def log_event(level: str, source: str, message: str, scan_id=None, conn=None) -> None:
    own = conn is None
    conn = conn or connect()
    try:
        conn.execute("INSERT INTO audit_log (ts, level, source, message, scan_id) "
                     "VALUES (?,?,?,?,?)",
                     (now_iso(), level.upper(), source,
                      " ".join(str(message).split())[:1000], scan_id))
        conn.commit()
    except Exception:
        pass
    finally:
        if own:
            conn.close()


def host_map(conn=None) -> dict:
    out = {}
    for r in q("SELECT * FROM hosts", (), conn):
        d = dict(r)
        d["approved"] = bool(d["approved"])
        out[d["host"]] = d
    return out


def approve_host(host: str, label: str = "", note: str = "") -> tuple[bool, str]:
    conn = connect()
    try:
        init_db(conn)
        row = q1("SELECT * FROM hosts WHERE host=? OR resolved=?", (host, host), conn)
        if not row:
            return False, f"'{host}' has not been probed. Run a check first."
        conn.execute("UPDATE hosts SET approved=1, approved_at=?, "
                     "label=COALESCE(NULLIF(?,''), label), "
                     "note=COALESCE(NULLIF(?,''), note) WHERE host=?",
                     (now_iso(), label, note, row["host"]))
        conn.commit()
        log_event("INFO", "baseline", f"Approved {row['host']}", None, conn)
        return True, row["host"]
    finally:
        conn.close()


def revoke_host(host: str) -> int:
    conn = connect()
    try:
        n = conn.execute("UPDATE hosts SET approved=0, approved_at=NULL "
                         "WHERE host=? OR resolved=?", (host, host)).rowcount
        conn.commit()
        return n
    finally:
        conn.close()


def latest_scan_id(conn=None):
    row = q1("SELECT id FROM scans ORDER BY id DESC LIMIT 1", (), conn)
    return row["id"] if row else None


def scan_summary(sid: int, conn=None):
    row = q1("SELECT * FROM scans WHERE id=?", (sid,), conn)
    if not row:
        return None
    d = dict(row)
    try:
        d["payload"] = json.loads(d["payload"] or "{}")
    except json.JSONDecodeError:
        d["payload"] = {}
    d["band_colour"] = risk_band(d["score"] or 0, bool(d["targets"]))[1]
    return d


def save_scan(results: list[Result], local: Result, groups: list[dict],
              findings: list[dict], elapsed_ms: int, mode: str = "check",
              note: str = "") -> int:
    conn = connect()
    try:
        init_db(conn)
        counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
        ok = [r for r in results if r.data]
        states = [r.data["state"] for r in ok]
        score = risk_score(findings)
        cur = conn.execute(
            "INSERT INTO scans (ts, hostname, mode, targets, disclosing, silent,"
            " unreachable, packets_sent, groups_found, score, band, status, detail,"
            " elapsed_ms, payload, critical, high, medium, low, info, note)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (now_iso(), socket.gethostname(), mode, len(ok),
             states.count("discloses"), states.count("silent"),
             states.count("unreachable"),
             sum(r.data["sent"] for r in ok), len(groups), score,
             risk_band(score, bool(ok))[0],
             "ok" if all(r.status == "ok" for r in results) else "partial",
             "; ".join(r.detail for r in results if r.detail)[:500], elapsed_ms,
             json.dumps({"results": [r.data for r in ok], "groups": groups,
                         "local": (local.data or {}),
                         "local_status": local.status}, default=str),
             counts["critical"], counts["high"], counts["medium"], counts["low"],
             counts["info"], note))
        sid = cur.lastrowid
        ts = now_iso()
        for r in ok:
            d, s = r.data, r.data["summary"]
            tz = (s.get("timezone") or {}).get("offset_hours")
            conn.execute(
                "INSERT INTO observations (scan_id, host, resolved, kind, state, samples,"
                " skew_ms, skew_uncertainty_ms, best_rtt_ms, rtt_min, rtt_max,"
                " timezone_offset, clock_reads, non_standard, drift, echo_replied)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (sid, d["host"], d["target"].get("resolved"), d["target"].get("kind"),
                 d["state"], len(d["samples"]), s.get("skew_ms"),
                 s.get("skew_uncertainty_ms"), s.get("best_rtt_ms"), s.get("rtt_min"),
                 s.get("rtt_max"), tz,
                 d["samples"][0]["receive"]["time_of_day"] if d["samples"] else None,
                 int(bool(s.get("non_standard"))), s.get("drift_ms_per_sec"),
                 None if d.get("echo_replied") is None else int(d["echo_replied"])))
            conn.execute(
                "INSERT INTO hosts (host, resolved, first_seen, last_seen, times_seen,"
                " last_state, last_skew_ms) VALUES (?,?,?,?,1,?,?) "
                "ON CONFLICT(host) DO UPDATE SET last_seen=?, times_seen=times_seen+1,"
                " last_state=?, last_skew_ms=?",
                (d["host"], d["target"].get("resolved"), ts, ts, d["state"],
                 s.get("skew_ms"), ts, d["state"], s.get("skew_ms")))
        for f in findings:
            conn.execute("INSERT INTO findings (scan_id, category, title, severity,"
                         " description, evidence, advice, fix) VALUES (?,?,?,?,?,?,?,?)",
                         (sid, f["category"], f["title"], f["severity"],
                          f["description"], f["evidence"], f.get("advice", ""),
                          f.get("fix", "")))
        conn.commit()
        log_event("INFO", "scan",
                  f"{mode}: {len(ok)} target(s), {states.count('discloses')} disclosing, "
                  f"{sum(r.data['sent'] for r in ok)} packet(s) sent, score {score}",
                  sid, conn)
        return sid
    finally:
        conn.close()


def run_check(targets: list[str], count: int = 4, timeout: float = 2.0,
              interval: float = 0.3, also_echo: bool = True, mode: str = "check",
              note: str = "", on_sample=None, on_host=None) -> dict:
    t0 = time.time()
    init_db()
    results = []
    for host in targets:
        r = probe_host(host, count, timeout, interval, also_echo, on_sample)
        r.name = host
        results.append(r)
        if on_host:
            on_host(r)
    local = local_settings()
    groups = correlate([r.data for r in results if r.data])
    findings = analyse(results, local, groups)
    elapsed = int((time.time() - t0) * 1000)
    sid = save_scan(results, local, groups, findings, elapsed, mode, note)
    score = risk_score(findings)
    checked = any(r.data for r in results)
    return {"id": sid, "results": results, "local": local, "groups": groups,
            "findings": findings, "checked": checked, "score": score,
            "band": risk_band(score, checked)[0],
            "band_colour": risk_band(score, checked)[1], "elapsed_ms": elapsed,
            "counts": {s: sum(1 for f in findings if f["severity"] == s)
                       for s in SEVERITIES}}


def expand_targets(spec: str, limit: int = 256) -> tuple[list[str], str | None]:
    """A single host, a comma-separated list, or a CIDR range.

    Capped deliberately: a /16 would be sixty-five thousand probes, and this tool
    should not make that easy to do by accident.
    """
    out: list[str] = []
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        if "/" in part:
            try:
                net = ipaddress.ip_network(part, strict=False)
            except ValueError as e:
                return [], f"'{part}' is not a valid address or range: {e}"
            if net.version != 4:
                return [], "ICMP timestamps are IPv4 only"
            hosts = list(net.hosts()) if net.prefixlen < 32 else [net.network_address]
            if len(hosts) > limit:
                return [], (f"'{part}' covers {len(hosts)} addresses, more than the limit "
                            f"of {limit}. Narrow the range, or raise --max-targets "
                            f"deliberately - this tool sends a packet to every one of "
                            f"them.")
            out.extend(str(h) for h in hosts)
        else:
            out.append(part)
    if not out:
        return [], "no targets given"
    if len(out) > limit:
        return [], f"{len(out)} targets is more than the limit of {limit}"
    return out, None


# =============================================================================
# SECTION 6 - Charts (hand-drawn SVG: no CDN, no JS library, works offline)
# =============================================================================

def svg_clocks(results: list[dict], width=940,
               title="Each host's clock against ours") -> str:
    """The signature visual: skew on a symmetric log scale, because the
    interesting values span microseconds to whole timezones."""
    usable = [r for r in results if r.get("summary", {}).get("skew_ms") is not None]
    if not usable:
        return (f'<div class="chart-empty">{html_escape(title)}: no host disclosed a '
                f'clock</div>')
    usable = usable[:14]
    row_h, gap, pad_t, pad_l = 30, 6, 44, 160
    height = pad_t + len(usable) * (row_h + gap) + 24
    axis_w = width - pad_l - 40
    centre = pad_l + axis_w / 2

    def pos(ms):
        # symmetric log: 1 ms at the centre, an hour at the edge
        a = abs(ms)
        if a < 1:
            frac = 0.0
        else:
            frac = min(1.0, math.log10(a) / math.log10(3_600_000))
        return centre + (axis_w / 2) * frac * (1 if ms >= 0 else -1)

    parts = [f'<line x1="{centre}" y1="{pad_t - 12}" x2="{centre}" '
             f'y2="{height - 20}" stroke="#31363f" stroke-dasharray="3 3"/>',
             f'<text x="{centre}" y="{pad_t - 20}" text-anchor="middle" class="sub">'
             f'our clock</text>']
    for label, ms in (("1s", 1000), ("1min", 60_000), ("1h", 3_600_000)):
        for sign in (1, -1):
            x = pos(ms * sign)
            parts.append(f'<line x1="{x:.0f}" y1="{pad_t - 8}" x2="{x:.0f}" '
                         f'y2="{height - 20}" stroke="#22262e"/>')
            parts.append(f'<text x="{x:.0f}" y="{height - 6}" text-anchor="middle" '
                         f'class="sub">{"+" if sign > 0 else "-"}{label}</text>')
    for i, r in enumerate(usable):
        y = pad_t + i * (row_h + gap)
        s = r["summary"]
        skew = s["skew_ms"]
        tz = s.get("timezone")
        colour = "#ffb224" if tz else ("#f76808" if abs(skew) > 300_000
                                       else "#30a46c" if abs(skew) < 5_000 else "#3e9dd8")
        parts.append(f'<text x="{pad_l - 12}" y="{y + 20}" text-anchor="end" '
                     f'class="cell">{html_escape(shorten(r["host"], 20))}</text>')
        x = pos(skew)
        parts.append(f'<line x1="{centre}" y1="{y + 15}" x2="{x:.1f}" y2="{y + 15}" '
                     f'stroke="{colour}" stroke-width="2"/>')
        # the uncertainty from the round trip, drawn so it cannot be ignored
        unc = s.get("skew_uncertainty_ms") or 0
        if unc > 0:
            x1, x2 = pos(skew - unc), pos(skew + unc)
            parts.append(f'<line x1="{x1:.1f}" y1="{y + 15}" x2="{x2:.1f}" y2="{y + 15}" '
                         f'stroke="{colour}" stroke-width="7" opacity="0.25"/>')
        parts.append(f'<circle cx="{x:.1f}" cy="{y + 15}" r="5" fill="{colour}">'
                     f'<title>{html_escape(r["host"])}: {_fmt_skew(skew)} '
                     f'+/- {unc:.1f} ms</title></circle>')
        label = _fmt_skew(skew) + (f"  {tz['label']}" if tz else "")
        anchor = "start" if x < centre else "end"
        offset = 12 if x < centre else -12
        parts.append(f'<text x="{x + offset:.0f}" y="{y + 19}" text-anchor="{anchor}" '
                     f'class="sub">{html_escape(label)}</text>')
    return (f'<figure class="chart wide"><figcaption>{html_escape(title)} &middot; '
            f'log scale &middot; the faint band is the uncertainty from the round trip, '
            f'which cannot be measured away</figcaption>'
            f'<svg viewBox="0 0 {width} {height}" width="100%" height="{height}" '
            f'role="img" aria-label="{html_escape(title)}">{"".join(parts)}</svg></figure>')


def svg_states(results: list[dict], width=430,
               title="What each host did") -> str:
    if not results:
        return f'<div class="chart-empty">{html_escape(title)}: nothing probed</div>'
    counts: dict[str, int] = {}
    for r in results:
        counts[r["state"]] = counts.get(r["state"], 0) + 1
    labels = {"discloses": "answered - clock disclosed",
              "silent": "no reply", "unreachable": "network answered",
              "unknown": "unknown"}
    items = [(labels.get(k, k), v, STATE_COLOR.get(k, "#8b8f9b"))
             for k, v in counts.items()]
    return svg_pie(items, title=title, size=170)


def svg_samples(result: dict, width=430, title="Round trip per sample") -> str:
    samples = result.get("samples") or []
    if len(samples) < 2:
        return (f'<div class="chart-empty">{html_escape(title)}: needs at least two '
                f'samples ({len(samples)} taken)</div>')
    pad = 34
    height = 150
    rtts = [s["rtt_ms"] for s in samples]
    mx = max(rtts) or 1
    step = (width - pad * 2) / max(len(samples) - 1, 1)
    coords = [(pad + i * step, height - pad - (height - pad * 2) * (v / mx))
              for i, v in enumerate(rtts)]
    d = " ".join(f"{'M' if i == 0 else 'L'} {x:.1f} {y:.1f}"
                 for i, (x, y) in enumerate(coords))
    dots = "".join(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3" fill="#22b8cf">'
                   f'<title>sample {i + 1}: {rtts[i]:.3f} ms</title></circle>'
                   for i, (x, y) in enumerate(coords))
    best = min(range(len(rtts)), key=lambda i: rtts[i])
    bx, by = coords[best]
    return (f'<figure class="chart"><figcaption>{html_escape(title)} &middot; the lowest '
            f'is the one the skew is taken from</figcaption>'
            f'<svg viewBox="0 0 {width} {height}" width="{width}" height="{height}" '
            f'role="img" aria-label="{html_escape(title)}">'
            f'<path d="{d}" fill="none" stroke="#22b8cf" stroke-width="2"/>{dots}'
            f'<circle cx="{bx:.1f}" cy="{by:.1f}" r="6" fill="none" stroke="#30a46c" '
            f'stroke-width="2"/>'
            f'<text x="{pad}" y="14" class="sub">max {mx:.2f} ms</text>'
            f'<text x="{width - pad}" y="{height - 8}" text-anchor="end" class="sub">'
            f'best {min(rtts):.3f} ms</text></svg></figure>')


def svg_pie(items, size=180, title="Findings by severity", fmt=lambda v: f"{v:g}"):
    items = [(l, float(v), c) for (l, v, c) in items if v and v > 0]
    total = sum(v for _, v, _ in items)
    if total <= 0:
        return f'<div class="chart-empty">{html_escape(title)}: nothing to show</div>'
    cx = cy = size / 2
    r_out, r_in = size / 2 - 10, size / 2 - 42
    parts, legend, angle = [], [], -90.0
    for label, value, color in items:
        sweep = 360.0 * value / total
        if abs(sweep - 360.0) < 1e-9:
            parts.append(f'<circle cx="{cx}" cy="{cy}" r="{(r_out + r_in) / 2:.2f}" '
                         f'fill="none" stroke="{color}" stroke-width="{r_out - r_in:.2f}"/>')
        else:
            a0, a1 = math.radians(angle), math.radians(angle + sweep)
            x0, y0 = cx + r_out * math.cos(a0), cy + r_out * math.sin(a0)
            x1, y1 = cx + r_out * math.cos(a1), cy + r_out * math.sin(a1)
            x2, y2 = cx + r_in * math.cos(a1), cy + r_in * math.sin(a1)
            x3, y3 = cx + r_in * math.cos(a0), cy + r_in * math.sin(a0)
            lg = 1 if sweep > 180 else 0
            parts.append(f'<path d="M {x0:.2f} {y0:.2f} A {r_out:.2f} {r_out:.2f} 0 {lg} 1 '
                         f'{x1:.2f} {y1:.2f} L {x2:.2f} {y2:.2f} A {r_in:.2f} {r_in:.2f} 0 '
                         f'{lg} 0 {x3:.2f} {y3:.2f} Z" fill="{color}">'
                         f'<title>{html_escape(label)}: {html_escape(fmt(value))}</title>'
                         f'</path>')
        angle += sweep
        legend.append(f'<div class="lg"><i style="background:{color}"></i>'
                      f'<span>{html_escape(label)}</span><b>{html_escape(fmt(value))}</b>'
                      f'</div>')
    return (f'<figure class="chart"><figcaption>{html_escape(title)}</figcaption>'
            f'<div class="chart-row"><svg viewBox="0 0 {size} {size}" width="{size}" '
            f'height="{size}" role="img" aria-label="{html_escape(title)}">{"".join(parts)}'
            f'<text x="{cx}" y="{cy + 5}" text-anchor="middle" class="pie-n">'
            f'{html_escape(fmt(total))}</text></svg>'
            f'<div class="legend">{"".join(legend)}</div></div></figure>')


def svg_bar(items, width=430, title="", color="#5b8def", fmt=lambda v: f"{v:g}",
            colors=None):
    items = [(str(l), float(v or 0)) for l, v in items]
    if not items or all(v <= 0 for _, v in items):
        return f'<div class="chart-empty">{html_escape(title)}: nothing to show</div>'
    row_h, gap, pad_l, pad_t = 22, 7, 160, 8
    height = pad_t * 2 + len(items) * (row_h + gap)
    mx = max(v for _, v in items) or 1
    bw = width - pad_l - 62
    rows = []
    for i, (label, value) in enumerate(items):
        y = pad_t + i * (row_h + gap)
        w = max(2.0, bw * value / mx)
        c = (colors or {}).get(label, color)
        lbl = label if len(label) <= 22 else label[:21] + "\u2026"
        rows.append(
            f'<text x="{pad_l - 9}" y="{y + row_h * 0.7:.1f}" text-anchor="end" class="bl">'
            f'{html_escape(lbl)}</text>'
            f'<rect x="{pad_l}" y="{y}" width="{bw}" height="{row_h}" rx="4" class="btrack"/>'
            f'<rect x="{pad_l}" y="{y}" width="{w:.1f}" height="{row_h}" rx="4" fill="{c}">'
            f'<title>{html_escape(label)}: {html_escape(fmt(value))}</title></rect>'
            f'<text x="{pad_l + bw + 7:.1f}" y="{y + row_h * 0.7:.1f}" class="bv">'
            f'{html_escape(fmt(value))}</text>')
    return (f'<figure class="chart"><figcaption>{html_escape(title)}</figcaption>'
            f'<svg viewBox="0 0 {width} {height}" width="{width}" height="{height}" '
            f'role="img" aria-label="{html_escape(title)}">{"".join(rows)}</svg></figure>')


# =============================================================================
# SECTION 7 - Exports
# =============================================================================

def report_payload(sid=None, conn=None) -> dict:
    own = conn is None
    conn = conn or connect()
    try:
        sid = sid or latest_scan_id(conn)
        scan = scan_summary(sid, conn) if sid else None
        return {
            "tool": APP_NAME, "version": VERSION, "author": AUTHOR,
            "generated_at": now_iso(), "disclaimer": DISCLAIMER_LONG,
            "it_probes": IT_PROBES,
            "silence_is_ambiguous": SILENCE_IS_AMBIGUOUS,
            "skew_is_a_hint": SKEW_IS_A_HINT,
            "not_a_vulnerability": NOT_A_VULNERABILITY,
            "limitations": [
                "This transmits. Every check sends an ICMP timestamp request to the address "
                "given, and the target may log it.",
                "Silence is ambiguous: the host may ignore type 13, a firewall may have "
                "dropped the request or the reply, or the host may be down.",
                "Skew includes the network. The host's clock is read at an unknown moment "
                "between send and receive, so up to half the round trip is error - reported "
                "as an uncertainty rather than hidden.",
                "Clock correlation is a hint, not an identity. Machines synchronised to the "
                "same NTP server look alike, and most machines are.",
                "A timezone is inferred when the skew sits close to a whole zone offset. "
                "That is a guess about representation, not a location.",
                "Answering is disclosure, not a vulnerability - it appears in compliance "
                "findings far more often than in incidents.",
                "Linux has no sysctl to disable timestamp replies; the kernel always "
                "answers and it must be stopped at the firewall.",
                "ICMP timestamps are IPv4 only. There is no IPv6 equivalent.",
                "Read-only on this machine: no setting or firewall rule is changed.",
            ],
            "scan": scan,
            "observations": [dict(r) for r in q(
                "SELECT * FROM observations WHERE scan_id=? ORDER BY host", (sid,), conn)]
            if sid else [],
            "findings": [dict(r) for r in q(
                "SELECT category,title,severity,description,evidence,advice,fix FROM "
                "findings WHERE scan_id=? ORDER BY CASE severity WHEN 'critical' THEN 0 "
                "WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id",
                (sid,), conn)] if sid else [],
            "hosts": [dict(r) for r in q("SELECT * FROM hosts ORDER BY host", (), conn)],
            "history": [dict(r) for r in q(
                "SELECT id, ts, score, band, targets, disclosing FROM scans "
                "ORDER BY id DESC LIMIT 40", (), conn)][::-1],
        }
    finally:
        if own:
            conn.close()


def export_json(sid=None) -> str:
    return json.dumps(report_payload(sid), indent=2, default=str)


def export_csv(sid=None) -> str:
    conn = connect()
    try:
        sid = sid or latest_scan_id(conn)
        scan = scan_summary(sid, conn)
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow([f"# {APP_NAME} v{VERSION} by {AUTHOR}"])
        w.writerow([f"# scan={sid} generated={now_iso()}"])
        w.writerow([f"# {DISCLAIMER_SHORT}"])
        w.writerow(["# This tool transmits. Silence is ambiguous and clock skew is a hint, "
                    "not an identity."])
        if not scan:
            return buf.getvalue()
        w.writerow([])
        w.writerow(["## Check"])
        w.writerow(["hostname", "targets", "disclosing", "silent", "unreachable",
                    "packets_sent", "groups_found", "score", "band"])
        w.writerow([scan["hostname"], scan["targets"], scan["disclosing"],
                    scan["silent"], scan["unreachable"], scan["packets_sent"],
                    scan["groups_found"], scan["score"], scan["band"]])
        w.writerow([])
        w.writerow(["## Hosts"])
        w.writerow(["host", "resolved", "kind", "state", "samples", "skew_ms",
                    "skew_uncertainty_ms", "best_rtt_ms", "timezone_offset",
                    "clock_reads", "non_standard", "echo_replied"])
        for r in q("SELECT * FROM observations WHERE scan_id=? ORDER BY host",
                   (sid,), conn):
            w.writerow([r["host"], r["resolved"], r["kind"], r["state"], r["samples"],
                        r["skew_ms"], r["skew_uncertainty_ms"], r["best_rtt_ms"],
                        r["timezone_offset"], r["clock_reads"], r["non_standard"],
                        r["echo_replied"]])
        w.writerow([])
        w.writerow(["## Findings"])
        w.writerow(["severity", "category", "title", "description", "advice", "fix"])
        for r in q("SELECT * FROM findings WHERE scan_id=? ORDER BY id", (sid,), conn):
            w.writerow([r["severity"], r["category"], r["title"], r["description"],
                        r["advice"], r["fix"]])
        return buf.getvalue()
    finally:
        conn.close()


def export_html(sid=None) -> str:
    conn = connect()
    try:
        p = report_payload(sid, conn)
        scan, esc = p["scan"], html_escape
        if not scan:
            return "<!doctype html><html><body><h1>No checks recorded</h1></body></html>"
        counts = {s: scan[s] or 0 for s in SEVERITIES}
        payload = scan.get("payload") or {}
        results = payload.get("results") or []
        clocks = svg_clocks(results)
        states = svg_states(results)
        pie = svg_pie([(s, counts[s], SEV_COLOR[s]) for s in SEVERITIES])
        first_disclosing = next((r for r in results if r["state"] == "discloses"), None)
        samples = svg_samples(first_disclosing) if first_disclosing else ""
        hrows = "".join(
            f'<tr><td class="mono">{esc(r["host"])}</td>'
            f'<td class="mono">{esc(r["state"])}</td>'
            f'<td class="num">{"" if r["skew_ms"] is None else f"{r["skew_ms"]:.1f}"}</td>'
            f'<td class="num">{"" if r["best_rtt_ms"] is None else f"{r["best_rtt_ms"]:.2f}"}</td>'
            f'<td class="mono">{esc(r["clock_reads"] or "-")}</td>'
            f'<td class="mono">{"" if r["timezone_offset"] is None else f"UTC{r["timezone_offset"]:+g}"}</td>'
            f'</tr>' for r in p["observations"])
        frows = "".join(
            f'<tr><td><span class="pill" style="background:{SEV_COLOR[f["severity"]]}">'
            f'{esc(f["severity"].upper())}</span></td>'
            f'<td><b>{esc(f["title"])}</b>'
            f'<div class="desc">{esc(f["description"])}</div>'
            + (f'<pre>{esc(f["evidence"])}</pre>' if f["evidence"] else "")
            + (f'<div class="means"><b>What to make of it:</b> {esc(f["advice"])}</div>'
               if f["advice"] else "")
            + (f'<div class="fix"><b>To change it yourself:</b><pre>{esc(f["fix"])}</pre>'
               f'</div>' if f["fix"] else "")
            + "</td></tr>" for f in p["findings"])
        limits = "".join(f"<li>{esc(x)}</li>" for x in p["limitations"])
        return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{APP_SHORT} - {esc(scan['hostname'] or '')}</title><style>
 body{{font:14px/1.55 ui-sans-serif,system-ui,'Segoe UI',Roboto,sans-serif;margin:0;
      background:#0f1115;color:#e6e8ee}}
 .wrap{{max-width:1100px;margin:0 auto;padding:28px 20px 60px}}
 h1{{font-size:22px;margin:0 0 4px}} .meta{{color:#8b8f9b;font-size:12.5px}}
 h2{{font-size:12px;text-transform:uppercase;letter-spacing:.15em;color:#8b8f9b;
     margin:30px 0 12px;border-bottom:1px solid #262a33;padding-bottom:8px}}
 .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:18px 0}}
 .card{{background:#171a21;border:1px solid #262a33;border-radius:10px;padding:12px 14px}}
 .card .n{{font-size:21px;font-weight:700;font-family:ui-monospace,monospace}}
 .card .l{{font-size:10.5px;text-transform:uppercase;letter-spacing:.11em;color:#8b8f9b}}
 table{{width:100%;border-collapse:collapse;background:#171a21;border:1px solid #262a33;
        border-radius:10px;overflow:hidden;font-size:12.7px}}
 th{{text-align:left;font-size:10.5px;letter-spacing:.11em;text-transform:uppercase;
     color:#8b8f9b;padding:9px 11px;border-bottom:1px solid #262a33;background:#1c2029}}
 td{{padding:8px 11px;border-bottom:1px solid #1e222a;vertical-align:top}}
 .mono{{font-family:ui-monospace,Menlo,monospace;font-size:11.5px;word-break:break-word}}
 .num{{font-family:ui-monospace,monospace;font-size:11.5px;text-align:right}}
 .pill{{color:#0f1115;font-weight:700;font-size:10px;padding:2px 8px;border-radius:20px}}
 .desc{{color:#b6bac4;margin-top:4px;max-width:84ch}}
 .means{{margin-top:6px;color:#8fd3b0;font-size:12.4px;max-width:84ch}}
 .fix{{margin-top:8px;color:#a8d8e8;font-size:12.2px}}
 pre{{background:#0f1115;border:1px solid #262a33;border-radius:6px;padding:9px;
      font-family:ui-monospace,monospace;font-size:11.5px;margin:6px 0 0;overflow:auto;
      white-space:pre-wrap;color:#b6bac4;max-height:320px}}
 .warn{{background:#231a12;border:1px solid #5a3b1c;color:#ffcf9e;padding:12px 14px;
        border-radius:10px;font-size:12.5px;margin:14px 0;white-space:pre-wrap}}
 .note{{background:#12202a;border:1px solid #1c4a5e;color:#a8d8e8;padding:11px 14px;
        border-radius:10px;font-size:12.5px;margin:14px 0}}
 .note ul{{margin:6px 0 0 18px;padding:0}} .note li{{margin:3px 0}}
 .charts{{display:flex;gap:18px;flex-wrap:wrap;align-items:flex-start;margin-bottom:14px}}
 .chart{{margin:0;background:#171a21;border:1px solid #262a33;border-radius:10px;
   padding:14px 16px}}
 .chart.wide{{width:100%}}
 .chart figcaption{{font-size:10.5px;letter-spacing:.12em;text-transform:uppercase;
   color:#8b8f9b;margin-bottom:10px;font-family:ui-monospace,monospace}}
 .chart-row{{display:flex;gap:16px;align-items:center;flex-wrap:wrap}}
 .chart-empty{{background:#171a21;border:1px dashed #31363f;border-radius:10px;padding:18px;
   color:#8b8f9b;font-size:12.5px}}
 .legend{{display:flex;flex-direction:column;gap:6px;min-width:130px}}
 .lg{{display:flex;align-items:center;gap:7px;font-size:12.5px}}
 .lg i{{width:11px;height:11px;border-radius:3px}} .lg span{{flex:1}}
 text.bl{{fill:#8b8f9b;font:10.5px ui-monospace,monospace}}
 text.bv{{fill:#e6e8ee;font:11px ui-monospace,monospace}}
 text.cell{{fill:#e6e8ee;font:11.5px ui-monospace,monospace}}
 text.sub{{fill:#6f7685;font:10.5px ui-monospace,monospace}}
 text.pie-n{{fill:#e6e8ee;font:700 16px ui-monospace,monospace}}
 rect.btrack{{fill:#1e222a}}
 footer{{margin-top:36px;color:#6f7685;font-size:12px;border-top:1px solid #262a33;
   padding-top:14px}}
</style></head><body><div class="wrap">
<h1>ICMP timestamp disclosure</h1>
<div class="meta">{esc(scan['hostname'])} &middot; {ts_pretty(scan['ts'])} &middot;
 {scan['elapsed_ms']} ms &middot; {scan['targets']} target(s) &middot;
 {scan['packets_sent']} packet(s) transmitted</div>
<div class="note"><b>This tool transmits.</b> {esc(p['it_probes'])}<ul>{limits}</ul></div>
<div class="warn">{esc(DISCLAIMER_LONG)}</div>
<div class="grid">
 <div class="card"><div class="l">Verdict</div>
  <div class="n" style="font-size:14px;color:{scan['band_colour']}">
   {esc(scan['band'] or '')}</div><div class="l">score {scan['score']}</div></div>
 <div class="card"><div class="l">Disclosing</div>
  <div class="n" style="color:{'#f76808' if scan['disclosing'] else '#30a46c'}">
   {scan['disclosing']}</div></div>
 <div class="card"><div class="l">Silent</div><div class="n">{scan['silent']}</div></div>
 <div class="card"><div class="l">Unreachable</div>
  <div class="n">{scan['unreachable']}</div></div>
 <div class="card"><div class="l">Clock groups</div>
  <div class="n">{scan['groups_found']}</div></div>
</div>
<h2>Clocks</h2><div class="charts">{clocks}</div>
<h2>Analytics</h2><div class="charts">{states}{samples}{pie}</div>
{f'<h2>Hosts</h2><table><tr><th>Host</th><th>State</th><th>Skew (ms)</th>'
 f'<th>Best RTT (ms)</th><th>Clock reads</th><th>Timezone</th></tr>{hrows}</table>'
 if hrows else ''}
<h2>Findings ({len(p['findings'])})</h2>
{'<table><tr><th>Severity</th><th>Detail</th></tr>' + frows + '</table>'
 if frows else '<div class="chart-empty">No findings.</div>'}
<footer>Generated by {APP_NAME} v{VERSION} &middot; {AUTHOR} &middot; {GITHUB}<br>
 This tool transmits to the hosts named. Silence is ambiguous; clock skew is a hint, not an
 identity. No setting on this machine was changed.</footer>
</div></body></html>"""
    finally:
        conn.close()


# =============================================================================
# SECTION 8 - Web application (no CDN, no JS libraries)
# =============================================================================

CSS = """
:root{--bg:#0f1115;--panel:#171a21;--panel-2:#1c2029;--line:#262a33;--line-2:#31363f;
 --tx:#e6e8ee;--tx-dim:#8b8f9b;--tx-mid:#b6bac4;--accent:#22b8cf;--ok:#30a46c;
 --warn:#ffb224;--crit:#e5484d;--good:#8fd3b0;
 --mono:ui-monospace,SFMono-Regular,'JetBrains Mono',Menlo,Consolas,'Courier New',monospace;}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--tx);
 font:14px/1.55 ui-sans-serif,system-ui,-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif}
a{color:var(--accent);text-decoration:none} a:hover{text-decoration:underline}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:4px}
header.top{border-bottom:1px solid var(--line);background:var(--panel);position:sticky;top:0;z-index:9}
.hd{max-width:1200px;margin:0 auto;padding:11px 20px;display:flex;align-items:center;gap:14px;
 flex-wrap:wrap}
.brand{font-family:var(--mono);font-weight:700;letter-spacing:-.4px;font-size:15px}
.brand b{color:var(--accent)}
.brand small{display:block;font-weight:400;font-size:10px;letter-spacing:.14em;
 text-transform:uppercase;color:var(--tx-dim)}
nav{display:flex;gap:2px;margin-left:auto;flex-wrap:wrap}
nav a{font-family:var(--mono);font-size:11.5px;letter-spacing:.05em;text-transform:uppercase;
 padding:6px 10px;border-radius:6px;color:var(--tx-dim)}
nav a:hover{background:var(--panel-2);color:var(--tx);text-decoration:none}
nav a.on{background:var(--accent);color:#0b0d10;font-weight:600}
.wrap{max-width:1200px;margin:0 auto;padding:20px 20px 70px}
.banner{background:#12202a;border:1px solid #1c4a5e;color:#a8d8e8;padding:10px 14px;
 border-radius:9px;font-size:12.3px;margin-bottom:12px;line-height:1.5}
.banner.warn{background:#231a12;border-color:#5a3b1c;color:#ffcf9e}
.banner.bad{background:#2a1216;border-color:#6b2229;color:#ffc9cd}
.banner b{color:#fff} .banner ul{margin:6px 0 0 18px;padding:0} .banner li{margin:3px 0}
h1{font-size:19px;margin:0 0 3px;letter-spacing:-.3px}
h2{font-family:var(--mono);font-size:11.5px;letter-spacing:.16em;text-transform:uppercase;
 color:var(--tx-dim);margin:24px 0 12px;padding-bottom:8px;border-bottom:1px solid var(--line)}
.sub{color:var(--tx-dim);font-size:12.5px;margin-bottom:14px}
.sub2{color:var(--tx-dim);font-size:11px;font-family:var(--mono)}
.bar{display:flex;gap:9px;align-items:center;flex-wrap:wrap;margin:0 0 16px}
.btn{font-family:var(--mono);font-size:12px;padding:8px 13px;border-radius:7px;cursor:pointer;
 border:1px solid var(--line-2);background:var(--panel-2);color:var(--tx);display:inline-block}
.btn:hover{border-color:var(--accent);text-decoration:none}
.btn.primary{background:var(--accent);border-color:var(--accent);color:#0b0d10;font-weight:700}
.btn.tiny{padding:3px 8px;font-size:10.5px}
input[type=text],input[type=number],select{font-family:var(--mono);font-size:12px;
 padding:7px 9px;background:var(--panel-2);color:var(--tx);border:1px solid var(--line-2);
 border-radius:7px}
label.f{display:flex;flex-direction:column;gap:4px;font-family:var(--mono);font-size:10.5px;
 letter-spacing:.1em;text-transform:uppercase;color:var(--tx-dim)}
.grid{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(132px,1fr));margin:14px 0}
.formgrid{display:grid;gap:10px;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));
 margin-bottom:12px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:11px;padding:13px 15px}
.card .l{font-family:var(--mono);font-size:10.5px;letter-spacing:.13em;text-transform:uppercase;
 color:var(--tx-dim)}
.card .n{font-size:21px;font-weight:700;line-height:1.3;font-family:var(--mono)}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);
 border-radius:11px;overflow:hidden;font-size:12.7px}
th{text-align:left;font-family:var(--mono);font-size:10.5px;letter-spacing:.11em;
 text-transform:uppercase;color:var(--tx-dim);padding:9px 11px;border-bottom:1px solid var(--line);
 background:var(--panel-2);white-space:nowrap}
td{padding:8px 11px;border-bottom:1px solid #1e222a;vertical-align:top}
tr:last-child td{border-bottom:none} tr:hover td{background:#1b1f27}
.mono{font-family:var(--mono);font-size:11.8px;word-break:break-word}
.num{font-family:var(--mono);font-size:11.8px;text-align:right}
.pill{display:inline-block;color:#0b0d10;font-weight:700;font-size:10px;padding:2px 8px;
 border-radius:20px;letter-spacing:.06em;font-family:var(--mono);white-space:nowrap}
.tag{display:inline-block;font-family:var(--mono);font-size:10px;padding:1px 6px;border-radius:5px;
 border:1px solid var(--line-2);color:var(--tx-dim);white-space:nowrap;margin-left:4px}
.tag.good{border-color:#1e5138;color:#7fd9ab}
.desc{color:var(--tx-mid);margin-top:4px;max-width:84ch}
.means{margin-top:6px;color:var(--good);font-size:12.4px;max-width:84ch}
.fix{margin-top:8px;color:#a8d8e8;font-size:12.2px}
pre{background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:9px 11px;
 font-family:var(--mono);font-size:11.5px;margin:6px 0 0;max-height:320px;overflow:auto;
 white-space:pre-wrap;color:var(--tx-mid)}
.charts{display:flex;gap:18px;flex-wrap:wrap;align-items:flex-start;margin-bottom:14px}
.chart{margin:0;background:var(--panel);border:1px solid var(--line);border-radius:11px;
 padding:14px 16px}
.chart.wide{width:100%}
.chart figcaption{font-family:var(--mono);font-size:10.5px;letter-spacing:.13em;
 text-transform:uppercase;color:var(--tx-dim);margin-bottom:10px}
.chart-row{display:flex;gap:16px;align-items:center;flex-wrap:wrap}
.chart-empty{background:var(--panel);border:1px dashed var(--line-2);border-radius:11px;
 padding:20px;color:var(--tx-dim);font-size:12.5px;flex:1;min-width:240px}
.legend{display:flex;flex-direction:column;gap:6px;min-width:130px}
.lg{display:flex;align-items:center;gap:7px;font-size:12.5px}
.lg i{width:11px;height:11px;border-radius:3px;flex:none} .lg span{flex:1}
.lg b{font-family:var(--mono)}
text.bl{fill:#8b8f9b;font:10.5px var(--mono)} text.bv{fill:#e6e8ee;font:11px var(--mono)}
text.cell{fill:#e6e8ee;font:11.5px var(--mono)}
text.sub{fill:#6f7685;font:10.5px var(--mono)}
text.pie-n{fill:#e6e8ee;font:700 16px var(--mono)}
rect.btrack{fill:#1e222a}
.empty{background:var(--panel);border:1px dashed var(--line-2);border-radius:11px;padding:28px;
 text-align:center;color:var(--tx-dim)}
.empty b{display:block;color:var(--tx);margin-bottom:6px;font-size:15px}
footer{max-width:1200px;margin:0 auto;padding:16px 20px 40px;color:#6f7685;font-size:11.5px;
 border-top:1px solid var(--line);line-height:1.7}
.lvl-ERROR{color:var(--crit)} .lvl-WARN{color:var(--warn)} .lvl-INFO{color:var(--tx-dim)}
@media (max-width:640px){.hd{padding:10px 14px} .wrap{padding:14px 14px 50px}
 nav{margin-left:0;width:100%} .card .n{font-size:18px} table{font-size:12px}
 th,td{padding:7px 8px}}
"""

BASE_TPL = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ page }} - """ + APP_SHORT + """</title><style>""" + CSS + """</style></head><body>
<header class="top"><div class="hd">
 <div class="brand"><b>TSPROBE</b> <small>ICMP timestamp checker</small></div>
 <nav>
  <a href="{{ url_for('page_overview') }}" class="{{ 'on' if nav=='overview' }}">Overview</a>
  <a href="{{ url_for('page_hosts') }}" class="{{ 'on' if nav=='hosts' }}">Hosts</a>
  <a href="{{ url_for('page_scans') }}" class="{{ 'on' if nav=='scans' }}">Checks</a>
  <a href="{{ url_for('page_learn') }}" class="{{ 'on' if nav=='learn' }}">Learn</a>
  <a href="{{ url_for('page_logs') }}" class="{{ 'on' if nav=='logs' }}">Logs</a>
 </nav></div></header>
<div class="wrap">
 <div class="banner bad"><b>This tool transmits.</b> """ + IT_PROBES + """</div>
 {% if error %}<div class="banner bad"><b>That failed:</b> {{ error }}</div>{% endif %}
 {% if flash %}<div class="banner">{{ flash }}</div>{% endif %}
 {% block body %}{% endblock %}
</div>
<footer>""" + APP_NAME + """ v""" + VERSION + """ &middot; built by """ + AUTHOR + """ &middot;
 <a href=\"""" + GITHUB + """\" rel="noopener">GitHub</a> &middot;
 <a href=\"""" + LINKEDIN + """\" rel="noopener">LinkedIn</a><br>
 This sends packets to the hosts you name. Silence is ambiguous; clock skew is a hint, not an
 identity. No setting on this machine is changed - fixes are printed for you to run.</footer>
</body></html>"""

RUNBAR_TPL = """
<form method="post" action="{{ url_for('do_check') }}" class="bar"
 onsubmit="return confirm('This SENDS ICMP timestamp requests to every address listed. The targets will see this machine\\'s address and may log it. Only probe hosts you are responsible for. Continue?')">
 <input type="text" name="targets" placeholder="127.0.0.1, 10.0.0.0/29, host.example"
  value="{{ last_targets or '127.0.0.1' }}" style="min-width:280px">
 <label class="f" style="flex-direction:row;align-items:center;gap:6px">samples
  <input type="number" name="count" value="4" min="1" max="20" style="width:64px"></label>
 <button class="btn primary" type="submit">Probe</button>
 {% if scan %}
 <a class="btn" href="{{ url_for('export', fmt='html') }}?scan={{ scan.id }}">Export HTML</a>
 <a class="btn" href="{{ url_for('export', fmt='json') }}?scan={{ scan.id }}">JSON</a>
 <a class="btn" href="{{ url_for('export', fmt='csv') }}?scan={{ scan.id }}">CSV</a>
 {% endif %}
</form>"""

EMPTY_TPL = """{% extends 'base.html' %}{% block body %}
<h1>Overview</h1>
""" + RUNBAR_TPL + """
<div class="empty"><b>Nothing probed yet</b>
 It sends ICMP type 13 to the hosts you name and reports what comes back: the host's clock to
 the millisecond, often its timezone, and that it is alive even when ping is blocked.
 <div class="mono" style="margin-top:12px;color:var(--tx-dim)">
  from the terminal: python3 tsprobe.py check 127.0.0.1</div>
</div>{% endblock %}"""

OVERVIEW_TPL = """{% extends 'base.html' %}{% block body %}
<h1>Overview</h1>
<div class="sub">Check #{{ scan.id }} &middot; {{ ts_pretty(scan.ts) }} &middot;
 {{ scan.elapsed_ms }} ms &middot; {{ scan.targets }} target(s) &middot;
 {{ scan.packets_sent }} packet(s) transmitted</div>
""" + RUNBAR_TPL + """
{% if scan.detail %}<div class="banner warn"><b>Partial:</b> {{ scan.detail }}</div>{% endif %}
<div class="grid">
 <div class="card"><div class="l">Verdict</div>
  <div class="n" style="font-size:14px;color:{{ scan.band_colour }}">{{ scan.band }}</div>
  <div class="l">score {{ scan.score }}</div></div>
 <div class="card"><div class="l">Disclosing</div>
  <div class="n" style="color:{{ '#f76808' if scan.disclosing else '#30a46c' }}">
   {{ scan.disclosing }}</div></div>
 <div class="card"><div class="l">Silent</div><div class="n">{{ scan.silent }}</div></div>
 <div class="card"><div class="l">Unreachable</div>
  <div class="n">{{ scan.unreachable }}</div></div>
 <div class="card"><div class="l">Clock groups</div>
  <div class="n">{{ scan.groups_found }}</div></div>
</div>
<h2>Clocks</h2><div class="charts">{{ clocks|safe }}</div>
<h2>Analytics</h2><div class="charts">{{ states|safe }}{{ samples|safe }}{{ pie|safe }}</div>
<h2>Findings ({{ findings|length }})</h2>
{% if findings %}
<table><tr><th>Severity</th><th>Detail</th></tr>
{% for f in findings %}
<tr><td><span class="pill" style="background:{{ sev[f.severity] }}">
 {{ f.severity|upper }}</span></td>
 <td><b>{{ f.title }}</b><div class="desc">{{ f.description }}</div>
  {% if f.evidence %}<pre>{{ f.evidence }}</pre>{% endif %}
  {% if f.advice %}<div class="means"><b>What to make of it:</b> {{ f.advice }}</div>
  {% endif %}
  {% if f.fix %}<div class="fix"><b>To change it yourself:</b><pre>{{ f.fix }}</pre></div>
  {% endif %}</td></tr>
{% endfor %}</table>
{% else %}<div class="empty">No findings.</div>{% endif %}
{% endblock %}"""

HOSTS_TPL = """{% extends 'base.html' %}{% block body %}
<h1>Hosts</h1>
<div class="sub">{{ rows|length }} host(s) probed. Approving one records that you know it
 answers - it does not stop it answering.</div>
<div class="bar"><form method="get" style="display:flex;gap:8px;flex-wrap:wrap">
 <input type="text" name="qq" value="{{ f_q }}" placeholder="filter">
 <button class="btn" type="submit">Filter</button>
 <a class="btn" href="{{ url_for('page_hosts') }}">Reset</a>
</form></div>
{% if rows %}
<table><tr><th>Host</th><th>Last state</th><th>Last skew</th><th>Seen</th><th>Last</th>
 <th></th></tr>
{% for r in rows %}<tr>
 <td class="mono">{{ r.host }}{% if r.approved %}<span class="tag good">approved</span>
  {% endif %}{% if r.label %}<div class="sub2">{{ r.label }}</div>{% endif %}</td>
 <td class="sub2">{{ r.last_state }}</td>
 <td class="num">{{ '' if r.last_skew_ms is none else '%.1f'|format(r.last_skew_ms) }}</td>
 <td class="num">{{ r.times_seen }}</td>
 <td class="mono">{{ ago(r.last_seen) }}</td>
 <td>{% if r.approved %}
   <form method="post" action="{{ url_for('do_revoke') }}" style="display:inline">
    <input type="hidden" name="host" value="{{ r.host }}">
    <button class="btn tiny" type="submit">revoke</button></form>
  {% else %}
   <form method="post" action="{{ url_for('do_approve') }}" style="display:inline">
    <input type="hidden" name="host" value="{{ r.host }}">
    <button class="btn tiny" type="submit">approve</button></form>
  {% endif %}</td></tr>
{% endfor %}</table>
{% else %}<div class="empty"><b>No hosts recorded</b> Run a probe first.</div>{% endif %}
{% endblock %}"""

SCANS_TPL = """{% extends 'base.html' %}{% block body %}
<h1>Checks</h1><div class="sub">{{ rows|length }} check(s) stored locally.</div>
{% if rows %}
<table><tr><th>#</th><th>When</th><th>Targets</th><th>Disclosing</th><th>Silent</th>
 <th>Sent</th><th>Score</th><th></th></tr>
{% for r in rows %}<tr>
 <td class="mono">#{{ r.id }}</td>
 <td class="mono">{{ r.ts[:19].replace('T',' ') }}</td>
 <td class="num">{{ r.targets }}</td>
 <td class="num" style="color:{{ '#f76808' if r.disclosing else '#8b8f9b' }}">
  {{ r.disclosing }}</td>
 <td class="num">{{ r.silent }}</td>
 <td class="num">{{ r.packets_sent }}</td>
 <td class="num">{{ r.score }}</td>
 <td><a class="btn" href="{{ url_for('page_overview') }}?scan={{ r.id }}">view</a></td>
</tr>{% endfor %}</table>
{% else %}<div class="empty"><b>Nothing probed yet</b></div>{% endif %}
{% endblock %}"""

LEARN_TPL = """{% extends 'base.html' %}{% block body %}
<h1>What an ICMP timestamp reply gives away</h1>
<div class="desc">ICMP type 13 asks a host "what time is it?" and type 14 answers, in
 milliseconds since midnight UTC. It was designed in 1981 for clock synchronisation - a job
 NTP has done properly since 1985 - and almost nothing needs it now. What it still does is
 answer questions nobody meant to publish.</div>
<h2>The clock</h2>
<div class="desc">A reply reveals the host's clock to the millisecond. On its own that is
 harmless; what makes it useful to somebody else is that clock skew is <b>stable</b>. Two
 addresses whose clocks agree to a few milliseconds and drift together are very likely the
 same machine, which is how load balancer pools and NAT gateways get counted.</div>
<h2>The timezone</h2>
<div class="desc">The reply is supposed to be UTC. Many hosts answer in local time instead,
 which shows up here as a skew sitting almost exactly on a whole timezone offset. A machine
 whose clock is wrong by precisely five and a half hours is far less likely than one in India
 answering in local time - so the tool infers a zone, and says plainly that it is a guess
 about representation rather than a location.</div>
<h2>That it is alive</h2>
<div class="desc">Type 13 often gets through where echo does not. A firewall tuned only
 against ping still lets timestamp requests past, so this works as a liveness check on hosts
 that look silent to ordinary tools. That is exactly why the tool sends an echo request when
 a timestamp goes unanswered - to tell "this host ignores type 13" from "this host is not
 there", which is the difference between a finding and nothing at all.</div>
<h2>What it is not</h2>
<div class="banner"><b>Answering is disclosure, not a vulnerability.</b>
 """ + NOT_A_VULNERABILITY + """</div>
<h2>The measurement includes the network</h2>
<div class="banner warn">The host's clock is read at some unknown moment between our send and
 our receive, so the skew we compute carries up to <b>half the round trip</b> as error. This
 tool takes several samples and uses the one with the shortest round trip - the least network
 - and reports the remaining uncertainty rather than hiding it. On a slow or asymmetric path,
 apparent skew is partly just the path.</div>
<h2>Two things this cannot tell you</h2>
<div class="banner warn"><b>Silence is ambiguous.</b>
 """ + SILENCE_IS_AMBIGUOUS + """<br><br>
 <b>Clock skew is a hint, not an identity.</b>
 """ + SKEW_IS_A_HINT + """</div>
<h2>Turning it off</h2>
<div class="desc">Linux has <b>no sysctl</b> for this - the kernel always answers timestamp
 requests, and it has to be dropped at the firewall:
 <pre>iptables -A INPUT -p icmp --icmp-type timestamp-request -j DROP
iptables -A OUTPUT -p icmp --icmp-type timestamp-reply -j DROP</pre>
 It is worth doing mostly because nothing needs it. PCI DSS flags it, which is how most people
 end up here.</div>
{% endblock %}"""

LOGS_TPL = """{% extends 'base.html' %}{% block body %}
<h1>Logs</h1><div class="sub">Stored locally in {{ dbfile }}.</div>
<div class="bar"><form method="get" style="display:flex;gap:8px;flex-wrap:wrap">
 <select name="level"><option value="">All levels</option>
  {% for l in ['INFO','WARN','ERROR'] %}<option value="{{ l }}" {{ 'selected' if l==f_level }}>
   {{ l }}</option>{% endfor %}</select>
 <input type="text" name="qq" value="{{ f_q }}" placeholder="search">
 <button class="btn" type="submit">Filter</button>
 <a class="btn" href="{{ url_for('page_logs') }}">Reset</a>
</form></div>
{% if rows %}
<table><tr><th>Time (UTC)</th><th>Level</th><th>Source</th><th>Message</th><th>Check</th></tr>
{% for e in rows %}<tr><td class="mono">{{ e.ts[:19].replace('T',' ') }}</td>
 <td class="mono lvl-{{ e.level }}"><b>{{ e.level }}</b></td>
 <td class="mono">{{ e.source }}</td><td>{{ e.message }}</td>
 <td class="mono">{{ ('#' ~ e.scan_id) if e.scan_id else '-' }}</td></tr>{% endfor %}</table>
{% else %}<div class="empty"><b>No log entries match</b></div>{% endif %}
{% endblock %}"""

TEMPLATES = {"base.html": BASE_TPL, "empty.html": EMPTY_TPL, "overview.html": OVERVIEW_TPL,
             "hosts.html": HOSTS_TPL, "scans.html": SCANS_TPL, "learn.html": LEARN_TPL,
             "logs.html": LOGS_TPL}

try:
    from flask import (Flask, Response, jsonify, redirect, render_template, request, url_for)
    from jinja2 import ChoiceLoader, DictLoader
    HAVE_FLASK = True
except Exception:  # pragma: no cover
    HAVE_FLASK = False


def build_app():
    if not HAVE_FLASK:
        raise SystemExit("Flask is not installed. Install it with:  pip install flask\n"
                         "(The CLI works without Flask; only the web app needs it.)")
    app = Flask(__name__)
    app.jinja_loader = ChoiceLoader([DictLoader(TEMPLATES), app.jinja_loader])

    def ctx(nav, **kw):
        base = {"nav": nav, "page": nav.capitalize(), "sev": SEV_COLOR,
                "severities": SEVERITIES, "ts_pretty": ts_pretty, "ago": ago,
                "scan": None, "last_targets": None,
                "error": request.args.get("error"),
                "flash": request.args.get("flash")}
        base.update(kw)
        return base

    @app.route("/")
    def page_overview():
        conn = connect()
        try:
            init_db(conn)
            try:
                sid = int(request.args.get("scan", "") or 0)
            except ValueError:
                sid = 0
            scan = scan_summary(sid, conn) if sid else None
            if not scan:
                sid = latest_scan_id(conn)
                scan = scan_summary(sid, conn) if sid else None
            last = q1("SELECT GROUP_CONCAT(host) h FROM observations WHERE scan_id="
                      "(SELECT MAX(id) FROM scans)", (), conn)
            last_targets = last["h"] if last and last["h"] else None
            if not scan:
                return render_template("empty.html",
                                       **ctx("overview", last_targets=last_targets))
            p = report_payload(scan["id"], conn)
            payload = scan.get("payload") or {}
            results = payload.get("results") or []
            first = next((r for r in results if r["state"] == "discloses"), None)
            counts = {s: scan[s] or 0 for s in SEVERITIES}
            return render_template("overview.html", **ctx(
                "overview", scan=scan, findings=p["findings"],
                last_targets=last_targets,
                clocks=svg_clocks(results), states=svg_states(results),
                samples=(svg_samples(first) if first else ""),
                pie=svg_pie([(s, counts[s], SEV_COLOR[s]) for s in SEVERITIES])))
        finally:
            conn.close()

    @app.post("/check")
    def do_check():
        import urllib.parse as up
        spec = (request.form.get("targets") or "").strip()
        try:
            count = int(clamp(int(request.form.get("count", 4)), 1, 20))
        except ValueError:
            count = 4
        targets, err = expand_targets(spec)
        if err:
            return redirect(url_for("page_overview") + "?error=" + up.quote(err))
        try:
            res = run_check(targets, count=count, mode="web", note="from the web UI")
        except Exception as e:
            log_event("ERROR", "scan", str(e))
            return redirect(url_for("page_overview") + "?error=" + up.quote(str(e)))
        return redirect(url_for("page_overview") + f"?scan={res['id']}&flash="
                        + up.quote(f"Probed {len(targets)} target(s)."))

    @app.route("/hosts")
    def page_hosts():
        conn = connect()
        try:
            init_db(conn)
            term = request.args.get("qq", "").strip()
            sql, args = "SELECT * FROM hosts WHERE 1=1", []
            if term:
                sql += " AND (host LIKE ? OR resolved LIKE ?)"
                args += [f"%{term}%"] * 2
            sql += " ORDER BY approved DESC, host LIMIT 500"
            rows = [dict(r) for r in q(sql, tuple(args), conn)]
            for r in rows:
                r["approved"] = bool(r["approved"])
            return render_template("hosts.html", **ctx("hosts", rows=rows, f_q=term))
        finally:
            conn.close()

    @app.post("/approve")
    def do_approve():
        import urllib.parse as up
        host = (request.form.get("host") or "").strip()
        ok, detail = approve_host(host)
        return redirect(url_for("page_hosts") + "?flash="
                        + up.quote("Approved." if ok else detail))

    @app.post("/revoke")
    def do_revoke():
        host = (request.form.get("host") or "").strip()
        if host:
            revoke_host(host)
        return redirect(url_for("page_hosts"))

    @app.route("/scans")
    def page_scans():
        conn = connect()
        try:
            init_db(conn)
            return render_template("scans.html", **ctx(
                "scans", rows=q("SELECT * FROM scans ORDER BY id DESC LIMIT 200",
                                (), conn)))
        finally:
            conn.close()

    @app.route("/learn")
    def page_learn():
        return render_template("learn.html", **ctx("learn"))

    @app.route("/logs")
    def page_logs():
        conn = connect()
        try:
            init_db(conn)
            level = request.args.get("level", "").strip().upper()
            term = request.args.get("qq", "").strip()
            sql, args = "SELECT * FROM audit_log WHERE 1=1", []
            if level in ("INFO", "WARN", "ERROR"):
                sql += " AND level=?"
                args.append(level)
            if term:
                sql += " AND (message LIKE ? OR source LIKE ?)"
                args += [f"%{term}%"] * 2
            sql += " ORDER BY id DESC LIMIT 300"
            return render_template("logs.html", **ctx(
                "logs", rows=q(sql, tuple(args), conn), f_level=level, f_q=term,
                dbfile=os.path.abspath(db_path())))
        finally:
            conn.close()

    @app.route("/export/<fmt>")
    def export(fmt):
        try:
            sid = int(request.args.get("scan", "") or 0) or None
        except ValueError:
            sid = None
        fmt = fmt.lower()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        if fmt == "json":
            body, mime = export_json(sid), "application/json"
        elif fmt == "csv":
            body, mime = export_csv(sid), "text/csv"
        elif fmt == "html":
            body, mime = export_html(sid), "text/html"
        else:
            return Response("Unsupported format. Use json, csv or html.", 400,
                            mimetype="text/plain")
        log_event("INFO", "export", f"Exported the report as {fmt.upper()}", sid)
        return Response(body, mimetype=mime, headers={
            "Content-Disposition": f'attachment; filename="tsprobe-{stamp}.{fmt}"'})

    @app.route("/api/summary")
    def api_summary():
        sid = latest_scan_id()
        if not sid:
            return jsonify({"error": "no checks yet"}), 404
        s = scan_summary(sid)
        return jsonify({"tool": APP_NAME, "version": VERSION,
                        "this_tool_transmits": True,
                        "silence_is_ambiguous": True,
                        "skew_is_a_hint_not_an_identity": True,
                        "changes_nothing_locally": True,
                        "disclaimer": DISCLAIMER_SHORT,
                        "scan": {k: v for k, v in s.items() if k != "payload"}})

    @app.errorhandler(404)
    def nf(_e):
        return Response("404 - page not found. Valid pages: / /hosts /scans /learn /logs",
                        404, mimetype="text/plain")

    return app


def serve(host: str, port: int, debug: bool = False):
    app = build_app()
    init_db()
    log_event("INFO", "web", f"Web app started on http://{host}:{port}")
    print(f"\n  {APP_NAME} v{VERSION} - by {AUTHOR}")
    print(f"  {'-' * 66}")
    print(f"  Web app : http://{'127.0.0.1' if host == '0.0.0.0' else host}:{port}")
    print(f"  Database: {os.path.abspath(db_path())}")
    if not is_root():
        print("  NOTE    : not running as root, so probing will fail - sending ICMP\n"
              "            needs CAP_NET_RAW.")
    if host == "0.0.0.0":
        print("  WARNING : bound to 0.0.0.0 - anyone who reaches this UI can make this\n"
              "            machine probe arbitrary addresses. Use 127.0.0.1.")
    print(f"  {textwrap.fill(DISCLAIMER_SHORT, 66, subsequent_indent='  ')}")
    print(f"  {'-' * 66}\n  Press Ctrl+C to stop.\n")
    app.run(host=host, port=port, debug=debug, use_reloader=False)


# =============================================================================
# SECTION 9 - Command line interface
# =============================================================================

def line(char="-", n=78):
    print(char * n)


def banner():
    print(f"\n{APP_NAME} v{VERSION}  |  {AUTHOR}")
    line()
    print(textwrap.fill(DISCLAIMER_SHORT, 78))
    line()


def _print_findings(rows, limit=None, quiet=False, show_fix=True):
    shown = [f for f in rows if not (quiet and f["severity"] == "info")]
    shown = shown[:limit] if limit else shown
    for f in shown:
        print(f"\n  [{f['severity'].upper():^8}] {f['title']}")
        for l in textwrap.wrap(f["description"], 70):
            print(f"      {l}")
        if f.get("evidence"):
            for l in str(f["evidence"]).splitlines()[:10]:
                for w in textwrap.wrap(l, 70) or [""]:
                    print(f"      {w}")
        if f.get("advice"):
            for l in textwrap.wrap("what to make of it: " + f["advice"], 70):
                print(f"      {l}")
        if f.get("fix") and show_fix:
            print("      to change it yourself:")
            for l in str(f["fix"]).splitlines()[:8]:
                print(f"        {l}")


def _confirm_probe(targets: list[str], assume_yes: bool) -> bool:
    """Nothing is transmitted until this returns True."""
    public = [t for t in targets if classify_target(t).get("kind") == "public"]
    print(textwrap.fill(
        f"About to send ICMP timestamp requests to {len(targets)} address(es). "
        + IT_PROBES, 78))
    if public:
        print()
        print(textwrap.fill(
            f"  {len(public)} of them are PUBLIC addresses: "
            f"{', '.join(public[:5])}{' ...' if len(public) > 5 else ''}. "
            f"The probe leaves your network and the owner may log it. Probing hosts you "
            f"do not own may be illegal.", 78))
    line()
    if assume_yes:
        return True
    try:
        answer = input("  Send them? [y/N] ").strip().lower()
    except EOFError:
        answer = ""
    if answer not in ("y", "yes"):
        print("  Nothing was sent.")
        return False
    return True


def _report(res, a):
    ok = [r for r in res["results"] if r.data]
    print(f"Probed : {len(ok)} target(s), "
          f"{sum(r.data['sent'] for r in ok)} packet(s) transmitted")
    print(f"Time   : {res['elapsed_ms']} ms")
    line("=")
    disclosing = [r for r in ok if r.data["state"] == "discloses"]
    print(f"  {len(disclosing)} DISCLOSING   -   {res['band'].upper()}")
    line("=")
    if ok:
        print(f"  {'HOST':<22} {'STATE':<12} {'SKEW':>12} {'RTT':>9}  CLOCK READS")
        line()
        for r in ok:
            d, s = r.data, r.data["summary"]
            skew = _fmt_skew(s["skew_ms"]) if s.get("skew_ms") is not None else "-"
            rtt = f"{s['best_rtt_ms']:.2f}ms" if s.get("best_rtt_ms") is not None else "-"
            clock = d["samples"][0]["receive"]["time_of_day"] if d["samples"] else "-"
            tz = s.get("timezone")
            mark = "!" if d["state"] == "discloses" else " "
            print(f" {mark}{d['host'][:21]:<22} {d['state']:<12} {skew:>12} {rtt:>9}  "
                  f"{clock}" + (f"  {tz['label']}" if tz else ""))
        line()
        if any(r.data["summary"].get("skew_uncertainty_ms") for r in disclosing):
            print("  ! discloses its clock. Skew carries up to half the round trip as")
            print("    error - see the findings for the uncertainty on each.")
            line()
    _print_findings(res["findings"], a.show, a.quiet, not a.no_fix)
    line()
    print(textwrap.fill("  " + SILENCE_IS_AMBIGUOUS, 78))
    line()


def cmd_check(a):
    banner()
    targets, err = expand_targets(a.targets, a.max_targets)
    if err:
        print(f"  {err}")
        return 1
    if not is_root():
        print("NOTE: sending ICMP needs root. Without it nothing is probed - which is not")
        print("      the same as the targets not answering.\n")
    if not _confirm_probe(targets, a.yes):
        return 0
    res = run_check(targets, count=a.count, timeout=a.timeout, interval=a.interval,
                    also_echo=not a.no_echo, note=a.note or "")
    _report(res, a)
    return _exit_code(a, res)


def cmd_watch(a):
    banner()
    targets, err = expand_targets(a.targets, a.max_targets)
    if err:
        print(f"  {err}")
        return 1
    if not _confirm_probe(targets, a.yes):
        return 0
    print(f"\nChecking every {a.interval_s:.0f}s"
          + (f", {a.count_rounds} times" if a.count_rounds else " until Ctrl+C") + ".")
    print("Only changes are printed.\n")
    last: dict = {}
    n = 0
    try:
        while True:
            n += 1
            res = run_check(targets, count=a.count, timeout=a.timeout,
                            interval=a.interval, also_echo=not a.no_echo,
                            mode="watch", note="watch")
            stamp = datetime.now().strftime("%H:%M:%S")
            changed = []
            for r in res["results"]:
                if not r.data:
                    continue
                host = r.data["host"]
                state = r.data["state"]
                skew = r.data["summary"].get("skew_ms")
                prev = last.get(host)
                if prev is None:
                    changed.append(f"{host}: {state}"
                                   + (f", skew {_fmt_skew(skew)}" if skew is not None
                                      else ""))
                elif prev[0] != state:
                    changed.append(f"{host}: {prev[0]} -> {state}")
                elif (skew is not None and prev[1] is not None
                      and abs(skew - prev[1]) > max(1000.0, a.skew_threshold)):
                    changed.append(f"{host}: clock moved {_fmt_skew(skew - prev[1])} "
                                   f"to {_fmt_skew(skew)}")
                last[host] = (state, skew)
            if changed:
                print(f"  {stamp}  #{res['id']}")
                for c in changed:
                    print(f"      {c}")
            elif not a.quiet:
                print(f"  {stamp}  #{res['id']}  nothing changed")
            if a.count_rounds and n >= a.count_rounds:
                break
            time.sleep(a.interval_s)
    except KeyboardInterrupt:
        print("\nStopped.")
    line()
    print(f"  {n} round(s) over {len(targets)} target(s).")
    line()
    return 0


def _exit_code(a, res):
    counts = res["counts"]
    ok = [r for r in res["results"] if r.data]
    disclosing = [r for r in ok if r.data["state"] == "discloses"]
    if a.fail_on_disclosure and disclosing:
        print(f"  Exiting non-zero: {len(disclosing)} host(s) disclose their clock.")
        return 2
    if a.fail_on_critical and counts["critical"]:
        print(f"  Exiting non-zero: {counts['critical']} critical finding(s).")
        return 2
    if a.fail_over is not None and res["score"] > a.fail_over:
        print(f"  Exiting non-zero: score {res['score']} is above --fail-over "
              f"{a.fail_over}")
        return 2
    return 0


def cmd_decode(a):
    """Interpret a raw timestamp value without sending anything."""
    banner()
    try:
        raw = int(a.value, 0)
    except ValueError:
        print(f"  '{a.value}' is not a number. Give a decimal or 0x-prefixed value.")
        return 1
    t = interpret_timestamp(raw & 0xFFFFFFFF)
    print(f"  raw value        {t['raw']}  (0x{t['raw']:08x})")
    print(f"  non-standard bit {'set' if t['non_standard_bit'] else 'clear'}")
    if t["non_standard_bit"]:
        print("    The host is declaring this is NOT milliseconds since midnight UTC,")
        print("    so the time below is a best-effort reading of the remaining bits.")
    print(f"  value            {t['value']}")
    print(f"  in range         {'yes' if t['in_range'] else 'no - not a valid time of day'}")
    if t["time_of_day"]:
        print(f"  time of day      {t['time_of_day']} UTC")
        ours = ms_since_midnight_utc()
        diff = t["value"] - ours
        if diff > MS_PER_DAY / 2:
            diff -= MS_PER_DAY
        elif diff < -MS_PER_DAY / 2:
            diff += MS_PER_DAY
        print(f"  our clock        "
              f"{ours // 3600000:02d}:{(ours // 60000) % 60:02d}:"
              f"{(ours // 1000) % 60:02d}.{ours % 1000:03d} UTC")
        print(f"  difference       {_fmt_skew(diff)}")
        tz = _timezone_guess(diff)
        if tz:
            print(f"  looks like       local time in {tz['label']}, not skew")
            print(f"                   (within {tz['residual_ms']:.0f} ms of a whole zone)")
    line()
    print(textwrap.fill(
        "  Interpreted offline - nothing was transmitted. Note that a difference computed "
        "this way has no round trip to correct for, because there was no exchange; it is "
        "simply this value against this machine's clock right now.", 78))
    line()
    return 0


def cmd_hosts(a):
    rows = q("SELECT * FROM hosts ORDER BY approved DESC, host LIMIT ?", (a.limit,))
    if not rows:
        print("No hosts probed yet. Run:  check TARGET")
        return 0
    print(f"  {'HOST':<24} {'STATE':<12} {'LAST SKEW':>12} {'SEEN':>5}  APPROVED")
    line()
    for r in rows:
        skew = _fmt_skew(r["last_skew_ms"]) if r["last_skew_ms"] is not None else "-"
        print(f"  {r['host'][:23]:<24} {(r['last_state'] or '-'):<12} {skew:>12} "
              f"{r['times_seen']:>5}  {'yes' if r['approved'] else 'no'}")
    line()
    return 0


def cmd_approve(a):
    ok, detail = approve_host(a.host, a.label or "", a.note or "")
    if not ok:
        print(detail)
        return 1
    print(f"Approved {detail}")
    print()
    print(textwrap.fill(
        "This records that you know the host answers. It does NOT stop it answering - "
        "nothing this tool does changes the target.", 78))
    return 0


def cmd_revoke(a):
    n = revoke_host(a.host)
    print(f"Revoked {n} approval(s)." if n else f"'{a.host}' was not approved.")
    return 0


def cmd_learn(_a):
    banner()
    print(textwrap.dedent("""\
        WHAT AN ICMP TIMESTAMP REPLY GIVES AWAY

          ICMP type 13 asks a host "what time is it?" and type 14 answers, in
          milliseconds since midnight UTC. It was designed in 1981 for clock
          synchronisation - a job NTP has done properly since 1985 - and almost
          nothing needs it now. What it still does is answer questions nobody
          meant to publish.

        THE CLOCK

          A reply reveals the host's clock to the millisecond. On its own that is
          harmless. What makes it useful to somebody else is that clock skew is
          STABLE: two addresses whose clocks agree to a few milliseconds and drift
          together are very likely the same machine, which is how load balancer
          pools and NAT gateways get counted.

        THE TIMEZONE

          The reply is supposed to be UTC. Many hosts answer in local time
          instead, which shows up as a skew sitting almost exactly on a whole
          timezone offset. A machine whose clock is wrong by precisely five and a
          half hours is far less likely than one in India answering in local time.

          So this tool infers a zone - and says plainly that it is a guess about
          REPRESENTATION, not a location.

        THAT IT IS ALIVE

          Type 13 often gets through where echo does not, because a firewall tuned
          only against ping still lets it past. That is why this sends an echo
          request when a timestamp goes unanswered: to tell "this host ignores
          type 13" from "this host is not there", which is the difference between
          a finding and nothing at all.

        WHAT IT IS NOT

          Answering is DISCLOSURE, NOT A VULNERABILITY. Nothing is broken and
          nothing can be exploited directly; information simply leaves the host
          that nobody decided to publish. It appears in compliance findings - PCI
          DSS flags it - far more often than in incidents.

        THE MEASUREMENT INCLUDES THE NETWORK

          The host's clock is read at some unknown moment between our send and our
          receive, so the skew carries up to HALF THE ROUND TRIP as error. This
          tool takes several samples and uses the one with the shortest round trip
          - the least network - then reports the remaining uncertainty rather than
          hiding it. On a slow or asymmetric path, apparent skew is partly the
          path.

        TWO THINGS THIS CANNOT TELL YOU

          SILENCE IS AMBIGUOUS. A host that does not answer may be ignoring type
          13, may be behind a firewall that dropped the request, may be behind one
          that dropped the reply, or may be down. This tool cannot tell those
          apart, and never reports silence as "not disclosing".

          CLOCK SKEW IS A HINT, NOT AN IDENTITY. Two addresses with similar skew
          may be one machine behind a load balancer, or two machines synchronised
          to the same NTP server - which is most machines. Correlation is a lead
          to follow, never a conclusion.

        TURNING IT OFF

          Linux has NO sysctl for this. The kernel always answers timestamp
          requests and it has to be dropped at the firewall:

            iptables -A INPUT  -p icmp --icmp-type timestamp-request -j DROP
            iptables -A OUTPUT -p icmp --icmp-type timestamp-reply   -j DROP
        """))
    line()


def cmd_scans(a):
    rows = q("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (a.limit,))
    if not rows:
        print("Nothing probed yet.")
        return 0
    print(f"{'ID':>4}  {'WHEN (UTC)':<20} {'TGT':>4} {'DISC':>5} {'SENT':>5} {'SCORE':>6}  "
          f"VERDICT")
    line()
    for r in rows:
        print(f"{r['id']:>4}  {r['ts'][:19].replace('T', ' '):<20} {r['targets']:>4} "
              f"{r['disclosing']:>5} {r['packets_sent']:>5} {r['score']:>6}  "
              f"{r['band'] or ''}")
    return 0


def cmd_export(a):
    sid = a.scan or latest_scan_id()
    if not sid:
        print("Nothing to export yet.")
        return 1
    fmt = a.format.lower()
    body = {"json": export_json, "csv": export_csv, "html": export_html}[fmt](sid)
    out = a.out or f"tsprobe-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}.{fmt}"
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(body)
    log_event("INFO", "export", f"Exported check #{sid} as {fmt.upper()} to {out}", sid)
    print(f"Wrote {out} ({len(body):,} bytes)")
    return 0


def cmd_logs(a):
    sql, args = "SELECT * FROM audit_log WHERE 1=1", []
    if a.level:
        sql += " AND level=?"
        args.append(a.level.upper())
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(a.limit)
    rows = q(sql, tuple(args))
    if not rows:
        print("No log entries.")
        return 0
    for e in reversed(rows):
        print(f"{e['ts'][:19].replace('T', ' ')}  {e['level']:<5} {e['source']:<9} "
              f"{e['message']}")
    return 0


def cmd_purge(a):
    conn = connect()
    try:
        if a.all:
            for t in ("findings", "observations", "scans", "audit_log"):
                conn.execute(f"DELETE FROM {t}")
            if a.hosts:
                conn.execute("DELETE FROM hosts")
            conn.commit()
            print("All checks, observations and logs deleted."
                  + (" The host list was cleared too." if a.hosts
                     else " The host list and approvals were kept."))
            return 0
        rows = q("SELECT id FROM scans ORDER BY id DESC", (), conn)
        drop = [r["id"] for r in rows[a.keep:]]
        for sid in drop:
            for t in ("findings", "observations"):
                conn.execute(f"DELETE FROM {t} WHERE scan_id=?", (sid,))
            conn.execute("DELETE FROM scans WHERE id=?", (sid,))
        conn.commit()
        print(f"Purged {len(drop)} check(s); kept the newest {a.keep}.")
        return 0
    finally:
        conn.close()


def cmd_serve(a):
    serve(a.host, a.port, a.debug)


def cmd_version(_a):
    banner()
    print(f"  Python     : {platform.python_version()} ({sys.platform})")
    print(f"  Flask      : {'yes' if HAVE_FLASK else 'NOT INSTALLED - web app unavailable'}")
    print(f"  Privileges : {'root' if is_root() else 'unprivileged - probing will fail'}")
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        s.close()
        raw = "available"
    except Exception as e:
        raw = f"unavailable ({type(e).__name__}) - probing needs CAP_NET_RAW"
    print(f"  Raw socket : {raw}")
    ours = ms_since_midnight_utc()
    print(f"  Our clock  : {ours} ms since midnight UTC "
          f"({ours // 3600000:02d}:{(ours // 60000) % 60:02d}:"
          f"{(ours // 1000) % 60:02d}.{ours % 1000:03d})")
    local = local_settings()
    print(f"  ICMP sysctl: {local.status}")
    for name, info in (local.data or {}).get("settings", {}).items():
        if info["present"]:
            print(f"    {name:<32} {info['value']}")
    print("  Note       : Linux has NO sysctl to disable timestamp replies - the kernel")
    print("               always answers, and it must be stopped at the firewall.")
    print(f"  Database   : {os.path.abspath(db_path())}")
    print(f"  GitHub     : {GITHUB}")
    line()
    print(DISCLAIMER_LONG)
    line()


# =============================================================================
# SECTION 10 - Self test
#   The arithmetic is tested against values built here, so it passes or fails
#   without needing any host to answer. The prober is then exercised against
#   loopback when that is possible, and honestly skipped when it is not.
# =============================================================================

def cmd_selftest(_a=None) -> int:
    import tempfile
    passed, failed, skipped = [], [], []

    def check(name, cond, detail=""):
        (passed if cond else failed).append(name)
        print(f"  [{'PASS' if cond else 'FAIL'}] {name}"
              f"{'  <- ' + str(detail) if detail and not cond else ''}")

    def skip(name, why):
        skipped.append(name)
        print(f"  [SKIP] {name}  ({why})")

    banner()
    print("SELF TEST - arithmetic against built values; the prober against loopback.\n")
    original = db_path()
    tmp = tempfile.mkdtemp(prefix="tsprobe-selftest-")
    set_db_path(os.path.join(tmp, "selftest.db"))
    try:
        print(" Building and parsing")
        req = build_timestamp_request(0x1234, 7)
        check("a request is 20 bytes", len(req) == 20, len(req))
        check("it is type 13", req[0] == ICMP_TIMESTAMP_REQUEST)
        check("its checksum verifies", checksum16(req) == 0, checksum16(req))
        ident, seq = struct.unpack("!HH", req[4:8])
        check("the identifier is carried", ident == 0x1234)
        check("the sequence is carried", seq == 7)
        echo = build_echo_request(0x1234, 1)
        check("an echo request is type 8", echo[0] == ICMP_ECHO_REQUEST)
        check("its checksum verifies too", checksum16(echo) == 0)

        def wrap(icmp, src="192.0.2.1"):
            ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(icmp), 1, 0, 64, 1, 0)
            ip += socket.inet_aton(src) + socket.inet_aton("192.0.2.2")
            return ip + icmp

        body = struct.pack("!BBHHH", ICMP_TIMESTAMP_REPLY, 0, 0, 0x1234, 7)
        body += struct.pack("!III", 1000, 1500, 1500)
        body = body[:2] + struct.pack("!H", checksum16(body)) + body[4:]
        r = parse_icmp_reply(wrap(body))
        check("a reply parses", r and r["type"] == ICMP_TIMESTAMP_REPLY, r)
        check("the source is read", r["src"] == "192.0.2.1")
        check("the identifier is read", r["ident"] == 0x1234)
        check("all three timestamps are read",
              (r["originate_raw"], r["receive_raw"], r["transmit_raw"]) == (1000, 1500, 1500))
        check("the checksum is verified", r["checksum_ok"])
        bad = bytearray(body)
        bad[10] ^= 0xFF
        check("a corrupted reply fails its checksum",
              not parse_icmp_reply(wrap(bytes(bad)))["checksum_ok"])
        check("a non-ICMP packet is rejected", parse_icmp_reply(b"\x45" + b"\x00" * 40
                                                                ) is None
              or parse_icmp_reply(b"\x45" + b"\x00" * 40)["type"] == 0)
        check("a truncated packet is rejected", parse_icmp_reply(b"\x45\x00") is None)
        unreach = struct.pack("!BBHI", ICMP_DEST_UNREACH, 13, 0, 0) + wrap(body)[:28]
        u = parse_icmp_reply(wrap(unreach))
        check("an unreachable message is decoded",
              u and u["type"] == ICMP_DEST_UNREACH, u)
        check("and its code is explained",
              "administratively prohibited" in u["reason"], u.get("reason"))

        print("\n Reading a timestamp")
        t = interpret_timestamp(3_600_000)
        check("a value becomes a time of day", t["time_of_day"] == "01:00:00.000",
              t["time_of_day"])
        check("midnight reads as zero",
              interpret_timestamp(0)["time_of_day"] == "00:00:00.000")
        check("the last millisecond of the day reads correctly",
              interpret_timestamp(MS_PER_DAY - 1)["time_of_day"] == "23:59:59.999")
        check("a value beyond a day is out of range",
              not interpret_timestamp(MS_PER_DAY + 5)["in_range"])
        ns = interpret_timestamp(STANDARD_BIT | 3_600_000)
        check("the non-standard bit is detected", ns["non_standard_bit"])
        check("and the remaining bits are still read",
              ns["time_of_day"] == "01:00:00.000", ns["time_of_day"])
        check("our own clock is in range",
              0 <= ms_since_midnight_utc() < MS_PER_DAY)

        print("\n Skew, and the error it carries")
        now = time.time()
        ours = ms_since_midnight_utc(now)
        a1 = analyse_exchange(now, now + 0.010,
                              {"originate_raw": ours, "receive_raw": ours,
                               "transmit_raw": ours})
        check("a synchronised host reads as near-zero skew",
              abs(a1["skew_ms"]) < 20, a1["skew_ms"])
        check("the round trip is measured", 9 < a1["rtt_ms"] < 12, a1["rtt_ms"])
        check("the uncertainty is half the round trip",
              abs(a1["skew_uncertainty_ms"] - a1["rtt_ms"] / 2) < 0.01,
              (a1["skew_uncertainty_ms"], a1["rtt_ms"]))
        a2 = analyse_exchange(now, now + 0.010,
                              {"originate_raw": ours,
                               "receive_raw": (ours + 5000) % MS_PER_DAY,
                               "transmit_raw": (ours + 5000) % MS_PER_DAY})
        check("a host five seconds ahead reads as +5000 ms",
              4900 < a2["skew_ms"] < 5100, a2["skew_ms"])
        a3 = analyse_exchange(now, now + 0.010,
                              {"originate_raw": ours,
                               "receive_raw": (ours - 5000) % MS_PER_DAY,
                               "transmit_raw": (ours - 5000) % MS_PER_DAY})
        check("a host five seconds behind reads as -5000 ms",
              -5100 < a3["skew_ms"] < -4900, a3["skew_ms"])
        wrapped = analyse_exchange(now, now + 0.010,
                                   {"originate_raw": 10, "receive_raw": MS_PER_DAY - 100,
                                    "transmit_raw": MS_PER_DAY - 100})
        check("a reading either side of midnight does NOT report a 24-hour skew",
              abs(wrapped["skew_ms"]) < MS_PER_DAY / 2, wrapped["skew_ms"])
        proc = analyse_exchange(now, now + 0.010,
                                {"originate_raw": ours, "receive_raw": ours,
                                 "transmit_raw": ours + 25})
        check("the host's own processing time is computed",
              proc["processing_ms"] == 25, proc["processing_ms"])
        nonsense = analyse_exchange(now, now + 0.010,
                                    {"originate_raw": ours, "receive_raw": ours,
                                     "transmit_raw": (ours + 500_000) % MS_PER_DAY})
        check("a nonsensical processing time is discarded rather than reported",
              nonsense["processing_ms"] is None, nonsense["processing_ms"])

        print("\n Telling local time from skew")
        for hours, label in ((5.5, "UTC+5.5"), (-5, "UTC-5"), (1, "UTC+1"),
                             (5.75, "UTC+5.75")):
            g = _timezone_guess(hours * 3_600_000 + 40)
            check(f"a skew of {hours:g}h reads as {label}",
                  g and g["label"] == label, g)
        check("a small skew is not called a timezone",
              _timezone_guess(250) is None)
        check("a skew far from any zone is not called a timezone",
              _timezone_guess(3_600_000 + 200_000) is None,
              _timezone_guess(3_600_000 + 200_000))
        check("a skew a few seconds off a zone IS still called a timezone",
              _timezone_guess(5.5 * 3_600_000 + 9_000) is not None,
              "a host in a zone can also have a slightly wrong clock")
        check("but half a minute off is treated as skew, not a zone",
              _timezone_guess(5.5 * 3_600_000 + 30_000) is None,
              "otherwise ordinary drift invents a timezone")

        print("\n Several samples")
        samples = []
        for i, (rtt, skew) in enumerate([(50.0, 120.0), (8.0, 100.0), (200.0, 400.0)]):
            samples.append({"seq": i, "rtt_ms": rtt, "skew_ms": skew,
                            "skew_uncertainty_ms": rtt / 2, "processing_ms": 0,
                            "non_standard": False, "at_monotonic": float(i),
                            "timezone_offset_hours": None})
        s = summarise_samples(samples)
        check("the sample with the shortest round trip is used",
              s["skew_ms"] == 100.0, s["skew_ms"])
        check("not the mean, which one slow packet would drag",
              s["skew_ms"] != sum(x["skew_ms"] for x in samples) / 3)
        check("the round trip range is reported",
              (s["rtt_min"], s["rtt_max"]) == (8.0, 200.0))
        check("the spread of skews is reported", s["skew_spread_ms"] == 300.0)
        check("no usable samples is handled",
              summarise_samples([])["skew_ms"] is None)
        check("samples with no skew are counted but not used",
              summarise_samples([{"rtt_ms": 5.0}])["usable"] == 0)

        print("\n Choosing targets")
        for host, kind in (("127.0.0.1", "loopback"), ("192.168.1.1", "private"),
                           ("10.5.5.5", "private"), ("8.8.8.8", "public"),
                           ("192.0.2.9", "documentation")):
            c = classify_target(host)
            check(f"{host} is classified as {kind}", c["kind"] == kind, c["kind"])
        check("a public address is flagged as leaving the network",
              "PUBLIC" in classify_target("8.8.8.8")["note"])
        check("multicast is refused",
              classify_target("224.0.0.1").get("error"))
        check("IPv6 is refused with the reason",
              "IPv4 only" in (classify_target("::1").get("error") or ""))
        check("an unresolvable name is refused",
              classify_target("no-such-host.invalid").get("error"))
        t, err = expand_targets("10.0.0.0/30")
        check("a small range expands", t == ["10.0.0.1", "10.0.0.2"], t)
        t, err = expand_targets("1.1.1.1, 2.2.2.2")
        check("a list expands", t == ["1.1.1.1", "2.2.2.2"], t)
        t, err = expand_targets("10.0.0.0/16")
        check("a large range is refused rather than firing 65k probes",
              err and "more than the limit" in err, err)
        t, err = expand_targets("")
        check("no targets is refused", err)

        print("\n Correlation is conservative")
        def mk(host, skew, unc=5.0):
            return {"host": host, "summary": {"skew_ms": skew,
                                              "skew_uncertainty_ms": unc}}
        groups = correlate([mk("a", 100), mk("b", 110), mk("c", 5000)])
        check("hosts with close clocks are grouped",
              len(groups) == 1 and set(groups[0]["hosts"]) == {"a", "b"}, groups)
        check("a host with a different clock is not dragged in",
              "c" not in (groups[0]["hosts"] if groups else []))
        check("a single host never forms a group",
              not correlate([mk("solo", 100)]))
        check("hosts with no skew are ignored",
              not correlate([{"host": "x", "summary": {"skew_ms": None}}]))
        wide = correlate([mk("a", 100, 400), mk("b", 700, 400)])
        check("a noisy measurement widens the tolerance rather than splitting",
              len(wide) == 1, wide)

        print("\n Findings")
        L = local_settings()
        R = Result("probe")
        R.name = "10.0.0.5"
        R.data = {"host": "10.0.0.5", "target": {"kind": "private", "resolved": "10.0.0.5"},
                  "samples": [{"seq": 1, "rtt_ms": 12.0, "skew_ms": 19_800_150,
                               "skew_uncertainty_ms": 6.0, "processing_ms": 0,
                               "receive": {"time_of_day": "05:35:12.000", "raw": 1,
                                           "in_range": True, "non_standard_bit": False},
                               "originate": {"raw": 1, "value": 1,
                                             "non_standard_bit": False},
                               "transmit": {"raw": 2, "value": 2, "in_range": True,
                                            "non_standard_bit": False},
                               "timezone_offset_hours": _timezone_guess(19_800_150),
                               "non_standard": False, "checksum_ok": True,
                               "at_monotonic": 1.0}],
                  "state": "discloses", "transmitted": True, "sent": 1, "received": 1,
                  "echo_replied": None, "errors": []}
        R.data["summary"] = summarise_samples(R.data["samples"])
        f = analyse([R], L, [])
        check("a disclosing host is reported",
              any("answer ICMP timestamp requests" in x["title"] for x in f),
              [x["title"] for x in f])
        check("answering in local time is reported as a timezone",
              any("local time" in x["title"] and "UTC+5.5" in x["title"] for x in f),
              [x["title"] for x in f])
        check("and it says the inference is about representation, not location",
              any("not a location" in x.get("advice", "") for x in f))
        check("the fix says Linux has no sysctl for it",
              any("NO sysctl" in x.get("fix", "") for x in f))
        check("and that it must be done at the firewall",
              any("iptables" in x.get("fix", "") for x in f))
        check("every finding carries advice",
              all(x.get("advice") for x in f),
              [x["title"] for x in f if not x.get("advice")])

        Rs = Result("probe")
        Rs.name = "10.0.0.6"
        Rs.data = {"host": "10.0.0.6", "target": {"kind": "private"}, "samples": [],
                   "summary": summarise_samples([]), "state": "silent",
                   "transmitted": True, "sent": 5, "received": 0, "echo_replied": True,
                   "errors": []}
        f2 = analyse([Rs], L, [])
        check("a host that is up but silent is reported as the good outcome",
              any("up but do not answer" in x["title"] for x in f2),
              [x["title"] for x in f2])
        check("and described as the result you want",
              any("the result you want" in x.get("advice", "") for x in f2))
        Rs.data["echo_replied"] = False
        f3 = analyse([Rs], L, [])
        check("a host answering nothing at all is reported separately",
              any("answered nothing at all" in x["title"] for x in f3),
              [x["title"] for x in f3])
        check("and silence is still called ambiguous",
              any("cannot tell those apart" in x.get("advice", "") for x in f3))
        Rs.data["echo_replied"] = None
        f4 = analyse([Rs], L, [])
        check("silence with no echo attempted is reported honestly",
              any("did not answer" in x["title"] for x in f4), [x["title"] for x in f4])

        Ru = Result("probe")
        Ru.name = "10.0.0.7"
        Ru.data = {"host": "10.0.0.7", "target": {"kind": "private"}, "samples": [],
                   "summary": summarise_samples([]), "state": "unreachable",
                   "transmitted": True, "sent": 1, "received": 0, "echo_replied": None,
                   "errors": ["the network answered instead of the host: host unreachable"]}
        f5 = analyse([Ru], L, [])
        check("an unreachable host is reported as the network answering",
              any("the network answered instead" in x["title"] for x in f5),
              [x["title"] for x in f5])
        check("and says nothing is known about whether it would answer",
              any("nothing is known" in x.get("advice", "") for x in f5))

        big = Result("probe")
        big.name = "10.0.0.8"
        big.data = dict(R.data)
        big.data = json.loads(json.dumps(R.data))
        big.data["host"] = "10.0.0.8"
        big.data["samples"][0]["skew_ms"] = 400_000
        big.data["samples"][0]["timezone_offset_hours"] = None
        big.data["summary"] = summarise_samples(big.data["samples"])
        f6 = analyse([big], L, [])
        check("a clock minutes out is reported at medium",
              any(x["severity"] == "medium" and "clock is" in x["title"] for x in f6),
              [(x["severity"], x["title"]) for x in f6 if "clock" in x["title"]])
        check("and Kerberos and TLS are named as what breaks",
              any("Kerberos" in x["description"] for x in f6))
        groups_f = analyse([R], L, [{"skew_ms": 100.0, "tolerance_ms": 30.0,
                                     "hosts": ["a", "b"], "count": 2}])
        check("a clock group is reported",
              any("share a clock" in x["title"] for x in groups_f))
        check("and carries the warning that NTP explains it",
              any("NTP explains it" in x.get("advice", "") for x in groups_f))
        f7 = analyse([], L, [])
        check("probing nothing is reported as nothing checked",
              any("Nothing was probed" in x["title"] for x in f7))
        check("and says that is not the same as nothing disclosed",
              any("not the same as nothing being disclosed" in x.get("advice", "")
                  for x in f7))

        print("\n Probing loopback for real")
        if not is_root():
            skip("a live probe against 127.0.0.1", "not root - sending ICMP needs CAP_NET_RAW")
        else:
            live = probe_host("127.0.0.1", count=3, timeout=1.5, interval=0.1)
            if live.status == "unavailable":
                skip("a live probe against 127.0.0.1", live.detail[:60])
            elif live.data["state"] != "discloses":
                skip("a live probe against 127.0.0.1",
                     f"this kernel answered nothing (state={live.data['state']}) - which is "
                     f"itself a valid configuration")
            else:
                d = live.data
                check("the probe transmitted", d["transmitted"] and d["sent"] >= 1)
                check("at least one reply came back", d["received"] >= 1, d["received"])
                check("the state is 'discloses'", d["state"] == "discloses")
                check("a skew was computed",
                      d["summary"]["skew_ms"] is not None, d["summary"])
                check("and it is small, since this IS our own clock",
                      abs(d["summary"]["skew_ms"]) < 1000, d["summary"]["skew_ms"])
                check("the round trip is plausible for loopback",
                      0 <= d["summary"]["best_rtt_ms"] < 100,
                      d["summary"]["best_rtt_ms"])
                check("the host's clock reads as a time of day",
                      d["samples"][0]["receive"]["time_of_day"] is not None)
                check("every reply's checksum verified",
                      all(x["checksum_ok"] for x in d["samples"]))

        print("\n Persistence")
        res = run_check(["127.0.0.1"], count=2, interval=0.05, timeout=1.0)
        check("a check completes", res["id"] > 0)
        sm = scan_summary(res["id"])
        check("it is stored", sm and sm["id"] == res["id"])
        check("packets sent are recorded", sm["packets_sent"] >= 1, sm["packets_sent"])
        check("observations are stored per host",
              q1("SELECT COUNT(*) c FROM observations WHERE scan_id=?",
                 (res["id"],))["c"] >= 1)
        check("findings are stored",
              q1("SELECT COUNT(*) c FROM findings WHERE scan_id=?",
                 (res["id"],))["c"] == len(res["findings"]))
        run_check(["127.0.0.1"], count=1, interval=0.05, timeout=1.0)
        check("probing a host twice increments rather than duplicating",
              q1("SELECT times_seen t FROM hosts WHERE host='127.0.0.1'", ())["t"] >= 2)
        ok, key = approve_host("127.0.0.1", "this machine")
        check("a host can be approved", ok, key)
        check("approval is recorded", host_map()["127.0.0.1"]["approved"])
        check("approval can be revoked",
              revoke_host("127.0.0.1") >= 1
              and not host_map()["127.0.0.1"]["approved"])
        ok, why = approve_host("203.0.113.200")
        check("approving something never probed is refused with a reason",
              not ok and "has not been probed" in why, why)

        print("\n Charts")
        data = [R.data, Rs.data]
        cl = svg_clocks(data)
        check("the clock chart plots a point per disclosing host",
              cl.count("<circle") >= 1)
        check("and draws the uncertainty band",
              "opacity=\"0.25\"" in cl, "the error must be visible, not hidden")
        check("the clock chart with nothing says so",
              "no host disclosed a clock" in svg_clocks([]))
        check("the states chart renders", "<svg" in svg_states(data))
        check("the samples chart needs two samples and says so",
              "needs at least two" in svg_samples({"samples": [{}]}))
        check("pie renders slices",
              svg_pie([("a", 2, "#fff"), ("b", 1, "#000")]).count("<path") == 2)
        check("charts guard against empty input",
              all("nothing to show" in x or "no host disclosed" in x
                  or "nothing probed" in x or "needs at least" in x
                  for x in (svg_pie([]), svg_bar([]), svg_clocks([]),
                            svg_states([]), svg_samples({}))))

        print("\n Exports")
        j = json.loads(export_json(res["id"]))
        check("JSON export carries the disclaimer", "PROBES" in j["disclaimer"].upper())
        check("JSON export says it transmits", "transmits" in j["it_probes"])
        check("JSON export says silence is ambiguous",
              "cannot tell those apart" in j["silence_is_ambiguous"])
        check("JSON export says skew is a hint",
              "not an identity" in j["skew_is_a_hint"])
        check("JSON export says it is not a vulnerability",
              "not a vulnerability" in j["not_a_vulnerability"])
        check("JSON export lists the limitations", len(j["limitations"]) >= 9)
        check("JSON export names the half-round-trip error",
              any("half the round trip" in x for x in j["limitations"]))
        check("JSON export says there is no sysctl",
              any("no sysctl" in x for x in j["limitations"]))
        c_ = export_csv(res["id"])
        check("CSV export has sections", c_.count("##") >= 3)
        check("CSV says the tool transmits",
              any("transmits" in l.lower() for l in c_.splitlines()[:6]))
        h = export_html(res["id"])
        check("HTML export is a complete document",
              h.startswith("<!doctype html") and h.rstrip().endswith("</html>"))
        check("HTML export contains charts and the author", "<svg" in h and AUTHOR in h)

        print("\n Web application")
        if not HAVE_FLASK:
            check("Flask installed", False, "pip install flask")
        else:
            app = build_app()
            app.config["TESTING"] = True
            cl_ = app.test_client()
            for path, must in (("/", "Overview"), ("/hosts", "Hosts"),
                               ("/scans", "Checks"), ("/learn", "gives away"),
                               ("/logs", "Logs")):
                r_ = cl_.get(path)
                body = r_.get_data(as_text=True)
                check(f"page {path} renders",
                      r_.status_code == 200 and must.lower() in body.lower(),
                      r_.status_code)
            check("every page warns that the tool transmits",
                  "This tool transmits" in cl_.get("/").get_data(as_text=True))
            check("the probe button asks for confirmation first",
                  "confirm(" in cl_.get("/").get_data(as_text=True))
            learn = cl_.get("/learn").get_data(as_text=True)
            check("the learn page explains the half-round-trip error",
                  "half the round trip" in learn)
            check("the learn page says silence is ambiguous",
                  "cannot tell those apart" in learn)
            check("the learn page gives the iptables commands", "iptables" in learn)
            r_ = cl_.post("/check", data={"targets": "127.0.0.1", "count": "1"})
            check("a probe runs from the web", r_.status_code == 302)
            r_ = cl_.post("/check", data={"targets": "10.0.0.0/8"})
            check("an over-large range is refused from the web",
                  r_.status_code == 302 and "error" in r_.headers["Location"])
            r_ = cl_.post("/approve", data={"host": "127.0.0.1"})
            check("approving from the web works",
                  r_.status_code == 302 and host_map()["127.0.0.1"]["approved"])
            r_ = cl_.post("/revoke", data={"host": "127.0.0.1"})
            check("revoking from the web works",
                  r_.status_code == 302 and not host_map()["127.0.0.1"]["approved"])
            for fmt, ctype in (("json", "application/json"), ("csv", "text/csv"),
                               ("html", "text/html")):
                r_ = cl_.get(f"/export/{fmt}?scan={res['id']}")
                check(f"export /{fmt} downloads",
                      r_.status_code == 200 and ctype in r_.headers["Content-Type"]
                      and "attachment" in r_.headers.get("Content-Disposition", ""))
            check("bad export format is rejected",
                  cl_.get("/export/exe").status_code == 400)
            check("unknown route returns a helpful 404",
                  cl_.get("/nope").status_code == 404)
            api = cl_.get("/api/summary").get_json()
            check("the api declares that it transmits",
                  api["this_tool_transmits"] is True)
            check("the api declares silence is ambiguous",
                  api["silence_is_ambiguous"] is True)
            check("the api declares it changes nothing locally",
                  api["changes_nothing_locally"] is True)

        print("\n It changes nothing on this machine")
        mod = sys.modules[__name__]
        import inspect
        changers = [n for n in dir(mod)
                    if n.startswith(("set_sysctl", "write_", "apply_", "disable_",
                                     "block_"))
                    and n != "set_db_path"]
        check("no function exists to change a local setting", not changers, changers)
        src_local = inspect.getsource(local_settings)
        check("reading the local settings only reads",
              "open(" in src_local and "'w'" not in src_local and '"w"' not in src_local)
        check("only the prober transmits",
              "sendto" in inspect.getsource(probe_host))
        for fn in (analyse, summarise_samples, correlate, interpret_timestamp,
                   analyse_exchange, expand_targets, classify_target):
            check(f"{fn.__name__} sends nothing",
                  "sendto" not in inspect.getsource(fn))
        probe_file = os.path.join(tmp, "untouched")
        with open(probe_file, "w") as fh:
            fh.write("unchanged")
        run_check(["127.0.0.1"], count=1, interval=0.05, timeout=1.0)
        check("a check does not write to unrelated files",
              open(probe_file).read() == "unchanged")

        print("\n Retention")
        cmd_purge(argparse.Namespace(all=False, keep=1, hosts=False))
        check("purge keeps exactly the newest check",
              q1("SELECT COUNT(*) c FROM scans", ())["c"] == 1)
        check("purge removes orphaned observations and findings",
              all(q1(f"SELECT COUNT(*) c FROM {t} WHERE scan_id NOT IN "
                     f"(SELECT id FROM scans)", ())["c"] == 0
                  for t in ("observations", "findings")))
        cmd_purge(argparse.Namespace(all=True, keep=1, hosts=False))
        check("purge --all clears the checks",
              q1("SELECT COUNT(*) c FROM scans", ())["c"] == 0)
        check("the host list survives by default",
              q1("SELECT COUNT(*) c FROM hosts", ())["c"] > 0)
        cmd_purge(argparse.Namespace(all=True, keep=1, hosts=True))
        check("purge --all --hosts clears it too",
              q1("SELECT COUNT(*) c FROM hosts", ())["c"] == 0)
    finally:
        set_db_path(original)
        shutil.rmtree(tmp, ignore_errors=True)

    line("=")
    print(f"  {len(passed)} passed, {len(failed)} failed"
          + (f", {len(skipped)} skipped" if skipped else ""))
    if failed:
        print("  Failed: " + ", ".join(failed))
    if skipped:
        print("  Skipped: " + ", ".join(skipped))
    if not failed:
        print("  All checks passed. Nothing left this machine except probes to its own\n"
              "  loopback address, and the temporary database has been removed.")
    line("=")
    return 0 if not failed else 1


# =============================================================================
# SECTION 11 - Entry point
# =============================================================================

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=os.path.basename(__file__),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=f"{APP_NAME} v{VERSION} - ICMP timestamp response checker, "
                    f"by {AUTHOR}",
        epilog=textwrap.dedent(f"""\
            examples
              %(prog)s learn                     what a reply gives away
              %(prog)s check 127.0.0.1
              %(prog)s check 10.0.0.0/29 --yes
              %(prog)s check host.example --count 8
              %(prog)s decode 19800150           read a raw value, sends nothing
              %(prog)s watch 10.0.0.5 --interval-s 300
              %(prog)s check 10.0.0.5 --fail-on-disclosure
              %(prog)s serve                     http://127.0.0.1:5000

            THIS TOOL TRANSMITS. Every check sends ICMP timestamp requests to the
            addresses you name, and they may log it. It always asks first unless
            you pass --yes.

            {DISCLAIMER_LONG}
            """))
    p.add_argument("--db", default=DEFAULT_DB,
                   help=f"SQLite database file (default: {DEFAULT_DB})")
    p.add_argument("--version", action="version", version=f"{APP_NAME} {VERSION}")
    sub = p.add_subparsers(dest="cmd")

    def probe_args(s):
        s.add_argument("targets", help="an address, a comma-separated list, or a CIDR range")
        s.add_argument("--count", type=int, default=4, help="samples per host")
        s.add_argument("--timeout", type=float, default=2.0)
        s.add_argument("--interval", type=float, default=0.3,
                       help="seconds between samples")
        s.add_argument("--max-targets", type=int, default=256,
                       help="refuse to probe more than this many addresses")
        s.add_argument("--no-echo", action="store_true",
                       help="do not send an echo request when a host stays silent")
        s.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
        s.add_argument("--quiet", action="store_true", help="hide informational findings")
        s.add_argument("--show", type=int, help="limit how many findings are printed")
        s.add_argument("--no-fix", action="store_true",
                       help="do not print the suggested commands")
        s.add_argument("--fail-on-disclosure", action="store_true",
                       help="exit non-zero if any host discloses its clock")
        s.add_argument("--fail-on-critical", action="store_true")
        s.add_argument("--fail-over", type=float,
                       help="exit non-zero if the score exceeds this")
        s.add_argument("--note")
        return s

    s = probe_args(sub.add_parser("check", help="probe hosts and report what they disclose"))
    s.set_defaults(func=cmd_check)

    s = probe_args(sub.add_parser("watch", help="probe repeatedly and report changes"))
    s.add_argument("--interval-s", type=float, default=300.0,
                   help="seconds between rounds")
    s.add_argument("--count-rounds", type=int)
    s.add_argument("--skew-threshold", type=float, default=1000.0,
                   help="report a clock move larger than this many ms")
    s.set_defaults(func=cmd_watch)

    s = sub.add_parser("decode", help="interpret a raw timestamp value; sends nothing")
    s.add_argument("value", help="a decimal or 0x-prefixed 32-bit value")
    s.set_defaults(func=cmd_decode)

    s = sub.add_parser("hosts", help="every host probed")
    s.add_argument("--limit", type=int, default=60)
    s.set_defaults(func=cmd_hosts)

    s = sub.add_parser("approve", help="record that you know a host answers")
    s.add_argument("host")
    s.add_argument("--label")
    s.add_argument("--note")
    s.set_defaults(func=cmd_approve)

    s = sub.add_parser("revoke", help="undo an approval")
    s.add_argument("host")
    s.set_defaults(func=cmd_revoke)

    s = sub.add_parser("learn", help="what a timestamp reply gives away")
    s.set_defaults(func=cmd_learn)

    s = sub.add_parser("scans", help="previous checks")
    s.add_argument("--limit", type=int, default=25)
    s.set_defaults(func=cmd_scans)

    s = sub.add_parser("serve", help="start the web app")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=5000)
    s.add_argument("--debug", action="store_true")
    s.set_defaults(func=cmd_serve)

    s = sub.add_parser("export", help="write a report to a file")
    s.add_argument("--scan", type=int)
    s.add_argument("--format", choices=["json", "csv", "html"], default="html")
    s.add_argument("--out")
    s.set_defaults(func=cmd_export)

    s = sub.add_parser("logs", help="local event log")
    s.add_argument("--level", choices=["INFO", "WARN", "ERROR", "info", "warn", "error"])
    s.add_argument("--limit", type=int, default=50)
    s.set_defaults(func=cmd_logs)

    s = sub.add_parser("purge", help="delete stored checks")
    s.add_argument("--keep", type=int, default=50)
    s.add_argument("--all", action="store_true")
    s.add_argument("--hosts", action="store_true",
                   help="with --all, also delete the host list and approvals")
    s.set_defaults(func=cmd_purge)

    s = sub.add_parser("selftest", help="verify every component (temporary database)")
    s.set_defaults(func=cmd_selftest)

    s = sub.add_parser("version", help="versions, capabilities and the disclaimer")
    s.set_defaults(func=cmd_version)
    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    set_db_path(args.db)
    if not getattr(args, "cmd", None):
        parser.print_help()
        return 0
    if args.cmd != "selftest":
        init_db()
    try:
        rc = args.func(args)
        return rc if isinstance(rc, int) else 0
    except BrokenPipeError:
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except Exception:
            pass
        return 0
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130
    except sqlite3.OperationalError as e:
        print(f"Database error: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
