import base64
import csv
import gzip
import hashlib
import ipaddress
import json
import tarfile
from datetime import UTC, datetime
from pathlib import Path

import pytest
from PIL import Image

from generator import build, check, firewall, kev, nsm, og, readme, spotlight
from generator.common import CVE, Snapshot, SnapshotError
from generator.netlist import CANARY, Allowlist
from generator.tables import ATTACKER_COLS, JA4_COLS

from .conftest import ALLOWLIST, SNAPSHOT

ANONYMIZERS = {"198.51.100.24", "203.0.113.31", "2001:db8:3:32::/64"}


def tree(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def text_lines(out: Path, rel: str) -> list[str]:
    return (out / rel).read_text().splitlines()


def test_deterministic(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    build.build(SNAPSHOT, a, allowlist=ALLOWLIST)
    build.build(SNAPSHOT, b, allowlist=ALLOWLIST)
    assert tree(a) == tree(b)


def test_plain_lists(out):
    for rel in check.IP_LISTS:
        data = (out / rel).read_bytes()
        assert data == b"" or (data.endswith(b"\n") and b"\r" not in data and b"#" not in data)
    v4 = text_lines(out, "latest/ipv4-7d.txt")
    assert all(ipaddress.ip_address(ip).version == 4 for ip in v4)
    assert v4 == sorted(v4, key=lambda ip: int(ipaddress.ip_address(ip)))
    assert all(ipaddress.ip_network(n).prefixlen == 64 for n in text_lines(out, "latest/ipv6-7d.txt"))
    assert set(text_lines(out, "latest/ipv4-1d.txt")) <= set(v4) <= set(text_lines(out, "latest/ipv4-30d.txt"))
    assert text_lines(out, "latest/ipv4-7d-cidr32.txt") == [f"{ip}/32" for ip in v4]
    top = text_lines(out, "latest/ipv4-top10k.txt")
    assert top and text_lines(out, "latest/ipv4-top10k-cidr32.txt") == [f"{ip}/32" for ip in top]
    assert text_lines(out, "latest/passwords-top100.txt")[0] == "123456"


def test_control_characters_dropped(out):
    assert "bad\tagent" not in (out / "latest/user-agents-7d.txt").read_text()


def test_hunting_lists_drop_generic_values(out):
    uas = set(text_lines(out, "latest/user-agents-7d.txt"))
    assert {"friendly-scanner", "gobuster/3.8.2", "Mozilla/5.0 zgrab/0.x"} <= uas
    assert not any(ua.startswith(("curl/", "python-requests/")) or ua == "Mozilla/5.0" or "+http" in ua for ua in uas)
    paths = set(text_lines(out, "latest/paths-7d.txt"))
    assert {"/.env", "/.git/config", "/@vite/env", "/HNAP1/"} <= paths
    assert paths.isdisjoint({"/login", "/api/graphql", "/user@example.php", "/autodiscover/autodiscover.json"})
    assert not any("/s/" in p for p in paths)
    dataset = {base64.b64decode(v).decode() for v in text_lines(out, "latest/suricata/datasets/paths.lst")}
    assert dataset == {"/cgi-bin/.%2e/.%2e/.%2e/bin/sh", "/HNAP1/"}


def test_top_lists_rank_by_confidence(snapshot_raw):
    s = Snapshot(snapshot_raw)
    top = {r["ip"] for r in s.ranked_v4(5)}
    v4 = [r for r in snapshot_raw["ips"] if ":" not in r["ip"] and "/" not in r["ip"] and r["window"] != "30d"]
    best = sorted(v4, key=lambda r: (-r["confidence"], ipaddress.ip_address(r["ip"])))[:5]
    assert top == {r["ip"] for r in best}


def test_csv_files_parse_and_are_injection_safe(out):
    for rel in (
        "latest/attackers-7d.csv",
        "latest/cves-7d.csv",
        "latest/fingerprints.csv",
        "latest/hassh.csv",
        "latest/crowdsec/mirage-7d.csv",
        "latest/defender/defender-top500.csv",
        "latest/attackers-ipv4-7d.csv",
    ):
        with (out / rel).open(newline="") as fh:
            rows = list(csv.reader(fh))
        width = len(rows[0])
        assert all(len(r) == width for r in rows), rel
        assert not any(c.startswith(("=", "+", "-", "@", "\t", "\r")) for r in rows[1:] for c in r), rel
    with (out / "latest/attackers-7d.csv").open(newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert tuple(rows[0]) == ATTACKER_COLS
    assert any(r["as_org"] == '\'=HYPERLINK("http://x")' for r in rows)
    assert any(r["as_org"] == "'-Test Transit" for r in rows)


def test_records_match_schema(out):
    raw = (out / "latest/records-7d.ndjson.gz").read_bytes()
    assert raw[4:8] == b"\0\0\0\0"
    recs = [json.loads(line) for line in gzip.decompress(raw).splitlines()]
    assert {r["type"] for r in recs} == {"ipv4", "ipv6", "url", "domain", "sha256"}
    assert check.check_schema(out) == []


def test_zeek_intel(out):
    lines = text_lines(out, "latest/zeek/mirage.intel")
    assert lines[0] == "#fields\tindicator\tindicator_type\tmeta.source\tmeta.desc\tmeta.url"
    rows = [line.split("\t") for line in lines[1:]]
    assert all(len(r) == 5 for r in rows)
    assert all("://" not in r[0] for r in rows if r[1] == "Intel::URL")
    assert {r[1] for r in rows} >= {"Intel::ADDR", "Intel::SUBNET", "Intel::URL", "Intel::DOMAIN"}


def test_suricata(out):
    for line in text_lines(out, "latest/suricata/mirage-iprep.list"):
        ip, cat, score = line.split(",")
        ipaddress.ip_network(ip)
        assert cat == "1" and 1 <= int(score) <= 127
    uas = text_lines(out, "latest/suricata/datasets/uas.lst")
    assert base64.b64decode(uas[0]).decode() == "=cmd|' /C calc'!A0"
    rules = (out / "latest/suricata/mirage.rules").read_text()
    assert "iprep:src,MirageAttacker,>,0;" in rules and "sid:1900001; rev:2;" in rules


def test_suricata_update_bundle(out):
    with tarfile.open(out / nsm.BUNDLE) as tar:
        members = {m.name: tar.extractfile(m).read() for m in tar.getmembers()}
        assert all(m.mtime == 0 and m.uid == 0 for m in tar.getmembers())
    assert members["rules/datasets/ips.lst"] == (out / "latest/suricata/datasets/ips.lst").read_bytes()
    rules = members["rules/mirage.rules"].decode()
    assert "iprep" not in rules and "sid:3510001; rev:1;" in rules
    assert ("sid:3510004;" in rules) == bool(members["rules/datasets/sha256.lst"].strip())


def test_mikrotik_skips_empty_family():
    assert firewall.mikrotik(["198.51.100.2"], []).decode().splitlines()[0] == "/ip firewall address-list"
    assert b"/ipv6" not in firewall.mikrotik(["198.51.100.2"], [])
    assert firewall.mikrotik([], []) == b""


def test_opencti_csv_needs_asn(out):
    with (out / "latest/attackers-ipv4-7d.csv").open(newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert rows and all(r["asn"] for r in rows) and "203.0.113.33" not in {r["ip"] for r in rows}
    with (out / "latest/attackers-7d.csv").open(newline="") as fh:
        assert "203.0.113.33" in {r["ip"] for r in csv.DictReader(fh)}


def test_kev_catalog():
    assert {"CVE-2018-20062", "CVE-2021-21972", "CVE-2021-22005", "CVE-2022-40684", "CVE-2025-0108"} <= kev.catalog()
    lines = [x for x in kev.KEV_FILE.read_text().splitlines() if not x.startswith("#")]
    assert lines == sorted(set(lines)) and all(CVE.fullmatch(x) for x in lines)


def test_firewall_formats(out):
    nft = (out / "latest/nft/mirage.nft").read_text()
    assert nft.index("flush set inet mirage_feed bad4") < nft.index("add element inet mirage_feed bad4")
    rsc = text_lines(out, "latest/mikrotik/mirage-7d.rsc")
    assert rsc[0] == "/ip firewall address-list" and "/ipv6 firewall address-list" in rsc
    assert "on-error={ set [find list=mirage-feed address=198.51.100.2] timeout=7d }" in rsc[1]
    assert "add rule inet mirage_feed forward ip saddr @bad4 drop" in nft
    ipset = text_lines(out, "latest/ipset/mirage.ipset")
    assert "swap mirage4-tmp mirage4" in ipset and "destroy mirage6-tmp" in ipset


def test_defender_rows(out, snapshot_raw):
    tags = {r["ip"]: set(r["tags"]) for r in snapshot_raw["ips"]}
    with (out / "latest/defender/defender-top500.csv").open(newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert rows
    assert all(tags[r["IndicatorValue"]].isdisjoint({"vpn-exit", "tor-exit"}) for r in rows)
    assert all(tags[r["IndicatorValue"]] - {"web-scan"} for r in rows)
    assert {r["Severity"] for r in rows} >= {"High", "Low"}
    assert all(r["GenerateAlert"] == str(r["Severity"] != "Low") for r in rows)


def test_anonymizers_routed(out):
    assert set(text_lines(out, "latest/anonymizers-7d.txt")) == ANONYMIZERS
    blocked = set().union(*check._blocklists(out).values())
    assert blocked and not blocked & ANONYMIZERS
    assert check.check_anonymizers(out) == []
    for rel in check.BASE64_FILES:
        assert ANONYMIZERS.isdisjoint(base64.b64decode(v).decode() for v in text_lines(out, rel))
    with (out / "latest/attackers-7d.csv").open(newline="") as fh:
        rows = {r["ip"]: r for r in csv.DictReader(fh)}
    assert "vpn-exit" in rows["198.51.100.24"]["tags"] and "tor-exit" in rows["2001:db8:3:32::/64"]["tags"]
    recs = [
        json.loads(line) for line in gzip.decompress((out / "latest/records-7d.ndjson.gz").read_bytes()).splitlines()
    ]
    assert {r["value"] for r in recs} >= ANONYMIZERS
    indicators = {
        o["pattern"]: o
        for o in json.loads((out / "latest/stix/mirage.json").read_text())["objects"]
        if o["type"] == "indicator"
    }
    anon = indicators["[ipv4-addr:value = '198.51.100.24']"]
    assert anon["indicator_types"] == ["anonymization"] and "vpn-exit" in anon["labels"]
    assert indicators["[ipv4-addr:value = '198.51.100.9']"]["indicator_types"] == ["malicious-activity"]
    attrs = {
        a["value"]: a
        for p in (out / "misp").glob("*-*.json")
        for a in json.loads(p.read_text())["Event"]["Attribute"]
        if a["type"] == "ip-src"
    }
    assert {v for v, a in attrs.items() if not a["to_ids"]} == ANONYMIZERS
    assert "vpn-exit" in attrs["198.51.100.24"]["comment"]
    assert json.loads((out / "stats.json").read_text())["published"]["anonymizers"] == len(ANONYMIZERS)


def test_cves_cover_every_ip_record(out):
    with (out / "latest/cves-7d.csv").open(newline="") as fh:
        cves = {r["cve"]: r for r in csv.DictReader(fh)}
    with (out / "latest/attackers-7d.csv").open(newline="") as fh:
        cited = {c for r in csv.DictReader(fh) for c in r["cves"].split(";") if c}
    assert cited <= set(cves)
    assert cves["CVE-2022-1388"]["kev"] == "true" and cves["CVE-2022-1388"]["name"] == ""
    assert cves["CVE-2019-0708"]["kev"] == "true" and cves["CVE-2019-0708"]["sources"] == "1"
    assert cves["CVE-2099-0001"]["kev"] == "false"
    assert cves["CVE-2021-41773"]["name"] == "Apache HTTP Server path traversal"
    assert json.loads((out / "stats.json").read_text())["published"]["cves"] == len(cves)


def test_fingerprint_stats_match_rows(out):
    rows = len(text_lines(out, "latest/fingerprints.csv")) + len(text_lines(out, "latest/hassh.csv")) - 2
    assert json.loads((out / "stats.json").read_text())["published"]["fingerprints"] == rows == 3


def test_fingerprints_are_ja4_and_hassh_only(out, snapshot_raw):
    with (out / "latest/fingerprints.csv").open(newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert tuple(rows[0]) == JA4_COLS
    assert [r["ja4"] for r in rows] == ["t13d1516h2_8daaf6152771_02713d6af862"]
    dropped = [f["value"] for f in snapshot_raw["fingerprints"] if f["type"] not in ("ja4", "hassh")]
    assert dropped
    for data in tree(out).values():
        assert not any(v.encode() in data for v in dropped)
    notes = spotlight.notes(Snapshot(snapshot_raw))
    assert "| ja4 |" in notes and "| ja4h |" not in notes and "| ja4t |" not in notes


def test_spotlight_escapes_markdown(snapshot_raw):
    snapshot_raw["cves"][0]["name"] = "[x](http://e) @team <b>"
    snapshot_raw["cves"][0]["first_seen"] = "2026-10-22T00:00:00Z"
    text = spotlight.notes(Snapshot(snapshot_raw))
    assert "\\[x\\]\\(http://e\\) @\u200dteam \\<b\\>" in text
    assert "](" not in text and "hxxp" in text


def test_stix_bundle(out):
    bundle = json.loads((out / "latest/stix/mirage.json").read_text())
    ids = [o["id"] for o in bundle["objects"]]
    assert len(ids) == len(set(ids))
    assert [o["type"] for o in bundle["objects"][:2]] == ["marking-definition", "identity"]
    position = {i: n for n, i in enumerate(ids)}
    for n, o in enumerate(bundle["objects"]):
        refs = [o[k] for k in ("created_by_ref", "source_ref", "target_ref") if k in o] + o.get(
            "object_marking_refs", []
        )
        assert all(position[r] < n for r in refs), o["id"]
    patterns = [o["pattern"] for o in bundle["objects"] if o["type"] == "indicator"]
    assert "[url:value = 'http://payload.example/bins/x86?arch=\\'mips\\'']" in patterns
    assert "[url:value = 'http://203.0.113.200/a\\\\b.sh']" in patterns
    assert check.check_stix(out) == []


def test_misp_feed(out):
    manifest = json.loads((out / "misp/manifest.json").read_text())
    hashes = [line.split(",") for line in text_lines(out, "misp/hashes.csv")]
    expected = []
    for event_uuid in manifest:
        event = json.loads((out / f"misp/{event_uuid}.json").read_text())["Event"]
        assert event["uuid"] == event_uuid and event["Tag"][0]["name"] == "tlp:clear"
        for attr in event["Attribute"]:
            ids = attr["type"] in ("ip-src", "url", "domain", "sha256") and attr["value"] not in ANONYMIZERS
            assert attr["to_ids"] == ids
            expected.append([hashlib.md5(attr["value"].encode()).hexdigest(), event_uuid])
    assert sorted(hashes) == sorted(expected)


def test_misp_same_day_rebuild_withdraws_a_removed_address(tmp_path, snapshot_raw):
    def misp_event(name, prev, **changes):
        path = tmp_path / "snap.json"
        path.write_text(json.dumps({**snapshot_raw, **changes}))
        build.build(path, tmp_path / name, prev, ALLOWLIST)
        (file,) = (p for p in (tmp_path / name / "misp").glob("*-*.json"))
        return json.loads(file.read_text())["Event"]

    before = misp_event("a", None)
    ips = [r for r in snapshot_raw["ips"] if r["ip"] != "203.0.113.2"]
    after = misp_event("b", tmp_path / "a", ips=ips)
    uuid = next(a["uuid"] for a in before["Attribute"] if a["value"] == "203.0.113.2")
    assert [(a["uuid"], a["deleted"], a["to_ids"]) for a in after["Attribute"] if a["value"] == "203.0.113.2"] == [
        (uuid, True, False)
    ]
    assert not any(a.get("deleted") for a in misp_event("c", tmp_path / "b")["Attribute"])


def test_misp_keeps_week_and_prunes_ips(tmp_path, snapshot_raw):
    prev = None
    for day in range(1, 12):
        snap = {**snapshot_raw, "day": f"2026-10-{day:02d}", "generated": f"2026-10-{day + 1:02d}T03:05:00Z"}
        if day == 11:
            snap["ips"] = [r for r in snapshot_raw["ips"] if r["ip"] != "203.0.113.2"]
        path = tmp_path / "snap.json"
        path.write_text(json.dumps(snap))
        out = tmp_path / f"out{day}"
        build.build(path, out, prev, ALLOWLIST)
        prev = out
    manifest = json.loads((prev / "misp/manifest.json").read_text())
    assert sorted(m["date"] for m in manifest.values()) == [f"2026-10-{d:02d}" for d in range(4, 12)]
    stamp = str(int(datetime(2026, 10, 12, 3, 5, tzinfo=UTC).timestamp()))
    for event_uuid, meta in manifest.items():
        ev = json.loads((prev / f"misp/{event_uuid}.json").read_text())["Event"]
        gone = [a for a in ev["Attribute"] if a["value"] == "203.0.113.2"]
        if meta["date"] == "2026-10-11":
            assert gone == []
            continue
        assert [(a["deleted"], a["to_ids"], a["timestamp"]) for a in gone] == [(True, False, stamp)]
        assert ev["timestamp"] == meta["timestamp"] == stamp
        others = [a for a in ev["Attribute"] if a["value"] != "203.0.113.2"]
        assert all(a["timestamp"] != stamp for a in others)
    assert "203.0.113.2" not in {a["value"] for attrs in check._misp_ips(prev).values() for a in attrs}
    assert hashlib.md5(b"203.0.113.2").hexdigest() not in (prev / "misp/hashes.csv").read_text()
    assert check.check_ips(prev, Allowlist(ALLOWLIST), Allowlist(CANARY)) == []


def test_snapshot_loader_filters(snapshot_raw):
    s = Snapshot(snapshot_raw)
    assert [r["confidence"] for r in s.lists["ips"] if r["ip"] == "203.0.113.5"] != [1]
    assert len({r["ip"] for r in s.lists["ips"]}) == len(s.lists["ips"])
    assert "github.com" not in {d["domain"] for d in s.lists["domains"]}
    assert {"/", "/robots.txt", "/a"}.isdisjoint(p["value"] for p in s.lists["paths"])
    assert not any("Chrome/129" in u["value"] for u in s.lists["user_agents"])


@pytest.mark.parametrize(
    "change",
    [
        {"day": "2026-10-23\nBASH_ENV=/tmp/x"},
        {"day": "2026-10-20"},
        {"day": "2026-13-01"},
        {"generated": "2026-10-24 03:05"},
        {"ips": []},
        {"scanners": None},
    ],
)
def test_snapshot_rejects(snapshot_raw, change):
    with pytest.raises(SnapshotError):
        Snapshot({**snapshot_raw, **change})


@pytest.mark.parametrize(
    "field, value",
    [
        ("ip", 3405803781),
        ("ip", "198.51.100.0/24"),
        ("sensors", 2),
        ("networks", 1),
        ("confidence", 101),
        ("window", "90d"),
        ("first_seen", "2026-10-14T23:05:00Z"),
    ],
)
def test_bad_ip_record_is_dropped(snapshot_raw, field, value):
    bad = snapshot_raw["ips"][0]["ip"]
    snapshot_raw["ips"][0][field] = value
    s = Snapshot(snapshot_raw)
    assert s.dropped["ips"] == 1 and bad not in {r["ip"] for r in s.lists["ips"]}


def test_many_bad_ip_records_fail_the_build(snapshot_raw):
    for rec in snapshot_raw["ips"][:10]:
        rec["sensors"] = 1
    with pytest.raises(SnapshotError, match="malformed"):
        Snapshot(snapshot_raw)


def test_ip_fields_are_normalised(snapshot_raw):
    rec = snapshot_raw["ips"][0]
    rec.update(asn="13335", as_org="Evil\u00adCorp", kev=1, tags=["b", "a", "a", "<x>"], cves=["cve-2024-1"])
    out = next(r for r in Snapshot(snapshot_raw).lists["ips"] if r["ip"] == rec["ip"])
    assert (out["asn"], out["as_org"], out["kev"], out["tags"], out["cves"]) == (None, None, False, ["a", "b"], [])


@pytest.mark.parametrize(
    "field, value",
    [("first_seen", "2026-02-30T00:00:00Z"), ("first_seen", "\uff12026-10-14T23:00:00Z"), ("sensors", "\uff15"),
     ("window", ["7d"]), ("last_seen", "2026-10-13T00:00:00Z")],
)  # fmt: skip
def test_bad_ip_values_are_dropped_not_fatal(snapshot_raw, field, value):
    snapshot_raw["ips"][0][field] = value
    assert Snapshot(snapshot_raw).dropped["ips"] == 1


def test_bad_scanners_are_counted(snapshot_raw):
    snapshot_raw["scanners"][0]["ip"] = "2001:db8::5"
    snapshot_raw["scanners"].append(None)
    assert Snapshot(snapshot_raw).dropped["scanners"] == 2


def test_allowlisted_share_fails_only_above_five_percent(snapshot_raw):
    allow = Allowlist(ALLOWLIST)
    for i, rec in enumerate(snapshot_raw["ips"][:21]):
        rec["ip"] = f"10.0.0.{i + 1}"
    with pytest.raises(SnapshotError, match="allowlisted"):
        Snapshot(snapshot_raw, allow)
    snapshot_raw["ips"] += [{**snapshot_raw["ips"][-1], "ip": f"198.18.{i // 250}.{i % 250 + 1}"} for i in range(400)]
    assert Snapshot(snapshot_raw, allow).dropped["allowlisted"] == 21


def test_future_sightings_are_clamped_to_the_snapshot(tmp_path, snapshot_raw):
    snapshot_raw["ips"][0].update(first_seen="2027-01-01T00:00:00Z", last_seen="2027-01-02T00:00:00Z")
    snapshot_raw["urls"][0].update(last_seen="2027-01-02T00:00:00Z")
    s = Snapshot(snapshot_raw)
    rec = next(r for r in s.lists["ips"] if r["ip"] == snapshot_raw["ips"][0]["ip"])
    assert rec["first_seen"] == rec["last_seen"] == s.lists["urls"][0]["last_seen"] == "2026-10-24T03:00:00Z"
    path = tmp_path / "s.json"
    path.write_text(json.dumps(snapshot_raw))
    build.build(path, tmp_path / "out", allowlist=ALLOWLIST)
    assert check.check_expiry(tmp_path / "out") == []


def test_cve_kev_must_be_true(snapshot_raw):
    snapshot_raw["cves"].append({"cve": "CVE-2099-0001", "kev": "false", "sources": 2})
    assert not next(c for c in Snapshot(snapshot_raw).lists["cves"] if c["cve"] == "CVE-2099-0001")["kev"]


def test_bad_stats_and_policy_values_are_left_out(snapshot_raw):
    snapshot_raw["policy"].update(ttl_days=7.5, delay_hours="24")
    snapshot_raw["stats"]["observed"].update(ips=-1, asns="\uff15")
    snapshot_raw["stats"]["attack"] += ["x", {"technique": "T1078", "ips": "x"}]
    s = Snapshot(snapshot_raw)
    assert "ttl_days" not in s.policy and s.policy["delay_hours"] == 24
    assert {"ips", "asns"}.isdisjoint(s.stats["observed"]) and s.stats["observed"]["events"] == 1470000
    assert [a["technique"] for a in s.stats["attack"]] == ["T1110", "T1190"]
    assert Snapshot({**snapshot_raw, "stats": None, "policy": None}).policy == {}


def test_snapshot_drops_format_characters(snapshot_raw):
    snapshot_raw["urls"][0]["url"] += "\u200b"
    snapshot_raw["paths"][0]["value"] += "\u2028"
    s = Snapshot(snapshot_raw)
    assert len(s.lists["urls"]) == len(snapshot_raw["urls"]) - 1


def test_stats_are_whitelisted(snapshot_raw):
    snapshot_raw["stats"]["observed"]["secret_sensor_ip"] = "192.0.2.1"
    snapshot_raw["stats"]["countries"].append({"country": "<script>", "ips": 1})
    s = Snapshot(snapshot_raw)
    assert "secret_sensor_ip" not in s.stats["observed"]
    assert all(c["country"] != "<script>" for c in s.stats["countries"])


def test_feed_index_and_sums(out):
    feed = json.loads((out / "feed.json").read_text())
    assert feed["schema_version"] == "2.3"
    assert "SHA256SUMS" not in {f["path"] for f in feed["files"]}
    by_path = {f["path"]: f for f in feed["files"]}
    assert by_path["latest/ipv4-7d.txt"]["count"] == len(text_lines(out, "latest/ipv4-7d.txt"))
    shards = by_path.pop("latest/lookup/")
    for f in by_path.values():
        assert hashlib.sha256((out / f["path"]).read_bytes()).hexdigest() == f["sha256"]
    sums = text_lines(out, "SHA256SUMS")
    shard_sums = "".join(f"{line}\n" for line in sums if line.split("  ", 1)[1].startswith("latest/lookup/"))
    assert shards["files"] == shard_sums.count("\n") == len(list((out / "latest/lookup").rglob("*.json")))
    assert shards["sha256"] == hashlib.sha256(shard_sums.encode()).hexdigest()
    assert not any(p.startswith("latest/lookup/") for p in by_path)
    assert [line.split("  ", 1)[1] for line in sums] == sorted(p for p in tree(out) if p != "SHA256SUMS")
    assert f"{hashlib.sha256((out / 'feed.json').read_bytes()).hexdigest()}  feed.json" in sums
    assert json.loads((out / "stats.json").read_text()) == Snapshot.load(SNAPSHOT).stats
    assert (out / "schema/record.schema.json").read_bytes() == check.RECORD_SCHEMA.read_bytes()


def test_readme_stats_idempotent(tmp_path):
    template = Path(__file__).parents[1] / "docs/README.template.md"
    target = tmp_path / "README.md"
    assert readme.write(SNAPSHOT, template, target, ALLOWLIST)
    first = target.read_text()
    assert "{{" not in first and "Snapshot 2026-10-24 03:05 UTC" in first
    assert "| Source IPs active in the last 24 h | 8,715 |" in first
    assert not readme.write(SNAPSHOT, template, target, ALLOWLIST)
    assert target.read_text() == first
    assert first.split(readme.END)[1] == readme.render_template(template.read_text()).split(readme.END)[1]


def test_readme_labels_windows(snapshot_raw):
    block = readme.stats_block(Snapshot(snapshot_raw))
    assert "| | Observed by Mirage, last 24 h | In the feed | Feed window |" in block
    assert "| Events | 1.47M events | — | — |" in block and "Session transcripts" not in block
    assert "| Source IPs active in the last 24 h | 8,715 | 13 | 24 h |" in block
    assert "| Source IPs | — | 62 | 7 days |" in block and "| Malware hashes | 12 | 3 | 7 days |" in block
    assert "| IPv4 addresses (`ipv4-30d.txt`) | — | 67 | 30 days |" in block
    assert "| Tooling fingerprints (JA4, HASSH) | — | 3 | 7 days |" in block
    assert "| VPN / Tor exits (only in `anonymizers-7d.txt`) | — | 3 | 7 days |" in block


def test_readme_body_matches_template():
    root = Path(__file__).parents[1]
    current = (root / "README.md").read_text()
    template = readme.render_template((root / "docs/README.template.md").read_text())
    assert current.split(readme.START)[0] == template.split(readme.START)[0]
    assert current.split(readme.END)[1] == template.split(readme.END)[1]


def write_snapshot(tmp_path, raw: dict, name: str = "snap.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(raw))
    return path


def test_daily_diff(tmp_path, snapshot_raw):
    boot = tmp_path / "boot"
    build.build(SNAPSHOT, boot, allowlist=ALLOWLIST)
    assert (boot / "latest/ipv4-added-1d.txt").read_bytes() == b""
    assert (boot / "latest/ipv4-removed-1d.txt").read_bytes() == b""
    current = text_lines(boot, "latest/ipv4-7d.txt")
    prev = tmp_path / "prev"
    (prev / "latest").mkdir(parents=True)
    (prev / "latest/ipv4-7d.txt").write_text(
        "\n".join([*current[1:], "10.0.0.1", "198.51.100.24", "203.0.113.8"]) + "\n"
    )
    out = tmp_path / "out"
    build.build(SNAPSHOT, out, prev, ALLOWLIST)
    assert text_lines(out, "latest/ipv4-added-1d.txt") == [current[0]]
    # Every address that left the 7-day list, including one now allowlisted or now an anonymizer.
    assert text_lines(out, "latest/ipv4-removed-1d.txt") == ["10.0.0.1", "198.51.100.24", "203.0.113.8"]
    assert check.check_ips(out, Allowlist(ALLOWLIST), Allowlist(CANARY)) == []
    assert json.loads((out / "history.json").read_text())[-1]["added"] == 1


def test_history_rolls_and_carries_over(tmp_path, snapshot_raw):
    prev = tmp_path / "prev"
    prev.mkdir()
    old = [
        {"day": "2026-07-25", "ips_7d": 1},
        {"day": "2026-07-26", "ips_7d": 2, "ip": "198.51.100.9"},
        {"day": "not-a-day", "ips_7d": 3},
        {"day": "2026-10-23", "ips_7d": 4},
    ]
    (prev / "history.json").write_text(json.dumps(old))
    out = tmp_path / "out"
    build.build(SNAPSHOT, out, prev, ALLOWLIST)
    history = json.loads((out / "history.json").read_text())
    assert [h["day"] for h in history] == ["2026-07-26", "2026-10-23"]
    assert history[0] == {"day": "2026-07-26", "ips_7d": 2}
    today = history[-1]
    assert today == {
        "day": "2026-10-23",
        "generated": "2026-10-24T03:05:00Z",
        "build": json.loads((out / "feed.json").read_text())["build"],
        "ips_7d": 62,
        "active_24h": 13,
        "added": 0,
        "removed": 0,
        "cves": 7,
        "urls": 4,
        "hashes": 3,
        "scanners": 3,
        "anonymizers": 3,
    }
    nxt = {**snapshot_raw, "day": "2026-10-24", "generated": "2026-10-25T03:05:00Z"}
    out2 = tmp_path / "out2"
    build.build(write_snapshot(tmp_path, nxt), out2, out, ALLOWLIST)
    assert [h["day"] for h in json.loads((out2 / "history.json").read_text())] == ["2026-10-23", "2026-10-24"]


@pytest.mark.parametrize("corrupt", ['[{"day": "2026-10-20"', '{"day": "2026-10-20"}', "7", ""])
def test_history_survives_corrupt_previous(tmp_path, corrupt):
    prev = tmp_path / "prev"
    prev.mkdir()
    (prev / "history.json").write_text(corrupt)
    out = tmp_path / "out"
    build.build(SNAPSHOT, out, prev, ALLOWLIST)
    assert [h["day"] for h in json.loads((out / "history.json").read_text())] == ["2026-10-23"]


def test_og_images(out, snapshot_raw):
    for rel, size in og.SIZES.items():
        data = (out / rel).read_bytes()
        assert data.startswith(b"\x89PNG") and b"tIME" not in data and b"tEXt" not in data
        with Image.open(out / rel) as img:
            assert img.size == size and img.mode == "RGB"
    s = Snapshot(snapshot_raw)
    assert og.card(s, (1200, 630)) == (out / "og.png").read_bytes()
    next(r for r in snapshot_raw["ips"] if r["window"] == "7d")["window"] = "1d"
    assert og.card(Snapshot(snapshot_raw), (1200, 630)) != (out / "og.png").read_bytes()


def test_geo_pseudo_countries_become_null(snapshot_raw):
    snapshot_raw["ips"][0]["country"] = "T1"
    snapshot_raw["ips"][1]["country"] = "XX"
    s = Snapshot(snapshot_raw)
    by_ip = {r["ip"]: r for r in s.lists["ips"]}
    assert by_ip[snapshot_raw["ips"][0]["ip"]]["country"] is None
    assert by_ip[snapshot_raw["ips"][1]["ip"]]["country"] is None
