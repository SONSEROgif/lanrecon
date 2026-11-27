import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import wifi  # noqa: E402


def test_parse_iw_scan():
    text = (
        "BSS aa:bb:cc:dd:ee:ff(on wlan0)\n"
        "\tSSID: MyWiFi\n"
        "\tsignal: -45.00 dBm\n"
        "\tDS Parameter set: channel 6\n"
        "\tRSN:\n"
        "\t\t* Version: 1\n"
        "\tWPS:\n"
        "\t\t* Version: 1.0\n"
    )
    aps = wifi.parse_iw_scan(text)
    assert len(aps) == 1
    ap = aps[0]
    assert ap["bssid"] == "aa:bb:cc:dd:ee:ff"
    assert ap["ssid"] == "MyWiFi"
    assert ap["signal"] == -45
    assert ap["channel"] == 6
    assert ap["security"] == "wpa2"
    assert ap["wps"] is True


def test_parse_wash():
    text = ("BSSID               Ch  dBm  WPS  Lck  Vendor    ESSID\n"
            "AA:BB:CC:DD:EE:FF   6  -45  1.0  No   Ralink    MyWiFi\n")
    aps = wifi.parse_wash(text)
    assert aps[0]["bssid"] == "aa:bb:cc:dd:ee:ff"
    assert aps[0]["channel"] == 6
    assert aps[0]["rssi"] == -45
    assert aps[0]["wps"] == "1.0"
    assert aps[0]["locked"] == "No"


def test_mask_argv_8_digits():
    cmd = wifi.mask_argv("hash.hc22000", 8)
    assert cmd[:5] == ["hashcat", "-m", "22000", "hash.hc22000", "-a"]
    assert cmd[-1] == "?d" * 8


def test_bssid_scope(tmp_path):
    scope = tmp_path / "wifi_scope.json"
    scope.write_text(json.dumps({"bssids": ["AA:BB:CC:DD:EE:FF"]}))
    ok, _ = wifi.bssid_allowed("aa:bb:cc:dd:ee:ff", str(scope))
    assert ok
    ok, reason = wifi.bssid_allowed("11:22:33:44:55:66", str(scope))
    assert not ok and "вне wifi_scope" in reason


def test_plan_has_mask():
    plan = wifi.plan_commands("h.hc22000")
    assert "?d?d?d?d?d?d?d?d" in plan["mask_8_digits"]
    assert "-m 22000" in plan["dictionary"]


def test_parse_airmon_start():
    assert wifi.parse_airmon_start(
        "monitor mode enabled on wlan0mon") == "wlan0mon"
    assert wifi.parse_airmon_start("no monitor here") is None
