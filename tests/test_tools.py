"""Tool-logic tests against a fake Tailscale API. Run: python -m pytest tests/ -q
No network. _api is monkeypatched."""
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["ARACHNE_CONFIG_DIR"] = "/tmp/arachne-test-config"
import server  # noqa: E402


def iso(days=0, minutes=0):
    return (datetime.now(timezone.utc) + timedelta(days=days, minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def devices():
    return [
        {"id": "1", "nodeId": "nA", "name": "atlas.tail1.ts.net", "hostname": "atlas",
         "addresses": ["100.64.0.1"], "os": "linux", "user": "ghost@x.com", "tags": ["tag:server"],
         "lastSeen": iso(minutes=-1), "authorized": True, "keyExpiryDisabled": True,
         "advertisedRoutes": ["10.0.1.0/24", "0.0.0.0/0", "::/0"], "enabledRoutes": ["10.0.1.0/24"]},
        {"id": "2", "nodeId": "nB", "name": "laptop.tail1.ts.net", "hostname": "laptop",
         "addresses": ["100.64.0.2"], "os": "macOS", "user": "ghost@x.com",
         "lastSeen": iso(days=-3), "authorized": True, "expires": iso(days=5), "updateAvailable": True},
        {"id": "3", "nodeId": "nC", "name": "newbox.tail1.ts.net", "hostname": "newbox",
         "addresses": ["100.64.0.3"], "os": "linux", "user": "ghost@x.com",
         "connectedToControl": True, "lastSeen": iso(days=-9), "authorized": False, "expires": iso(days=170)},
        {"id": "4", "nodeId": "nD", "name": "laptop.other.ts.net", "hostname": "laptop-2",
         "addresses": ["100.64.0.4"], "os": "windows", "user": "x@x.com",
         "lastSeen": iso(days=-1), "authorized": True, "expires": iso(days=90)},
    ]


class FakeApi:
    def __init__(self):
        self.calls = []

    def __call__(self, method, path, **kw):
        self.calls.append((method, path, kw.get("json")))
        if method == "GET" and "/devices" in path:
            return {"devices": devices()}, 200
        if method == "POST" and path.startswith("/device/"):
            return {}, 200
        return {"message": "not faked"}, 404


@pytest.fixture
def api(monkeypatch):
    a = FakeApi()
    monkeypatch.setattr(server, "_api", a)
    monkeypatch.setattr(server, "_disabled", lambda: False)
    monkeypatch.setattr(server, "_audit", lambda *a, **k: None)
    return a


def test_online_uses_control_flag_then_last_seen(api):
    rows = {r["name"]: r for r in json.loads(server.arachne_list_devices())["devices"] if r["ip"] != "100.64.0.4"}
    assert rows["atlas"]["online"] is True          # seen a minute ago
    assert rows["laptop"]["online"] is False        # seen three days ago
    assert rows["newbox"]["online"] is True         # connectedToControl wins over stale lastSeen


def test_filters(api):
    assert json.loads(server.arachne_list_devices(expiring_within_days=7))["count"] == 1
    assert json.loads(server.arachne_list_devices(unauthorized_only=True))["devices"][0]["name"] == "newbox"
    assert json.loads(server.arachne_list_devices(tag="server"))["devices"][0]["name"] == "atlas"
    assert json.loads(server.arachne_list_devices(updates_only=True))["count"] == 1


def test_key_expiry_disabled_means_no_countdown(api):
    row = json.loads(server.arachne_get_device("atlas"))
    assert row["key_expiry_disabled"] is True and row["key_days_left"] is None


def test_routes_pending_and_exit_node(api):
    r = json.loads(server.arachne_list_routes())["routers"][0]
    assert r["subnets_enabled"] == ["10.0.1.0/24"] and r["subnets_pending"] == []
    assert r["exit_node"] == "advertised, not approved"


def test_resolve_by_ip_and_ambiguity(api):
    assert json.loads(server.arachne_get_device("100.64.0.3"))["name"] == "newbox"
    assert "more than one device" in server.arachne_get_device("laptop")
    assert "no device matches" in server.arachne_get_device("nope")


def test_write_needs_confirm(api):
    msg = server.arachne_authorize_device("newbox")
    assert "Nothing changed" in msg
    assert not [c for c in api.calls if c[0] == "POST"]
    assert server.arachne_authorize_device("newbox", confirm=True).startswith("done")
    assert ("POST", "/device/nC/authorized", {"authorized": True}) in api.calls


def test_tags_normalized_and_empty_refused(api):
    assert "refused" in server.arachne_set_device_tags("atlas", [], confirm=True)
    server.arachne_set_device_tags("atlas", ["server", "tag:lab"], confirm=True)
    assert ("POST", "/device/nA/tags", {"tags": ["tag:server", "tag:lab"]}) in api.calls


def test_write_tools_not_registered_by_default():
    assert server.ENABLE_WRITE is False
    names = {t.name for t in server.mcp._tool_manager.list_tools()}
    assert "arachne_list_devices" in names
    assert not names & {f.__name__ for f in server.WRITE_TOOLS}


def test_no_destructive_endpoints_in_source():
    src = Path(server.__file__).read_text()
    assert '"DELETE"' not in src and "/acl\", json" not in src
