"""Tests for the wider write tier. No network: _api and requests are faked."""
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("ARACHNE_CONFIG_DIR", "/tmp/arachne-test-config")
import server  # noqa: E402

DEVS = [
    {"id": "1", "nodeId": "nA", "name": "atlas.t.ts.net", "hostname": "atlas",
     "addresses": ["100.64.0.1"], "connectedToControl": True},
    {"id": "2", "nodeId": "nB", "name": "old.t.ts.net", "hostname": "old",
     "addresses": ["100.64.0.2"], "connectedToControl": False, "lastSeen": "2026-01-01T00:00:00Z"},
]


class FakeApi:
    def __init__(self):
        self.calls = []

    def __call__(self, method, path, **kw):
        self.calls.append((method, path, kw.get("json")))
        if method == "GET" and "/devices" in path:
            return {"devices": DEVS}, 200
        if method == "POST" and path.endswith("/keys"):
            return {"id": "k123", "key": "tskey-auth-SECRETVALUE", "expires": "2026-12-18T00:00:00Z"}, 200
        if method in ("POST", "DELETE"):
            return {}, 200
        return {"message": "not faked"}, 404

    def writes(self):
        return [c for c in self.calls if c[0] != "GET"]


class Resp:
    def __init__(self, status, text="", headers=None, js=None):
        self.status_code, self.text, self.headers, self._js = status, text, headers or {}, js
        self.content = (text or "x").encode()

    def json(self):
        if self._js is None:
            raise ValueError
        return self._js


class FakeRequests:
    """Stands in for requests.get/post in the policy path."""
    def __init__(self):
        self.posts, self.valid, self.current, self.post_status = [], True, '{"acls": []}', 200

    def get(self, url, **kw):
        return Resp(200, self.current, {"ETag": '"e1"'})

    def post(self, url, **kw):
        self.posts.append((url, kw.get("headers", {}), kw.get("data")))
        if url.endswith("/acl/validate"):
            return Resp(200, "{}", js={} if self.valid else {"message": "test failed", "data": [{"user": "x"}]})
        return Resp(self.post_status, "{}", js={})


@pytest.fixture
def api(monkeypatch, tmp_path):
    a = FakeApi()
    monkeypatch.setattr(server, "_api", a)
    monkeypatch.setattr(server, "_audit", lambda *a, **k: None)
    monkeypatch.setattr(server, "_bearer", lambda: ("tok", None))
    monkeypatch.setattr(server, "CONFIG_DIR", tmp_path)
    return a


@pytest.fixture
def web(monkeypatch, api):
    w = FakeRequests()
    monkeypatch.setattr(server.requests, "get", w.get)
    monkeypatch.setattr(server.requests, "post", w.post)
    return w


def test_remove_device_preview_names_online_state(api):
    assert "ONLINE NOW" in server.arachne_remove_device("atlas")
    assert "offline" in server.arachne_remove_device("old")
    assert not api.writes()
    assert server.arachne_remove_device("old", confirm=True).startswith("done")
    assert api.writes() == [("DELETE", "/device/nB", None)]


def test_auth_key_goes_to_file_not_result(api, tmp_path):
    assert "Nothing changed" in server.arachne_create_auth_key("ci", ["server"])
    out = server.arachne_create_auth_key("ci", ["server"], expiry_days=500, confirm=True)
    assert "SECRETVALUE" not in out
    f = tmp_path / "auth-keys" / "k123.txt"
    assert f.read_text().strip() == "tskey-auth-SECRETVALUE" and oct(f.stat().st_mode)[-3:] == "600"
    body = api.writes()[-1][2]
    assert body["expirySeconds"] == 90 * 86400
    assert body["capabilities"]["devices"]["create"]["tags"] == ["tag:server"]


def test_revoke_key_and_rename(api):
    assert "Nothing changed" in server.arachne_revoke_key("k123")
    assert server.arachne_revoke_key("k123", confirm=True).startswith("done")
    assert server.arachne_rename_device("old", "older", confirm=True).startswith("done")
    assert api.writes()[-1] == ("POST", "/device/nB/name", {"name": "older"})


def test_set_dns_only_touches_what_is_passed(api):
    assert "nothing to change" in server.arachne_set_dns(confirm=True)
    assert "Nothing changed" in server.arachne_set_dns(nameservers=["1.1.1.1", "1.0.0.1"])
    server.arachne_set_dns(nameservers=["1.1.1.1", "1.0.0.1"], magic_dns=True, confirm=True)
    paths = [c[1] for c in api.writes()]
    assert len(paths) == 2 and paths[0].endswith("/dns/nameservers") and paths[1].endswith("/dns/preferences")


def test_policy_invalid_is_refused_before_any_write(web):
    web.valid = False
    out = server.arachne_set_policy('{"acls": [1]}', confirm=True)
    assert "rejected" in out and len(web.posts) == 1


def test_policy_preview_backup_and_if_match(web, tmp_path):
    new = '{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}'
    assert "Nothing changed" in server.arachne_set_policy(new)
    assert len(web.posts) == 1                                  # validate only
    out = server.arachne_set_policy(new, confirm=True)
    assert out.startswith("done")
    url, headers, data = web.posts[-1]
    assert url.endswith("/acl") and headers["If-Match"] == '"e1"' and data == new.encode()
    backups = list((tmp_path / "policy-backups").glob("*.hujson"))
    assert len(backups) == 1 and backups[0].read_text() == web.current


def test_policy_identical_and_conflict(web):
    assert "nothing to do" in server.arachne_set_policy(web.current, confirm=True)
    web.post_status = 412
    assert "changed since it was read" in server.arachne_set_policy('{"acls": [2]}', confirm=True)


def test_all_writes_absent_by_default():
    names = {t.name for t in server.mcp._tool_manager.list_tools()}
    assert len(server.WRITE_TOOLS) == 11 and not names & {f.__name__ for f in server.WRITE_TOOLS}
