#!/usr/bin/env python3
"""
arachne — a Tailscale MCP. She knows every thread in the web.

An agent answers the questions the Tailscale admin console is opened for:
which machines are on the tailnet, which are offline or about to lose their
key, who advertises which subnet routes, what the policy file says, how DNS is
set up. With writes switched on it can also approve a machine, set its tags,
change its enabled routes, and expire or pin its key.

Containment:
  - READ BY DEFAULT   write tools are not registered at all unless
                      ARACHNE_ENABLE_WRITE=1. A default install cannot change
                      the tailnet through this server.
  - CONFIRM GATE      every write needs confirm=true and says first what it
                      would do.
  - NO DESTRUCTION    there is no tool to delete a machine, edit the policy
                      file, or mint an auth key. Those stay in the console.
  - SCOPED CREDENTIAL use a Tailscale OAuth client limited to the scopes you
                      want (read-only scopes for a read-only install). An API
                      access token also works but carries your full rights.
  - AUDIT LOG         every call appended to audit.log.
  - KILL SWITCH       a DISABLED file (or ARACHNE_DISABLED=1) blocks everything.

Credentials are read from ARACHNE_CREDENTIALS (default
~/.config/arachne/credentials.json, mode 600), one of:
    {"oauth_client_id": "...", "oauth_client_secret": "tskey-client-..."}
    {"api_key": "tskey-api-..."}
or from the env vars ARACHNE_OAUTH_CLIENT_ID / ARACHNE_OAUTH_CLIENT_SECRET /
ARACHNE_API_KEY. The file is preferred: env vars in an MCP client config sit
in a world-readable-ish JSON file.
"""
import functools
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests
from mcp.server.fastmcp import FastMCP

__version__ = "0.1.0"

CONFIG_DIR = Path(os.environ.get("ARACHNE_CONFIG_DIR", Path.home() / ".config" / "arachne"))
CRED_FILE = Path(os.environ.get("ARACHNE_CREDENTIALS", CONFIG_DIR / "credentials.json"))
AUDIT_LOG = Path(os.environ.get("ARACHNE_AUDIT_LOG", CONFIG_DIR / "audit.log"))
DISABLED_FILE = CONFIG_DIR / "DISABLED"

# "-" means "the tailnet this credential belongs to".
TAILNET = os.environ.get("ARACHNE_TAILNET", "-")
ENABLE_WRITE = os.environ.get("ARACHNE_ENABLE_WRITE") == "1"

API = "https://api.tailscale.com/api/v2"
HTTP_TIMEOUT = 30
ONLINE_WINDOW = 300           # seconds since lastSeen that still counts as online
DISABLED_MSG = "arachne is DISABLED (kill switch engaged)"
SETUP_HINT = (f"no Tailscale credential found — put an OAuth client or API key in {CRED_FILE} "
              "(see README), mode 600")

mcp = FastMCP("arachne")


# ----------------------------------------------------------------- plumbing

def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _disabled() -> bool:
    return DISABLED_FILE.exists() or os.environ.get("ARACHNE_DISABLED") == "1"


def _audit(action: str, detail: str = "") -> None:
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        with AUDIT_LOG.open("a", encoding="utf-8") as fh:
            fh.write(f"{_now()}\t{action}\t{detail}\n")
    except OSError:
        pass


def _creds() -> dict:
    c: dict = {}
    if CRED_FILE.exists():
        try:
            c = json.loads(CRED_FILE.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            c = {}
    for key, env in (("oauth_client_id", "ARACHNE_OAUTH_CLIENT_ID"),
                     ("oauth_client_secret", "ARACHNE_OAUTH_CLIENT_SECRET"),
                     ("api_key", "ARACHNE_API_KEY")):
        if not c.get(key) and os.environ.get(env):
            c[key] = os.environ[env]
    return c if isinstance(c, dict) else {}


_oauth: dict = {"token": None, "exp": 0.0}


def _bearer() -> tuple[str | None, str | None]:
    """Return (token, error). OAuth client credentials are exchanged for a
    short-lived access token and cached in memory only."""
    c = _creds()
    if c.get("oauth_client_id") and c.get("oauth_client_secret"):
        if _oauth["token"] and time.time() < _oauth["exp"] - 60:
            return _oauth["token"], None
        r = requests.post(f"{API}/oauth/token", timeout=HTTP_TIMEOUT, data={
            "client_id": c["oauth_client_id"], "client_secret": c["oauth_client_secret"],
            "grant_type": "client_credentials"})
        if r.status_code != 200:
            return None, f"Tailscale OAuth token request failed {r.status_code} — check the client id/secret"
        body = r.json()
        _oauth["token"] = body.get("access_token")
        _oauth["exp"] = time.time() + int(body.get("expires_in", 3600))
        return _oauth["token"], None
    if c.get("api_key"):
        return c["api_key"], None
    return None, SETUP_HINT


def _api(method: str, path: str, **kw) -> tuple[object, int]:
    """One Tailscale API call. Returns (body, status); status 0 = not sent."""
    token, err = _bearer()
    if err:
        return {"message": err}, 0
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    r = None
    for attempt in range(4):
        r = requests.request(method, f"{API}{path}", headers=headers, timeout=HTTP_TIMEOUT, **kw)
        if r.status_code == 429 or r.status_code >= 500:
            time.sleep(2 * (attempt + 1))
            continue
        break
    try:
        body = r.json() if r.content else {}
    except ValueError:
        body = {"message": "non-JSON response"}
    return body, r.status_code


def _err(what: str, code: int, body) -> str:
    msg = body.get("message") if isinstance(body, dict) else None
    if code == 0:
        return msg or SETUP_HINT
    if code == 401:
        return f"{what} failed 401 — the Tailscale credential is invalid or expired"
    if code == 403:
        return (f"{what} failed 403 — the credential lacks the scope for this "
                f"(OAuth clients are limited to the scopes chosen when they were created)")
    return f"{what} failed {code}: {' '.join(str(msg or 'request failed').split())[:240]}"


def _out(obj) -> str:
    return json.dumps(obj, indent=2, default=str)


def _safe(fn):
    """Kill switch, audit and network-failure handling for every tool."""
    @functools.wraps(fn)
    def wrapper(*a, **kw):
        if _disabled():
            return DISABLED_MSG
        _audit(fn.__name__, json.dumps({k: v for k, v in kw.items() if v not in ("", None, False)}))
        try:
            return fn(*a, **kw)
        except requests.RequestException as e:
            return f"cannot reach Tailscale ({e.__class__.__name__}) — check network and retry"
    return wrapper


def _tn(path: str) -> str:
    return f"/tailnet/{requests.utils.quote(TAILNET, safe='-')}{path}"


# ----------------------------------------------------------------- devices

def _parse(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _online(d: dict) -> bool:
    if isinstance(d.get("connectedToControl"), bool):
        return d["connectedToControl"]
    seen = _parse(d.get("lastSeen"))
    return bool(seen and (datetime.now(timezone.utc) - seen).total_seconds() < ONLINE_WINDOW)


def _days_left(d: dict) -> float | None:
    if d.get("keyExpiryDisabled"):
        return None
    exp = _parse(d.get("expires"))
    if not exp or exp.year < 2000:
        return None
    return round((exp - datetime.now(timezone.utc)).total_seconds() / 86400, 1)


def _short(d: dict) -> str:
    return (d.get("name") or d.get("hostname") or "").split(".")[0]


def _row(d: dict) -> dict:
    row = {
        "name": _short(d), "id": d.get("nodeId") or d.get("id"),
        "ip": (d.get("addresses") or [None])[0], "os": d.get("os"),
        "user": d.get("user"), "tags": d.get("tags") or [],
        "online": _online(d), "last_seen": d.get("lastSeen"),
        "authorized": d.get("authorized"),
        "key_expiry_disabled": bool(d.get("keyExpiryDisabled")),
        "key_days_left": _days_left(d),
        "version": (d.get("clientVersion") or "").split("-")[0],
        "update_available": bool(d.get("updateAvailable")),
    }
    adv, ena = d.get("advertisedRoutes"), d.get("enabledRoutes")
    if adv or ena:
        row["routes_advertised"] = adv or []
        row["routes_enabled"] = ena or []
    return row


def _devices() -> tuple[list, str | None]:
    body, code = _api("GET", _tn("/devices") + "?fields=all")
    if code != 200:
        return [], _err("GET devices", code, body)
    return body.get("devices", []), None


def _resolve(device: str) -> tuple[dict | None, str | None]:
    """A device by short name, hostname, MagicDNS name, Tailscale IP or id.
    Refuses when more than one matches."""
    devs, err = _devices()
    if err:
        return None, err
    want = device.strip().lower().rstrip(".")
    hits = [d for d in devs if want in {
        (d.get("id") or "").lower(), (d.get("nodeId") or "").lower(),
        (d.get("name") or "").lower().rstrip("."), (d.get("hostname") or "").lower(),
        _short(d).lower(), *[(a or "").lower() for a in d.get("addresses") or []]}]
    if not hits:
        return None, f"no device matches '{device}' — see arachne_list_devices()"
    if len(hits) > 1:
        return None, ("more than one device matches — pass the id: "
                      + ", ".join(f"{_short(d)} ({d.get('nodeId') or d.get('id')})" for d in hits))
    return hits[0], None


@mcp.tool()
@_safe
def arachne_status() -> str:
    """Whether arachne can reach the Tailscale API, which credential type it
    is using, whether writes are enabled, and a one-line tailnet summary."""
    c = _creds()
    kind = ("oauth_client" if c.get("oauth_client_id") and c.get("oauth_client_secret")
            else "api_key" if c.get("api_key") else None)
    out = {"credential": kind, "credentials_file": str(CRED_FILE), "tailnet": TAILNET,
           "writes_enabled": ENABLE_WRITE, "version": __version__}
    if not kind:
        out["error"] = SETUP_HINT
        return _out(out)
    devs, err = _devices()
    out["api_ok"] = err is None
    if err:
        out["error"] = err
    else:
        out["devices"] = len(devs)
        out["online"] = sum(1 for d in devs if _online(d))
    return _out(out)


@mcp.tool()
@_safe
def arachne_list_devices(search: str = "", tag: str = "", offline_only: bool = False,
                         expiring_within_days: int = 0, unauthorized_only: bool = False,
                         updates_only: bool = False) -> str:
    """List machines on the tailnet.

    Args:
        search: Optional substring matched against name, hostname, user or IP.
        tag: Only machines carrying this tag (with or without the "tag:" prefix).
        offline_only: Only machines not currently connected.
        expiring_within_days: Only machines whose node key expires within N days
            (already-expired keys included). 0 = no filter.
        unauthorized_only: Only machines waiting for approval.
        updates_only: Only machines with a client update available.
    """
    devs, err = _devices()
    if err:
        return err
    rows = [_row(d) for d in devs]
    if search:
        s = search.lower()
        rows = [r for r in rows if s in json.dumps([r["name"], r["user"], r["ip"], r["os"]]).lower()]
    if tag:
        t = tag if tag.startswith("tag:") else f"tag:{tag}"
        rows = [r for r in rows if t in r["tags"]]
    if offline_only:
        rows = [r for r in rows if not r["online"]]
    if expiring_within_days:
        rows = [r for r in rows if r["key_days_left"] is not None
                and r["key_days_left"] <= expiring_within_days]
    if unauthorized_only:
        rows = [r for r in rows if r["authorized"] is False]
    if updates_only:
        rows = [r for r in rows if r["update_available"]]
    rows.sort(key=lambda r: r["name"])
    return _out({"count": len(rows), "online": sum(1 for r in rows if r["online"]), "devices": rows})


@mcp.tool()
@_safe
def arachne_get_device(device: str) -> str:
    """Full detail for one machine, including advertised and enabled routes,
    connectivity (DERP latency, endpoints) and posture attributes.

    Args:
        device: Short name, hostname, MagicDNS name, Tailscale IP, or id.
    """
    d, err = _resolve(device)
    if err:
        return err
    out = _row(d)
    out["dns_name"] = d.get("name")
    for k in ("hostname", "addresses", "created", "expires", "isExternal", "machineKey",
              "nodeKey", "blocksIncomingConnections", "clientConnectivity", "tailnetLockError",
              "postureIdentity"):
        if d.get(k) not in (None, "", [], {}):
            out[k] = d[k]
    return _out(out)


@mcp.tool()
@_safe
def arachne_list_routes() -> str:
    """Every machine that advertises subnet routes or an exit node, and which
    of those routes are approved. Advertised-but-not-enabled routes are the
    usual reason a subnet "isn't working"."""
    devs, err = _devices()
    if err:
        return err
    rows = []
    for d in devs:
        adv, ena = d.get("advertisedRoutes") or [], d.get("enabledRoutes") or []
        if not adv and not ena:
            continue
        exits = {"0.0.0.0/0", "::/0"}
        rows.append({
            "name": _short(d), "online": _online(d),
            "subnets_enabled": [r for r in ena if r not in exits],
            "subnets_pending": [r for r in adv if r not in ena and r not in exits],
            "exit_node": ("enabled" if exits & set(ena) else
                          "advertised, not approved" if exits & set(adv) else "no"),
        })
    rows.sort(key=lambda r: r["name"])
    return _out({"count": len(rows), "routers": rows})


# -------------------------------------------------- policy, dns, keys, users

@mcp.tool()
@_safe
def arachne_get_policy() -> str:
    """The tailnet policy file (ACLs, groups, tag owners, SSH rules,
    auto-approvers) as JSON. Read-only; edit it in the admin console."""
    body, code = _api("GET", _tn("/acl"))
    return _out(body) if code == 200 else _err("GET policy file", code, body)


@mcp.tool()
@_safe
def arachne_get_dns() -> str:
    """DNS configuration: global nameservers, split DNS, search domains and
    whether MagicDNS is on."""
    out, errs = {}, []
    for key, path in (("nameservers", "/dns/nameservers"), ("split_dns", "/dns/split-dns"),
                      ("search_paths", "/dns/searchpaths"), ("preferences", "/dns/preferences")):
        body, code = _api("GET", _tn(path))
        if code != 200:
            errs.append(_err(f"GET {path}", code, body))
            continue
        out[key] = body.get("dns", body.get("searchPaths", body)) if isinstance(body, dict) else body
    if errs:
        out["errors"] = errs
    return _out(out)


@mcp.tool()
@_safe
def arachne_list_keys(include_all_users: bool = False) -> str:
    """Auth keys and API access tokens on the tailnet: id, description, what
    it can do and when it expires. The secret itself is never returned by
    Tailscale after creation, and arachne cannot create keys.

    Args:
        include_all_users: List every user's keys, not only the credential
            owner's (needs sufficient rights).
    """
    body, code = _api("GET", _tn("/keys") + ("?all=true" if include_all_users else ""))
    if code != 200:
        return _err("GET keys", code, body)
    keys = body.get("keys", [])
    now = datetime.now(timezone.utc)
    for k in keys:
        exp = _parse(k.get("expires"))
        if exp:
            k["days_left"] = round((exp - now).total_seconds() / 86400, 1)
    return _out({"count": len(keys), "keys": keys})


@mcp.tool()
@_safe
def arachne_list_users() -> str:
    """People on the tailnet: login, role, status, device count, last seen."""
    body, code = _api("GET", _tn("/users"))
    if code != 200:
        return _err("GET users", code, body)
    rows = [{"login": u.get("loginName"), "name": u.get("displayName"), "role": u.get("role"),
             "status": u.get("status"), "type": u.get("type"), "devices": u.get("deviceCount"),
             "last_seen": u.get("lastSeen"), "connected": u.get("currentlyConnected")}
            for u in body.get("users", [])]
    return _out({"count": len(rows), "users": rows})


@mcp.tool()
@_safe
def arachne_get_settings() -> str:
    """Tailnet-wide settings: device approval, key expiry length, auto
    updates, network flow logging, HTTPS, posture collection."""
    body, code = _api("GET", _tn("/settings"))
    return _out(body) if code == 200 else _err("GET settings", code, body)


# ------------------------------------------------------------------ writes
# Registered only when ARACHNE_ENABLE_WRITE=1. Each needs confirm=true.

def _write(device: str, what: str, confirm: bool, path: str, payload: dict | None) -> str:
    d, err = _resolve(device)
    if err:
        return err
    name, did = _short(d), d.get("nodeId") or d.get("id")
    if not confirm:
        return f"would {what} on {name} ({did}). Nothing changed — call again with confirm=true."
    body, code = _api("POST", f"/device/{did}{path}", json=payload or {})
    ok = code in (200, 201, 204)
    _audit("WRITE" if ok else "WRITE-FAILED", f"{what} | {name} | {did} | {code}")
    return f"done: {what} on {name}" if ok else _err(what, code, body)


def arachne_authorize_device(device: str, authorized: bool = True, confirm: bool = False) -> str:
    """Approve a machine waiting for approval (or revoke its approval).

    Args:
        device: Short name, hostname, Tailscale IP or id.
        authorized: True to approve, False to de-authorize.
        confirm: Must be true to act; otherwise this only describes the change.
    """
    return _write(device, "authorize" if authorized else "de-authorize", confirm,
                  "/authorized", {"authorized": authorized})


def arachne_set_device_tags(device: str, tags: list[str], confirm: bool = False) -> str:
    """Replace a machine's tags. Tagging removes the machine from its user and
    disables key expiry; an empty list is refused because Tailscale cannot
    un-tag through the API.

    Args:
        device: Short name, hostname, Tailscale IP or id.
        tags: The complete tag list, e.g. ["tag:server"].
        confirm: Must be true to act.
    """
    tags = [t if t.startswith("tag:") else f"tag:{t}" for t in tags if t.strip()]
    if not tags:
        return "refused: give at least one tag"
    return _write(device, f"set tags to {tags}", confirm, "/tags", {"tags": tags})


def arachne_set_device_routes(device: str, routes: list[str], confirm: bool = False) -> str:
    """Replace the set of ENABLED subnet routes for a machine. Pass the full
    list you want enabled; anything left out is disabled. ["0.0.0.0/0", "::/0"]
    approves it as an exit node.

    Args:
        device: Short name, hostname, Tailscale IP or id.
        routes: CIDRs to enable. An empty list disables all routes.
        confirm: Must be true to act.
    """
    return _write(device, f"set enabled routes to {routes}", confirm, "/routes", {"routes": routes})


def arachne_set_key_expiry(device: str, disabled: bool, confirm: bool = False) -> str:
    """Turn node-key expiry off (servers that must never drop) or back on.

    Args:
        device: Short name, hostname, Tailscale IP or id.
        disabled: True = the key never expires. False = normal expiry.
        confirm: Must be true to act.
    """
    return _write(device, f"{'disable' if disabled else 'enable'} key expiry", confirm,
                  "/key", {"keyExpiryDisabled": disabled})


def arachne_expire_device_key(device: str, confirm: bool = False) -> str:
    """Expire a machine's node key now. It drops off the tailnet until someone
    re-authenticates it AT THE MACHINE — do not use on a box you can only
    reach over Tailscale.

    Args:
        device: Short name, hostname, Tailscale IP or id.
        confirm: Must be true to act.
    """
    return _write(device, "expire the node key (machine goes offline until re-auth)", confirm,
                  "/expire", None)


WRITE_TOOLS = (arachne_authorize_device, arachne_set_device_tags, arachne_set_device_routes,
               arachne_set_key_expiry, arachne_expire_device_key)
if ENABLE_WRITE:
    for _fn in WRITE_TOOLS:
        mcp.tool()(_safe(_fn))


# --------------------------------------------------------------------- cli

USAGE = """arachne-mcp — Tailscale MCP

  arachne-mcp            run the MCP server on stdio
  arachne-mcp status     check the credential and API reachability
  arachne-mcp --version
"""


def main() -> None:
    """Console-script entry point."""
    args = sys.argv[1:]
    if not args:
        mcp.run()
        return
    cmd = args[0]
    if cmd in ("-V", "--version"):
        print(f"arachne-mcp {__version__}")
        sys.exit(0)
    if cmd == "status":
        print(arachne_status())
        sys.exit(0)
    print(USAGE, file=sys.stderr)
    sys.exit(0 if cmd in ("-h", "--help") else 2)


if __name__ == "__main__":
    main()
