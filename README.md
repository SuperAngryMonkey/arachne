# arachne

> *She wove so well that a goddess could find no flaw in the web.*

A Tailscale MCP server. An agent can see every machine on the tailnet, which
are offline or about to lose their key, who advertises which routes, what the
policy file says and how DNS is set up — without opening the admin console.

**Read-only by default.** With `ARACHNE_ENABLE_WRITE=1` it can also approve a
machine, set tags, change enabled routes, and expire or pin a node key, each
behind `confirm=true`. It cannot remove a machine, edit the policy file or
create keys; no such tools exist.

## Tools

| Tool | Answers |
|---|---|
| `arachne_status` | Is the credential working; are writes on |
| `arachne_list_devices` | Machines; filter by tag, offline, key expiring, unapproved, update available |
| `arachne_get_device` | One machine in full, with connectivity |
| `arachne_list_routes` | Subnet routers and exit nodes; routes advertised but not approved |
| `arachne_get_policy` | The policy file (ACLs, tags, SSH, auto-approvers) |
| `arachne_get_dns` | Nameservers, split DNS, search domains, MagicDNS |
| `arachne_list_keys` | Auth keys and API tokens with expiry (never the secrets) |
| `arachne_list_users` | People on the tailnet |
| `arachne_get_settings` | Tailnet-wide settings |

Write tools, only when enabled: `arachne_authorize_device`,
`arachne_set_device_tags`, `arachne_set_device_routes`,
`arachne_set_key_expiry`, `arachne_expire_device_key`.

## Setup

1. Tailscale admin console → Settings → OAuth clients → Generate. For a
   read-only install tick the **Read** boxes only (Devices: Core, Routes;
   Policy File; DNS; Keys: Auth Keys; Users; Feature Settings). Add the
   matching **Write** boxes for Devices only if you will enable writes.
2. Save the result where only you can read it:

```sh
mkdir -p ~/.config/arachne && chmod 700 ~/.config/arachne
cat > ~/.config/arachne/credentials.json   # paste, then Ctrl-D
{"oauth_client_id": "...", "oauth_client_secret": "tskey-client-..."}
chmod 600 ~/.config/arachne/credentials.json
```

   An API access token works too: `{"api_key": "tskey-api-..."}`. It carries
   your full rights and expires in at most 90 days.
3. Add to your MCP client:

```json
"arachne": { "command": "/path/to/arachne/.venv/bin/arachne-mcp" }
```

   Add `"env": {"ARACHNE_ENABLE_WRITE": "1"}` to register the write tools.
4. `arachne-mcp status` should report `api_ok: true`.

## Limits

- One tailnet per instance. For another, run a second instance with its own
  `ARACHNE_CONFIG_DIR`.
- "Online" is Tailscale's control-plane flag when the API returns it,
  otherwise "seen in the last five minutes".
