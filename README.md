# arachne

> *She wove so well that a goddess could find no flaw in the web.*

A Tailscale MCP server. An agent can see every machine on the tailnet, which
are offline or about to lose their key, who advertises which routes, what the
policy file says and how DNS is set up — without opening the admin console.

**Read-only by default.** With `ARACHNE_ENABLE_WRITE=1` it runs the tailnet:
approve, tag, rename and remove machines, change routes and key expiry, create
and revoke auth keys, change DNS, and replace the policy file. Every write
needs `confirm=true` and first says what it would do.

> **Status: alpha.** The tools and their guards are covered by unit tests against a
> simulated Tailscale API; it has not yet been run against a live tailnet. Try it
> read-only first, and open an issue if an endpoint or field doesn't match.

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

Write tools, only when enabled:

| Tool | Does |
|---|---|
| `arachne_authorize_device` | Approve or un-approve a machine |
| `arachne_set_device_tags` | Replace a machine's tags |
| `arachne_set_device_routes` | Replace enabled subnet routes / exit node |
| `arachne_set_key_expiry` | Turn node-key expiry off or on |
| `arachne_expire_device_key` | Expire a node key now |
| `arachne_rename_device` | Change the MagicDNS name |
| `arachne_remove_device` | Remove a machine from the tailnet |
| `arachne_create_auth_key` | New auth key, written to a private file |
| `arachne_revoke_key` | Revoke an auth key or API token |
| `arachne_set_dns` | Nameservers, search domains, MagicDNS |
| `arachne_set_policy` | Replace the policy file: validated, backed up, conflict-checked |

## Setup

1. Tailscale admin console → Settings → OAuth clients → Generate. For a
   read-only install tick the **Read** boxes only (Devices: Core, Routes;
   Policy File; DNS; Keys: Auth Keys; Users; Feature Settings). For writes, tick
   **Write** on the same rows for whatever you want arachne to change. Auth
   keys made by an OAuth client must carry tags the client owns.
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

## License

MIT © 2026 800 Pound Gorilla Inc.
