# Design

**One file.** `server.py`, FastMCP on stdio, `requests` only.

**Writes are absent unless asked for.** Same shape as iris's opt-in send:
the write tools are registered only when `ARACHNE_ENABLE_WRITE=1`, so a
default install exposes nothing that changes the tailnet.

**v0.2 widened the writes.** v0.1 stopped at approve, tag, routes and key
expiry. Ghost asked the same day for it to "actually do things", so removal,
auth keys, DNS and the policy file were added, each with the guard that fits:

- Remove a machine: the preview states whether it is online right now.
- Auth key: the secret is written to a 600 file; only the path is returned.
- DNS: each setting is replaced whole and only if passed.
- Policy file: Tailscale's own validator runs first, the current file is
  saved to `policy-backups/`, and the write carries If-Match so a concurrent
  edit in the console is not overwritten.

**Writes are sent once.** 5xx retries are GET-only.

**OAuth client over API key.** Scopes are enforced by Tailscale, the client
does not expire every 90 days, and it is not tied to a person.

**Secret in a file, not the client config.** MCP client configs get pasted
into chats and backups.

**Name resolution refuses ambiguity.** Two machines can share a short name
across shared tailnets; arachne lists the candidates and asks for an id.
