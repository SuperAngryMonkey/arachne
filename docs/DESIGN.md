# Design

**One file.** `server.py`, FastMCP on stdio, `requests` only.

**Writes are absent unless asked for.** Same shape as iris's opt-in send:
the write tools are registered only when `ARACHNE_ENABLE_WRITE=1`, so a
default install exposes nothing that changes the tailnet.

**The five writes chosen** are the ones that come up in routine admin and can
be put back from the console: approve, tag, routes, key expiry. Expiring a key
is the sharp one (it can strand a remote box) and its description says so.
Removing machines, policy edits and key minting were left out: the first two
are hard to undo and the third creates a credential.

**OAuth client over API key.** Scopes are enforced by Tailscale, the client
does not expire every 90 days, and it is not tied to a person.

**Secret in a file, not the client config.** MCP client configs get pasted
into chats and backups.

**Name resolution refuses ambiguity.** Two machines can share a short name
across shared tailnets; arachne lists the candidates and asks for an id.
