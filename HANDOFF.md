# HANDOFF — arachne

## State (2026-12-17)

v0.2.0. v0.1.0 and the wider write tier were written the same day after the API access review. Code, docs and
unit tests exist. Live read test passed 2026-12-18 against the real tailnet (OAuth client,
read+write scopes): status, devices, device, routes, keys, users, DNS, settings,
policy all OK. Write previews OK; no live write run yet. Added to the Claude
desktop config with ARACHNE_ENABLE_WRITE=1.

## Done
- `server.py`: 9 read tools, 11 gated write tools (machines, auth keys, DNS,
  policy file), OAuth-client or API-key
  auth, audit log, kill switch.
- `tests/`: 16 fake-API tests, passing.

## Not done — needs Ghost
1. Create a Tailscale OAuth client (scopes in README) and save it to
   `~/.config/arachne/credentials.json`.
2. Add `arachne` to the Claude desktop config. Decide whether writes are on.

## Not done — next session
- Live smoke test. Endpoint paths and response field names are from the
  Tailscale API documentation as remembered, not from observed responses;
  check `/dns/split-dns`, `/settings`, `/users` and the `connectedToControl`
  field first.
- pithos and precious each call the Tailscale API themselves; consider
  whether they should share one credential convention.
- Published to GitHub (public, MIT) 2026-12-17. PyPI name is
  `arachne-tailscale-mcp` (`arachne-mcp` is taken). PyPI release after the
  live smoke test.
