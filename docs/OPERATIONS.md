# Operations

- Check: `arachne-mcp status`.
- Stop everything: `touch ~/.config/arachne/DISABLED`.
- Audit trail: `~/.config/arachne/audit.log`.
- Tests: `.venv/bin/python -m pytest tests/ -q`.
- 401: the credential was revoked or (API key) expired.
- 403 on one tool: the OAuth client lacks that scope; make a new client.
- Rotate: replace `credentials.json`; no restart needed, it is read per call.
