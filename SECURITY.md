# Security

## What arachne can do

**Default:** read machines, routes, the policy file, DNS, key metadata, users
and settings. The write tools are not registered, so an agent cannot call them.

**With `ARACHNE_ENABLE_WRITE=1`:** approve or un-approve a machine, replace
its tags, replace its enabled routes, turn key expiry on or off, expire its
key. Each needs `confirm=true` and first reports what it would do.

**Never:** remove a machine, change the policy file, create or revoke keys,
change DNS or tailnet settings. `tests/test_tools.py` fails if a DELETE verb
or a policy write appears in the source.

## Which of those limits are real boundaries

The confirm gate and the missing tools are enforced in this program, so a bug
could bypass them. The boundary that does not depend on this code is the
**OAuth client's scopes**: create it with read scopes only and Tailscale
itself refuses every write. An API access token has no such limit.

Reading is not harmless. The policy file and machine list describe the whole
network, and whatever an agent reads lands in a model's context.

## Secrets

- `~/.config/arachne/credentials.json`, mode 600, git-ignored. Do not put
  the secret in the MCP client config.
- OAuth access tokens are held in memory only and last an hour.

## If the credential leaks

Admin console → Settings → OAuth clients (or Keys) → revoke it. Create a new
one and replace the file.

## Controls

- `audit.log`: every call; writes are marked `WRITE` with machine and result.
- A `DISABLED` file in the config dir, or `ARACHNE_DISABLED=1`, blocks every tool.
