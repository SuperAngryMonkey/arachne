# Security

## What arachne can do

**Default:** read machines, routes, the policy file, DNS, key metadata, users
and settings. The write tools are not registered, so an agent cannot call them.

**With `ARACHNE_ENABLE_WRITE=1`:** approve, tag, rename and remove machines;
replace enabled routes; turn key expiry on or off; expire a node key; create
and revoke auth keys; change DNS; replace the policy file. Each needs
`confirm=true` and first reports what it would do.

Three of those can cut you off from your own network: a bad policy file, bad
nameservers, and expiring or removing the machine you are connected through.
The previews say so; nothing in the code can know which machine you are on.

## Which limits are real boundaries

The confirm gate, the previews and the policy-file guards are enforced in this
program, so a bug could bypass them. The boundary that does not depend on this
code is the **OAuth client's scopes**: tick only the Write boxes you want
arachne to have and Tailscale refuses the rest. An API access token has no
such limit.

Reading is not harmless. The policy file and machine list describe the whole
network, and whatever an agent reads lands in a model's context.

## Secrets

- `~/.config/arachne/credentials.json`, mode 600, git-ignored. Do not put
  the secret in the MCP client config.
- OAuth access tokens are held in memory only and last an hour.
- New auth keys are written to `auth-keys/<id>.txt` (mode 600). Tool results
  carry the path, never the key. Remove each file once used.

## If the credential leaks

Admin console → Settings → OAuth clients (or Keys) → revoke it. Create a new
one and replace the file.

## Recovering from a bad policy change

Every replaced policy is saved to `~/.config/arachne/policy-backups/`. Paste
the last good one into the admin console's Access controls editor; the
console does not depend on tailnet connectivity.

## Controls

- `audit.log`: every call; writes are marked `WRITE` with target and result.
- A `DISABLED` file in the config dir, or `ARACHNE_DISABLED=1`, blocks every tool.
