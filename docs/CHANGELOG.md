# Changelog

## 0.2.0 — 2026-12-17
- More writes behind ARACHNE_ENABLE_WRITE=1: rename and remove machines,
  create and revoke auth keys, set DNS, replace the policy file.
- Policy changes are validated by Tailscale, backed up locally and sent with
  If-Match. New auth keys go to a private file, never into a tool result.
- 5xx retries now apply to GET only.

## 0.1.0 — 2026-12-17
- First version. Tailscale read tools, plus opt-in machine-level writes.
