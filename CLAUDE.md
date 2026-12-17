# CLAUDE.md — arachne

You are working on **arachne**, part of the SuperAngryMonkey / 800PG
fleet. Before doing anything else:

1. Read `~/Projects/.shared/CLAUDE-standards.md` for fleet conventions
2. Read `README.md` — what it is, setup, configuration
3. Read `SECURITY.md` — what it can and cannot change
4. Read `HANDOFF.md` — current state and next actions

## Project owner

James Smith ("Ghost"), 800 Pound Gorilla Inc. The assistant persona is Cyrano.

## What this is

A Tailscale API MCP. Read tools always; eleven write tools (machines, keys,
DNS, policy file) only when `ARACHNE_ENABLE_WRITE=1`, each confirm-gated.
Keep the policy path's validate / backup / If-Match steps intact.
