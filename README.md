# Seirios CASE 2.0 — Compliance Demo

This repository demonstrates the Seirios CASE 2.0 four-tier AI compliance pipeline.

## What this shows

| Directory | Description | Expected CI result |
|---|---|---|
| `demo-codebase/` | AcmeBank AI lending system — developer drift introduced | ❌ NON-COMPLIANT · 0/100 |
| `generated/` | Auto-generated compliant guards from the formal threat model | ✅ COMPLIANT · 100/100 |

## The four-tier pipeline

| Tier | Check | Catches |
|---|---|---|
| Tier 1 | Guard presence (regex scan) | Missing guards entirely |
| Tier 1.5 | AST MethodInvocation verification | Comment/dead-code bypasses |
| Tier 2 | Branch-aware path analysis | Fast-path evasion |
| Tier 3 | Adversarial bypass detection | Exception swallowing, reflection, shadow vars |

## Try it

1. Open a PR modifying any file in `demo-codebase/` — watch the compliance gate fail
2. Open a PR modifying any file in `generated/` — watch it pass
3. Run manually: Actions → Seirios CASE 2.0 Compliance Gate → Run workflow

## Full platform

[seirios.xyz](https://seirios.xyz) · info@seirios.xyz
