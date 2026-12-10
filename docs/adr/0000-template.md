# ADR 0000: (Title: the decision in one line)

Date: YYYY-MM-DD / Status: Proposed / Accepted / On hold

> [Template] How to write an ADR
> - Write ADRs (and all other project documentation) in English.
> - An ADR records **only decisions that are currently in effect**. When a decision changes, rewrite its ADR. Leave the history to git.
> - One decision per ADR. Refer to related ADRs by number.
> - Keep anything not yet decided under "Open questions", and move it into the body once it is decided.

## Context

Why a decision is needed. What the constraints are.

## Decision

What was decided.

If it handles secrets or strong privileges, add a table of who can read (or use) them and whether a record is kept.

| Target | Access path | Record |
|---|---|---|
| (e.g. local token file) | (e.g. metadata read only, to determine status) | (e.g. token values never appear in logs or output) |

## Alternatives not taken

The options not chosen, and why.

## Consequences

What changes because of this decision: other ADRs, code, operations, distribution.

## Open questions

What is not decided yet.
