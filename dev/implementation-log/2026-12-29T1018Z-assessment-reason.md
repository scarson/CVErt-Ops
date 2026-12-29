# api: explain unassessed versions in checks, alerts and messages

## What was done

Added version_not_assessed to the HTTP and MCP vocabularies, generated clients, notification copy and matched item display.

## Decisions

The CLI accepts the reason through its generated types. Notification and web labels distinguish an unassessed release line from other undecided matches.

## Quality checks

Reproduced missing enums, the CLI warning and generic labels. Focused API, CLI, MCP, generated client, notification and RuleMatches tests passed.
