# The documentation command tests read a CRLF checkout

`TestDocsComposeCommands` (`docker/compose_test.go`) and
`TestDocsAdminCommandsWork` (`internal/api/docs_admin_commands_test.go`)
failed on a Windows checkout and passed on Linux.

## Cause

Both tests join a command that a backslash continues on the next line by
replacing backslash and LF with a space. The ten Markdown files under
`docs/deployment` are LF in git and CRLF in a checkout with
`core.autocrlf=true`, so the text holds backslash, CR, LF and nothing was
joined. The Compose test then read only the first line of each continued command and
reported `--env-file .env` missing. The admin test found 5 commands instead of
at least 10.

## Change

Each test turns CRLF into LF where it reads the file. A `.gitattributes` rule
was not used: these files are read by people and by the two tests, and no build
embeds them, unlike `docs/agents.md` and the email templates. A rule also leaves
files that are already checked out as they are.

## Checks

Logs: `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-25/runs/api/`
(`docs-compose-*`, `docs-admin-*`), all on a Windows checkout with the documents
in CRLF.

- Before: both fail. After: both pass. One case each, same names.
- Break, on the second line of a continued command, so that it also shows the
  line is joined: `--env-file .env` removed from the build command in
  `upgrading.md` fails the Compose test on that command only; `/resume` changed
  to `/resumed` in `runbooks/feed-failure.md` fails the admin test on that
  command only, with 404.
- `golangci-lint` on both packages: 0 issues.
