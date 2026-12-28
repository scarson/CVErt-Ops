# Text From Outside in the Logs

CodeQL scans only `main`, so the promotion of `dev` was the first scan of a month of work. Its log-injection alerts led to these rules.

- **No terminal control characters:** slog's text handler quotes them, but its JSON handler escapes only those below U+0020, U+2028 and U+2029. `logpkg.EscapeJSON` writes the others (DEL, C1 and bidirectional controls, other Cf characters) as JSON escapes, so a record decodes to the same value. CodeQL does not know this function and still reports the lines.
- **Request IDs:** a caller's `X-Request-Id` is on every record of the request, so it is taken only up to 256 bytes of printable ASCII. Otherwise the server makes one, as it does for an ID that holds a credential (`filterRequestID`).
- **SCIM:** the ignored operations of a PATCH make one record with their number and the first path, and an unsupported attribute in a group filter makes one, not one per group. Both texts are cut to 300 bytes, longer than the enterprise extension's attribute names.
- **GitHub sign-in:** the account is read with the token just issued and no refresh. The error of a refused refresh holds the token endpoint's whole answer.
- **Security events that cannot be stored:** their details are logged as JSON in the text format too, so a value cannot look like another detail.

Quality: each test failed before its fix; full Go suite and lint pass.
