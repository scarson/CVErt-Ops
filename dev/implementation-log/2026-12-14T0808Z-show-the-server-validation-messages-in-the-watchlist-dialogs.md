# Show the server's validation messages in the watchlist dialogs

The API answers a validation failure with `detail: "validation failed"` and
puts what is wrong in `errors[].message` (`writeProblemWithErrors` in
`internal/api/contract.go`). `AddItemDialog` and `CreateWatchlistDialog`
showed only `detail`, so a too-long package name was reported as "validation
failed".

Both dialogs now show the messages, joined with "; ", and fall back to
`detail` and then to their fixed text. `||` rather than `??`, so an empty
`errors` array or an empty `detail` still produces a message.

The `AddItemDialog` spec had passed because its 422 fixture put the message
in `detail`, a shape the server does not send. The fixture now copies the
server's. The three tests that describe the new behaviour failed with
"validation failed" before the change.

In `AddItemDialog` the form cannot stop an over-long package name or
namespace, so those messages reach users. `CreateWatchlistDialog` blocks an
empty name, the one field the create handler validates, so its path is the
same handling kept consistent rather than a case a user is likely to meet.
