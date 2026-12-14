# Show server messages only for 422 responses

Review of the watchlist dialog fix found that it showed `errors[].message` for
every status. On a 400, `writeBodyDecodeFailure` (`internal/api/contract.go`)
puts the Go decoder's error there, which names types and JSON paths. Both
dialogs now read `errors[]` only on a 422, whose messages the handlers write
for users, and show `detail` otherwise.

Two cases per dialog cover it: a 400 with a decoder message, and a 422 with an
empty `errors` array. The multiple-message fixture gives each message its own
location and says that the handler sends one at a time.

Whole web suite: 683 pass, 6 cases more than before the dialog work.
