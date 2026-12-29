# test(api): set the lockout timestamp with the clock that measures it

## What was done

The lockout test supplies the timestamp from the Go process. The response assertion and production behavior are unchanged.

## Decisions

A database clock slightly ahead of the handler leaves a fraction over 360 seconds. Retry-After rounds up, producing 361 even though the test expects at most 360.

## Quality checks

TestLogin_LockedAccountSaysHowLongToWait failed 10 of 10 times against Docker before the change and passed 10 of 10 afterward.
