# LoginView first-render test comment

## What changed

- The comment in the LoginView test "never renders the password form while the sign-in is being restored" said the assertion runs before the mount hook. `onMounted` runs inside `mount()`, so the hook has run; what has not run is the re-render its state change schedules. The comment now says that. The assertion is unchanged.

## Checks

Comment only; no tests run for this commit.
