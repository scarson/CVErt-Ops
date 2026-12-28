# Feed Credentials Stay on the Feed's Origin

- A generic feed that sends a credential requests pages only on the origin (scheme, host and port) of its configured URL. A next link or a redirect elsewhere fails the run with an error that names the origin. Go's client drops only the `Authorization` header on a redirect to another host, not a header the operator named. The NVD adapter follows the same redirect rule when it has a key (`feed.RedirectOnOrigin`).
- A stored next page on another origin, from before the operator changed the URL or added a credential, is dropped with a warning and the feed starts from its first page. An error would repeat on every run.
- A feed without a credential can still link and redirect to other hosts. The feed client refuses private addresses either way.
- A relative next link, which RFC 8288 allows, is resolved against the page that holds it, after any redirect.
- The errors of a page name its address without a password and only the start of a long one.
- The GHSA adapter takes only the cursor from its next link, so it needs no such rule.

Quality: the tests failed before the fix; full Go suite and lint pass.
