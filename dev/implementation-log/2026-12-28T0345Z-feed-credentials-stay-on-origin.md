# Feed Credentials Stay on the Feed's Origin

- A generic feed that sends a credential refuses a next link or a redirect to another scheme, host or port, and the run fails with an error that names both addresses. Go's client drops only the `Authorization` header on a redirect to another host, not a header the operator named.
- A feed without a credential can still link and redirect to other hosts. The feed client refuses private addresses either way.
- A relative next link, which RFC 8288 allows, is resolved against the page that holds it.
- The GHSA adapter takes only the cursor from its next link, so it needs no such rule.

Quality: the tests failed before the fix; full Go suite and lint pass.
