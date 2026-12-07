# AGENTS.md

A configurable OpenID Provider golang library.

## Code style

- No dummy comments: don't add a comment that just restates what the code already says. Only comment a genuinely non-obvious invariant, constraint, or workaround.
- No dummy helpers: don't wrap small, single-use logic in a helper function just to name it. Only extract a helper when it's reused elsewhere or removes real complexity from the caller.

## Errors

- Return a `goidc.Error` when the failure is the caller's fault (bad request, client metadata, entity statement, policy...). Any other error becomes a 500.
- Set the code once, where the failure is detected. Context-free helpers may return plain errors; their package's entry point wraps them. Callers just `return err`.
- Don't wrap an error that may already contain a `goidc.Error` (it hides the inner code) or a server fault (it turns a 500 into a 4xx). If a different code is really needed, add a comment explaining why.
- Map `goidc.ErrNotFound` to the right code at the direct call site.
- Don't expose error details. Keep the description a fixed string (e.g. "invalid trust chain"), with no formatted values. Put the details in the wrapped error with `goidc.WrapError`; it's logged, not returned.
