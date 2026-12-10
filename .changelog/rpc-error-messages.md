---
github.com/tempoxyz/tempo-go: patch
---

Removed the RPC URL, which may hold an API key in its path or query, from `pkg/client` errors. Transport errors now wrap the underlying error with the request operation instead of a `*url.Error`, so `errors.Is` and `errors.As` still find causes such as `context.DeadlineExceeded` or a `net.Error` timeout.
