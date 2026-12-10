---
github.com/tempoxyz/tempo-go: patch
---

Removed the RPC URL's path and query, which may hold an API key, from `pkg/client` errors. Transport errors still wrap a `*url.Error`, now naming only the URL's scheme and host, so `errors.Is` and `errors.As` still find the `*url.Error`, a `net.Error` and causes such as `context.DeadlineExceeded`.
