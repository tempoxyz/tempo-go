---
github.com/tempoxyz/tempo-go: patch
---

Switched the docs, examples, and testnet integration tests from the AlphaUSD, BetaUSD, and ThetaUSD test tokens to pathUSD and OUSD, which the testnet faucet funds. The fee payer example reads its token from `TOKEN_ADDRESS` and still accepts the old `ALPHAUSD_ADDRESS`.
