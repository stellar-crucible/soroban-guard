# Summary

[Introduction](index.md)
[Getting Started](getting-started.md)
[Configuration & Suppressions](configuration.md)
[Real-World Audit Walkthrough](walkthrough.md)
[End-to-End Triad Tutorial](triad-tutorial.md)
[Integration with soroban-testkit](integration-with-testkit.md)

# Security Rules
- [SG-AUTH-001: Missing Authentication](rules/auth.md)
- [SG-STOR-001: Temporary Storage Hazard](rules/storage.md)
- [SG-REENT-001: State Mutation After Call](rules/reentrancy.md)
- [SG-ARITH-001: Unscaled Division Precision Loss](rules/arithmetic.md)
- [SG-ARITH-002: Division Before Multiplication](rules/arith_order.md)
- [SG-UPG-001: Unprotected Contract Upgrade](rules/upgrade.md)
- [SG-TTL-001: Missing TTL Extension](rules/ttl.md)
- [SG-MINT-001: Unbounded Minting Routine](rules/mint.md)
- [SG-AUTH-002: Cross-Contract Auth Propagation](rules/auth_prop.md)
- [SG-DATA-001: Unbounded State Growth](rules/unbounded_data.md)
- [SG-EVENT-001: Missing Event Emission](rules/events.md)
- [SG-INIT-001: Re-initializable Entrypoint](rules/init.md)
- [SG-PANIC-001: Unchecked unwrap/expect](rules/panic.md)
- [SG-TAINT-001: Untrusted Address Taint Flow](rules/taint.md)
