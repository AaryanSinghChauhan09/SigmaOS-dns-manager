# SigmaOS-dns-manager

DNS resolver configuration and caching for SigmaOS.

## Features

- **Upstream Servers**: Priority-ordered resolvers with transport selection
- **Transports**: Plain, DNS-over-TLS, DNS-over-HTTPS, DNS-over-QUIC
- **Per-Server Stats**: Query counts, failures, average latency
- **Response Cache**: TTL-aware cache with hit/miss statistics and eviction
- **Search Domains**: Unqualified name resolution support
- **DNSSEC Toggle**: Global DNSSEC validation flag
- **JSON Persistence**: `$XDG_STATE_HOME/sigmaos/dns-manager.json`

## CLI

```
sigmaos-dns-manager servers
sigmaos-dns-manager add-server <addr> <plain|dot|doh|doq>
sigmaos-dns-manager remove-server <addr>
sigmaos-dns-manager resolve <name> <type>
sigmaos-dns-manager cache <name> <type> <ttl> <data...>
sigmaos-dns-manager flush
sigmaos-dns-manager search-domain <domain>
sigmaos-dns-manager stats
sigmaos-dns-manager path
```

## Build & Test

```sh
cargo build
cargo test
```

## What's next

- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS-network-config](https://github.com/AaryanSinghChauhan09/SigmaOS-network-config) — SigmaOS network configuration for hosts, DNS, and network interfaces
- [SigmaOS-web-proxy](https://github.com/AaryanSinghChauhan09/SigmaOS-web-proxy) — SigmaOS web proxy manager
