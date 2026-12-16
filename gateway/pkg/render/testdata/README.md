# Renderer fixtures

Each JSON file is a synthetic request. Its matching `.golden` file is based
on stdout of the reference bridge at commit
`4e0ac9fb5f2a58c648aeec8867310c8563827961`, captured before its removal.
Only the 1.14 results in `policy` and `compat` have been amended to use
named HTTP clients for remote rule sets. The earlier versions are unchanged.
The test compares the entire response as bytes, including metadata, key order,
indentation, escaping and trailing newlines. Do not regenerate expected output
from the implementation under test.

| Fixture | Coverage |
| --- | --- |
| single | Single job, inline routes, default probe, bootstrap DNS |
| policy | Multi-client batch, version gates, sources, groups, URL precedence and client routes |
| empty | No proxies, missing fields, remote access disabled or absent |
| nodes | Protocol conversion, detours, overlay, plugin options, Surge sections |
| device | Base versus device jobs, WireGuard, both clients, remote names and fallback collisions |
| server, server_cross | Both certificate modes and kernel versions, three protocols, both ACL scopes, takeover, QUIC capability |
| compat | Legacy, 1.12 and 1.14 adapters, DNS evaluation, optimistic cache, TUN and TProxy |
| filters | Anchored lookaheads, cyclic groups, numeric key order and Surge source overrides |
