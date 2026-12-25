# Benchmarks

Measured on 2026-12-25 with `make bench`, one run.

| Operation | Median | 99th percentile |
|---|---|---|
| Issue an access token (refresh grant) | 2.2 ms | 3.3 ms |
| Delegate to a sub-agent (hand-off and redemption, two requests) | 4.8 ms | 7.2 ms |
| Read call on the MCP server with every check | 2.4 ms | 3.1 ms |
| Revocation until confirmed, no calls running | 3.0 ms | 3.3 ms |
| Revocation until confirmed, 8 agents' calls writing without pause | 7.0 ms | 10.0 ms |

Checking a token's signature and claims alone, with keys cached, took 0.05 ms on
average. The rest of a read call is mainly the live check with the authorization
server, the DPoP proofs and the databases.

**Method.** 300 samples per row. "Until confirmed" runs from the start of the
revocation to the MCP server's confirmation that nothing can be saved any more,
as recorded by the authorization server. The other rows are timed at the client
and include its signing work.

**Hardware.** Apple M3 Pro with 18 GB of memory, macOS 27.2.1. PostgreSQL 18 with
default durability, in Docker Desktop with 8 CPUs. Go 1.27.5.

**Read these numbers with care.** Client, servers and database shared one laptop
that was also running other programs (load average about 5). There was no real
network and no TLS. Disk flushes inside Docker Desktop can be faster than on a
server. With 300 samples, the 99th percentile rests on the three slowest. This is
not a load test, and it says nothing about the case where the message gets lost:
there the limit is 10 seconds by design, not by measurement.
