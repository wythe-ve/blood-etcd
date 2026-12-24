<p align="center"><img src="logo.svg" width="112" alt="A ruby drop built from three stacked revisions"></p>
<h1 align="center">blood-etcd</h1>
<p align="center">An etcd v3 key-value client for <a href="https://github.com/anomalyco/blood">Blood</a>.</p>
<p align="center"><a href="https://github.com/wythe-ve/blood-etcd/actions/workflows/ci.yml"><img src="https://github.com/wythe-ve/blood-etcd/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a> <a href="https://github.com/wythe-ve/blood-etcd/releases/latest"><img src="https://img.shields.io/github/v/release/wythe-ve/blood-etcd?color=c31a50" alt="Latest release"></a> <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-555" alt="MIT license"></a></p>

Write a transaction once. Run it against etcd over mutual TLS, test it in memory, or rehearse it on an isolated snapshot of real keys.

```blood
namespace example

test "advance a job only if the observed state is still current" {
    provide { etcd.Etcd.Memory } {
        let key = "jobs/demo"
        let .Vacant(free) = etcd.entry(key)? else { assert false; return }
        assert free.insert(b"queued")?.succeeded

        let .Occupied(job) = etcd.entry(key)? else { assert false; return }
        assert std.bytes.eq(job.get().value.view_of(), b"queued")
        assert job.replace(b"running")?.succeeded
        assert !job.delete()?.succeeded
    }
}
```

## Try it

Use Linux with [Blood 0.0.21](https://github.com/anomalyco/blood/releases/tag/v0.0.21), Clang 16+ and OpenSSL development headers (`libssl-dev` on Debian). No server or certificates needed for the in-memory examples.

```sh
git clone --branch v0.4.0 https://github.com/wythe-ve/blood-etcd.git
cd blood-etcd/examples
blood pkg lock
blood run
blood test
```

**Adding it to your project?** Copy `deps` and `grants` from the [example manifest](examples/package.blood) into `package.blood`, then run `blood pkg lock`. In a workspace, put the grants in `workspace.blood`. The package and namespace are both `etcd`.

## Connect to etcd

From `examples/`, pass an HTTPS endpoint, a key and a directory containing `ca.crt`, `client.crt` and an unencrypted `client.key` in PEM format. The [live example](examples/main.blood) only reads the key and prints its revision and size, never its value.

```sh
blood run -- https://127.0.0.1:2379 demo/color /path/to/certs
```

`etcd.Etcd.Live` checks the server’s DNS or IP subject alternative name. Set `TlsConfig.expected_cluster_id` to require a known cluster; otherwise the first connection pins the cluster ID across reconnects. The default RPC timeout is 5 seconds.

Each unavailable read RPC gets one extra attempt within the original deadline. Set `TlsConfig.read_retries` to `0` to disable retries. Writes are never replayed automatically.

`TlsConfig.max_send_message_bytes` and `max_recv_message_bytes` default to 4 MiB each. Raise both for larger messages, including protobuf overhead. The server’s own request limit still applies.

## Choose the operation

| Goal | API |
| --- | --- |
| Distinguish a missing key from an empty value | `etcd.get(key)` returns `Option<KeyValue>` |
| Write, create only if absent, or delete | `etcd.put`, `etcd.create`, `etcd.delete` |
| Update only if the key hasn't changed | `etcd.replace(key, row.mod_revision, value)` |
| Decide from the current value or absence | `etcd.entry(key)` returns `Occupied` or `Vacant` |
| Guard several changes atomically | `etcd.EtcdWrite.txn([observed.compare()], ops)` |
| Page through a prefix | `etcd.EtcdRead.get_page(prefix, cursor, limit)` |
| Read multiple ranges at one revision | `etcd.EtcdRead.snapshot(checks, reads)` |
| Try changes without writing back | [`etcd.capture` and `etcd.Rehearsal.load`](examples/example_tests.blood) |

An entry is a snapshot, not a lock. `entry` reads once; `get()` on an occupied entry borrows that snapshot. Use it with the same store. `insert` requires absence at commit time; `replace` and `delete` require the observed modification revision. `compare()` supplies the same guard for a transaction without another read.

A failed comparison returns `succeeded: false` and applies nothing. If `EtcdError.ambiguous` is true, the server **may have committed**. Read back the relevant state before retrying.

Each page uses one revision across its internal requests. Separate page calls can see newer writes. Cursors take a suffix relative to the prefix: `.First`, `.After("a")` or `.Before("z")`.

**Scope:** one endpoint, UTF-8 keys and binary values. Transactions contain either reads or mutations. The memory provider models KV behavior, not Raft. No watches, leases, endpoint discovery or automatic failover.

**Testing limits:** `etcd.Etcd.Memory` defaults to 128 operations and 1.5 MiB per encoded transaction request. Use `etcd.Rehearsal.set_limits(etcd.MemoryLimits { max_txn_ops: 256, max_request_bytes: 8_388_608 })` to model a different cluster. Server-side metadata and storage quotas are not simulated.

## Why C?

Mutual TLS requires the client to present its own certificate. [Blood 0.0.21’s TLS library](https://github.com/anomalyco/blood/blob/v0.0.21/pkg/tls/README.md) can verify the server but cannot authenticate the client with a certificate. Its authors also describe it as unaudited and advise against production use.

The [C transport](c/etcd_tls.c) uses Linux sockets and OpenSSL for mutual TLS and HTTP/2 negotiation via ALPN. Blood implements the etcd protocol, transactions and [memory backend](src/memory.blood).

## Verify

From the repository root, run `blood pkg fetch`, `blood check`, `blood lint src/` and `blood test`. With Python 3.11+, OpenSSL, `etcd` and `etcdctl` on `PATH`, run the [TLS peer tests](c/tls_peer.py) and a disposable loopback cluster:

```sh
python3 -B c/tls_peer.py
python3 -B integration/live.py
python3 -B integration/compat.py
```

[MIT license](LICENSE) · [Report an issue](https://github.com/wythe-ve/blood-etcd/issues)
