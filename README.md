<p align="center"><img src="logo.svg" width="112" alt="A ruby drop built from three stacked revisions"></p>
<h1 align="center">blood-etcd</h1>
<p align="center">An etcd v3 key-value client for <a href="https://github.com/anomalyco/blood">Blood</a>.</p>

Run the same transactions against a live cluster or an in-memory store. Read a prefix at one revision, compare keys before writing, or capture a snapshot to rehearse changes without touching the source.

## Install

Use **Blood 0.0.21** on Linux with Clang and OpenSSL development headers (`libssl-dev` on Debian). Add the dependency and grants below to `package.blood`, then run `blood pkg lock`. In a workspace, put the grants in `workspace.blood`.

<details>
<summary>Complete example manifest for v0.1.0</summary>

```blood
Package {
    name: "example"
    toolchain: "0.0.21"
    deps: [
        Dep { name: "etcd", source: .Git { url: "https://github.com/wythe-ve/blood-etcd.git", tag: "v0.1.0" }, caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler], allow_ffi: true }
    ]
    grants: [
        Grant { via: ["etcd", "grpc"], caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler] }
        Grant { via: ["etcd", "http"], caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler] }
        Grant { via: ["etcd", "http", "schedule"], caps: [.Clock] }
        Grant { via: ["etcd", "http", "tls"], caps: [.Fs] }
        Grant { via: ["etcd", "http", "tls.io"], caps: [.Fs, .Net] }
    ]
}
```

</details>

## Create a key only if it’s absent

Save as `example_tests.blood` and run `blood test`. No server or certificates required.

```blood
namespace example

test "one transaction creates a key only once" {
    provide { etcd.Etcd.Memory } {
        let key = std.bytes.of_str("demo/key")
        let checks = [etcd.pb.Compare { key: key.clone(), target: .Version(0) }]
        let writes = [etcd.pb.TxnOp.Put { key, value: std.bytes.of_str("hello") }]
        assert etcd.EtcdWrite.txn(checks, writes)?.succeeded
        assert !etcd.EtcdWrite.txn(checks, writes)?.succeeded
        let row = etcd.EtcdRead.get("demo/key")?
        assert etcd.pb.bytes_to_str(row.kvs[0].value.view_of())? == "hello"
    }
}
```

A version of zero means the key is absent. The second transaction returns `succeeded: false` rather than overwriting the value.

To check a live endpoint, use the TLS provider and verify that the server identifies its cluster:

```blood
test "connect to etcd" {
    provide { std.sys.Clock.Live, etcd.tls.TlsSys, etcd.Etcd.Live } {
        etcd.EtcdLiveCtrl.configure("https://127.0.0.1:2379", etcd.TlsConfig {})
        etcd.EtcdLiveCtrl.connect_now()?
        assert etcd.EtcdLiveCtrl.cluster_id() is .Some(_)
    }
}
```

The defaults read `ca.crt`, `client.crt` and `client.key` from the working directory. If a write returns `EtcdError.ambiguous`, it may have committed. Check the stored state before retrying.

## Why C?

`blood-etcd` requires mutual TLS: the client verifies the server **and presents its own certificate**. [Blood 0.0.21’s TLS library](https://github.com/anomalyco/blood/blob/v0.0.21/pkg/tls/README.md) verifies server certificates but doesn’t support client certificate authentication. Its authors also describe it as unaudited and advise against production use.

The [C transport](c/etcd_tls.c) uses OpenSSL for mutual TLS and HTTP/2 negotiation via ALPN over Linux sockets. Blood implements the etcd protocol, transactions and [in-memory backend](src/memory.blood).
