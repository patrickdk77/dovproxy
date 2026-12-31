# dovproxy

dovproxy is a proxy for Dovecot 2.4. It sits in front of Dovecot backends and handles the client side of IMAP, POP3, ManageSieve and submission: TLS, STARTTLS, the PROXY protocol and the login. It also takes LMTP deliveries and hands each recipient to that user's backend, proxies doveadm commands to the backends, and runs doveadm commands on a schedule. Every login goes to Dovecot's own auth service over the auth-client protocol, so any mechanism Dovecot supports works. After a login, dovproxy logs in to the user's backend as a master user and passes the session through.

It reads its listeners, certificates and TLS settings from dovecot.conf by running `doveconf`, and makes its TLS decisions through OpenSSL 3.5, the library Dovecot links. Settings Dovecot doesn't know go in `dovproxy.yaml`.

What it does now:

- static backends, with a routing file that maps users to backends
- a cluster of proxies, set up in the `cluster` block of `dovproxy.yaml`, that keeps every user's backend in a Raft group, so every proxy sends a user to the same backend; a proxy that loses the cluster stops starting sessions
- an LMTP front end, when dovecot.conf's `protocols` lists `lmtp` and `service lmtp` has an `inet_listener`, which looks each recipient up over the auth-userdb socket and delivers to that recipient's backend
- a submission front end in three modes, set in the `submission` block of `dovproxy.yaml`: `backend` passes the session to the backend's submission service, and `dovecot` and `own` relay the mail themselves
- a doveadm proxy for doveadm's TCP protocol and HTTP API, set in the `doveadm` block, which runs a command for one user on that user's backend and a command for many users on each one's backend
- scheduled jobs that run a doveadm command for the users that match a mask, set in the `jobs` block
- `dovproxyctl`, a CLI for the admin API on the admin port
- an auth cache and a session cache for chosen source networks, so a webmail client that logs in and out on every page reuses a parked backend connection
- Prometheus metrics on the admin port, and a Grafana dashboard in `deploy/grafana`
- `/readyz` and `/healthz` on the admin port, and a drain on SIGTERM
- `dovproxy replicate`, which keeps one storage server's mail in sync with a mirror using Dovecot events and `doveadm sync`, set up in the `replicate` block of `dovproxy.yaml`
- login bans for users and address ranges that fail logins, and for ranges whose connections never log in, set in the `bans` block

## Build

dovproxy links OpenSSL 3.5 and zlib through cgo. `make build` builds `bin/dovproxy` in a `golang:1.27-alpine3.25` container, the Alpine release the Dovecot image uses.

The build patches crypto/tls in Go 1.27 to list ML-DSA in signature_algorithms_cert again, which Go 1.27.4 dropped for https://go.dev/issue/82536. Backends with ML-DSA certificates refuse a client without it, so a dovproxy built with stock Go 1.27.4 and later 1.27 releases can't reach them.

On every Go version the build also patches crypto/tls with `scripts/go-tls13-suites.diff`, so a program can choose its TLS 1.3 suites. Stock Go ignores TLS 1.3 suites in `Config.CipherSuites`. With the patch, when the list holds any, a TLS 1.3 client offers only those, in that order, and a TLS 1.3 server picks the first of them that the client offers. A list without one works as in stock Go. `scripts/go-patch.sh` applies the patch, prints one line when the toolchain has it already, and fails the build when it fits in neither direction.

dovproxy uses the patch on the side that faces mail clients, so a TLS 1.3 handshake gets the suite Dovecot would pick. OpenSSL already runs on every ClientHello, as Dovecot's login process would, and the suite it picks there is the only TLS 1.3 suite the handshake may use. That suite follows `ssl_cipher_suites`, `ssl_server_prefer_ciphers` and an SNI switch the way Dovecot's does. When OpenSSL picks one Go doesn't have, such as TLS_AES_128_CCM_SHA256, dovproxy fails the handshake where Dovecot would complete it. An `ssl_cipher_suites` with none of TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384 and TLS_CHACHA20_POLY1305_SHA256 fails the load. At its first TLS context dovproxy checks that its own crypto/tls has the patch. In a binary built without it, a list that leaves out any of the three fails the load, as it did before the patch.

The links dovproxy runs itself keep Go's default suites: to the backends, between the proxies, from the fence agents and between the replicators. They offer the SecP384r1MLKEM1024 and MLKEM1024 key exchanges. So a CNSA 2.0 peer, one that offers only MLKEM1024 and TLS_AES_256_GCM_SHA384, connects, and nothing asks those choices of the other peers. The Valkey client is the one exception and keeps Go's default key exchanges.

The Dockerfile builds an image that holds only the binary. It runs inside the Dovecot image, which has doveconf and the libraries it links. `make image` builds it from git tag `v<version>` with `git archive`, so uncommitted changes never get in, and labels it with the version and the tag's commit. `make push` builds it and pushes it:

```
git tag v1.2.3
make push VERSION=1.2.3 IMAGE=registry.example.com/dovproxy
```

`REF=<ref>` builds from another git ref instead of the tag.

Each release has a static binary for linux/amd64 and linux/arm64 on the releases page. It can't load OpenSSL provider modules, so an `ssl_crypto_device` such as `legacy` needs the binary from the image.

## Test

`make test` runs go vet and the unit tests with the race detector in the same container. `CGO_CPUS` picks the CPUs the container may use.

The Valkey store's tests need a real Valkey. `DOVPROXY_TEST_VALKEY` names a standalone one with exactly one replica. One test detaches that replica with `REPLICAOF NO ONE`, then points it back at the `DOVPROXY_TEST_VALKEY` address, which the replica must reach. The test reaches the replica at the address the primary's `ROLE` reply lists, and skips if nothing answers there. `DOVPROXY_TEST_VALKEY_CLUSTER` names a one-node cluster that holds every slot and has no replica. `DOVPROXY_TEST_VALKEY_TLS` names one that takes only TLS and requires a client certificate, and `DOVPROXY_TEST_VALKEY_TLS_DIR` a directory inside the repository with its `ca.crt`, a `client.crt` and `client.key` from that CA, and an unrelated CA as `other.crt`. `DOVPROXY_TEST_VALKEY_MOVE` names a Valkey cluster of two primaries as `<first>,<second>`. The first holds every slot and has one replica. The second holds no slot and has no replica. Start both with `cluster-allow-replica-migration no`, so the second stays a primary when the test hands its slot back. `DOVPROXY_TEST_VALKEY_SENTINEL` names one sentinel with quorum 1, and `DOVPROXY_TEST_VALKEY_SENTINEL_SET` the set it watches, a primary with one replica. `DOVPROXY_TEST_VALKEY_SENTINEL_PASSWORD` is the sentinel's password and `DOVPROXY_TEST_VALKEY_SENTINEL_DATA_PASSWORD` the one the primary and the replica share, which must be different. These tests fail the set over and change both passwords, then set the old passwords back. One removes the set from the sentinel and adds it again with only its address, quorum 1 and `auth-pass`, so the set loses its other settings. A test whose variable is unset skips. `make test` passes none of them, so run them with `sh scripts/cgo.sh env DOVPROXY_TEST_VALKEY=<host:port> ... go test -run Valkey ./internal/cluster/`. The bans' Valkey tests, `-run BansValkey`, read `DOVPROXY_TEST_VALKEY`, `DOVPROXY_TEST_VALKEY_CLUSTER` and the Sentinel variables, and need no replica on `DOVPROXY_TEST_VALKEY`. The tests of the client the Raft store and the bans share run with `-run ValkeyShared|ValkeySentinelShared`.

## Run

```
dovproxy proxy -config /etc/dovproxy/dovproxy.yaml
dovproxy config -config /etc/dovproxy/dovproxy.yaml
dovproxy replicate -config /etc/dovproxy/dovproxy.yaml
dovproxyctl status
```

`dovproxyctl` is the same binary under another name; `dovproxy ctl` does the same. It talks to `http://127.0.0.1:8080` unless `-server` names another proxy, and sends the token from `-token-file`, `/etc/dovproxy/admin-token` by default. `dovproxyctl -h` lists its commands.

`dovproxy config` loads the config and doveconf and prints what the proxy would use.

A small `dovproxy.yaml`:

```yaml
dovecot:
  config: /etc/dovecot/dovecot.conf
  auth:
    client_socket: /run/dovecot-auth/auth-client
    userdb_socket: /run/dovecot-auth/auth-userdb
    master_socket: /run/dovecot-auth/auth-master
backend:
  static:
    - id: mail1
      address: 192.0.2.11
  master:
    user: dovproxy
    password_file: /etc/dovproxy/master-password
routing:
  file: /etc/dovproxy/routes.yaml
admin:
  listen: ":8080"
```

dovproxy talks to auth the way a Dovecot login process does. `client_socket` must be an auth listener of `type = login`. After each login dovproxy sends a REQUEST for it to `master_socket`, a listener of `type = master`, and takes the user's userdb fields from the reply, as Dovecot's post-login process does. Auth keeps no request for a passdb reply with `proxy`. If that reply has no host, or its host is a backend, dovproxy looks the user up over `userdb_socket`, a `type = userdb` listener, as LMTP and doveadm do. It does the same for every login when `master_socket` is `""`. A `proxy` reply to a host outside the backends goes on its passdb fields alone. The auth cache never stores a reply with `proxy`, so each such login goes to auth. `userdb_socket` also serves a destuser's own fields and user imports. A login routes by the user name the userdb reply gives, which a userdb can change with its `user` field.

```
service auth {
  unix_listener /run/dovecot-auth/auth-client {
    type = login
    mode = 0666
  }
  unix_listener /run/dovecot-auth/auth-master {
    type = master
    group = nobody
    mode = 0660
  }
}
```

The routing file maps users to backend IDs. `"*": mail1` sends every user to `mail1`.

A cluster replaces the routing file. Each proxy lists the same peers, and its own `cluster.id`, which defaults to the first label of the host name, must be one of them. `bootstrap` names the first voters:

```yaml
cluster:
  raft:
    bootstrap: [proxy1, proxy2, proxy3]
    peers:
      - id: proxy1
        address: 192.0.2.21:7000
      - id: proxy2
        address: 192.0.2.22:7000
      - id: proxy3
        address: 192.0.2.23:7000
  tls:
    ca_file: /etc/dovproxy/cluster-ca.pem
    cert_file: /etc/dovproxy/cluster.pem
    key_file: /etc/dovproxy/cluster.key
admin:
  listen: ":8080"
  token_file: /etc/dovproxy/admin-token
```

A proxy that starts with no Raft state bootstraps a cluster only when `bootstrap` names it. It first asks every peer it knows whether it has Raft state, and bootstraps only once every one of them has answered that it has none. A peer that doesn't answer keeps it waiting, whether `bootstrap` names that peer or not, and the proxy asks again every 2 seconds. Every other proxy waits until the leader adds it, so a proxy added to the lists later joins the running cluster. Give every proxy the same `bootstrap` when the cluster first starts. Two proxies with different lists that start together can each bootstrap a cluster of their own.

`bootstrap` names at most `voters` proxies. To lower `voters` below the length of the list, drop IDs from `bootstrap` in the same change. Once the cluster runs, that is safe. The list matters only to a proxy that starts with no Raft state, and that proxy still waits for an answer from every peer it knows.

The proxies talk to each other over mutual TLS. Each one needs a certificate that chains to `ca_file`, and one certificate can serve them all. Any certificate that CA signs is a full peer and can change assignments, import users and remove peers without the admin token, so use a CA that signs nothing else. The proxies reload when the three files change. Their TLS offers the SecP384r1MLKEM1024 and MLKEM1024 key exchanges with Go's default suites. Two proxies of this version agree on SecP384r1MLKEM1024 with no HelloRetryRequest, and so does a proxy of v0.3.2, which offers only that one, as a client and as a server. A CNSA 2.0 peer, with only MLKEM1024, only TLS_AES_256_GCM_SHA384 and an ML-DSA-87 certificate, gets those in either role. The fence agents and the replicators offer the same.

With `cluster.raft.dns` instead of the list, the peers are the `_raft._tcp` SRV records of that name, and each peer's ID is the first label of its target. A proxy then bootstraps only once the records list every ID in `bootstrap` and every proxy the records list has answered. A stale record, one whose proxy is gone, keeps a new cluster from bootstrapping until the record goes.

The first time a user logs in, the leader picks a backend by weighted rendezvous hashing over the backends it reaches. `weight` on a backend entry sets its share, 1 by default. `dovproxyctl user import` assigns existing users to a backend before their first login. It commits them 2,000 to a Raft command. With `-userdb` the proxy commits each 2,000 users as the listing delivers them, so it never holds the whole list. If a command fails, the reply says how many users the import assigned before the failure. Those users keep their backend, and a second run counts them as already assigned. `dovproxyctl user assign` refuses a user who already has another backend. `user import -userdb` lists the users through `dovecot.auth.userdb_socket`, and Dovecot refuses that listing on a socket with mode 0666 unless dovproxy's uid or gid owns the socket. Give the `auth-userdb` listener a `group` that matches dovproxy's gid and mode 0660.

Each backend needs a master passdb that accepts the proxy's master user from the proxies' addresses. The proxies' addresses also go in the backend's `login_trusted_networks`, so the backend logs the client's address instead of the proxy's.

With `backend.tls`, dovproxy starts TLS on every connection it opens to a backend, right after the TCP connect, on the port it uses without TLS. That covers IMAP, POP3 and ManageSieve sessions, parked session-cache connections, LMTP, submission in `backend` mode, the doveadm TCP and HTTP clients and the banner probes, for backends from `backend.static`, `backend.dns` and `dovproxyctl backend add`. A backend whose ID is in `plaintext` stays plaintext.

```yaml
backend:
  tls:
    ca_file: /etc/dovproxy/backend-ca.crt
    plaintext: [mail0]
```

dovproxy trusts only the certificates in `ca_file`, never the system roots. It sends the backend ID as SNI, checks the certificate for that ID as a DNS name and requires TLS 1.3. It offers the SecP384r1MLKEM1024 and MLKEM1024 key exchanges with Go's default suites. A backend that takes only MLKEM1024 and TLS_AES_256_GCM_SHA384, as a CNSA 2.0 server does, gets those. A backend ID that is an IP address gets no SNI, and its certificate must hold that address as an IP address SAN. A `tls` block without `ca_file` fails the load, and so does a `ca_file` with no PEM certificate. A reload, on SIGHUP or when dovproxy.yaml changes, reads `ca_file` again and applies a changed `backend.tls` to new connections. Open connections keep what they have. dovproxy treats a failed handshake as a failed connect. The banner probe fails, and the log lines of sessions, LMTP and doveadm name the backend and give the TLS error. The ping to `service health-check` stays plaintext, and so does a login proxy `host` outside the backends, which keeps its userdb `ssl` and `starttls` fields.

On each TLS backend, set `ssl = yes` on the `inet_listener` of every service the proxies reach, in a file only the backends read, such as a `role.d` file. Plaintext then can't reach those ports. Dovecot's defaults leave out both key exchanges dovproxy offers. So the same file sets them inside `ssl_server { }`:

```
ssl_server {
  ssl_curve_list = SecP384r1MLKEM1024:MLKEM1024
}
```

Keep the line out of the top level, where it would also limit the TLS connections the backend opens itself. The `:` puts both groups in one OpenSSL 3.5 group tuple, so Dovecot takes the one the client sent a key share for. The proxies send theirs for the hybrid and get it with no HelloRetryRequest, as a proxy of v0.3.2 does. A client that offers only MLKEM1024 gets MLKEM1024, and Dovecot's default suites include TLS_AES_256_GCM_SHA384, so a CNSA 2.0 client connects. The proxies read the backend ports from their own dovecot.conf, where those listeners have no `ssl`. Put the backend's own certificate and key at every `ssl_server_cert_file` and `ssl_server_key_file` path in its dovecot.conf. Dovecot 2.4 opens each of those files when it reads its config. Issue the certificate from a private CA that signs nothing else, with the backend ID as its DNS SAN.

A move between pools runs dsync from the old backend to the new one's ssl doveadm listener. So in a fleet with any TLS backend, every backend, TLS or plaintext, also gets the same line inside `protocol doveadm { }`. That covers the doveadm listeners and the syncs the doveadm server runs. Since a TLS backend's certificate sits at every `ssl_server_cert_file` path, an ssl doveadm listener named in `fence.doveadm.listener` serves it too. So the certificate also needs the listener's host as a DNS SAN, and the other backends' `ssl_client_ca_file` must hold the backend CA. That CA is then the private CA that `deploy/fence/README.md` says signs the backends' doveadm certificates.

Keep `restart_request_count = 1` and `client_limit = 1` in every backend's `service doveadm`, as Dovecot's defaults have them. In Dovecot 2.4.5 a doveadm process that serves a second connection sends that reply's rows after its status line. dovproxy stops reading at the status line, so it loses those rows, and a `who` comes back empty. LMTP has no such problem.

An LMTP session to a backend stays open after a transaction whose replies dovproxy has all read, so the next transaction to that backend skips the connect, the TLS handshake and the start of a new lmtp process on the backend. dovproxy ends the transaction with RSET instead of QUIT and keeps the session if the 250 comes within a second.

```yaml
backend:
  reuse:
    idle: 2s
    max_idle: 4
```

A kept session waits `idle` for the next transaction, and each proxy keeps at most `max_idle` of them for each backend. `idle: 0` turns reuse off. The next transaction to the backend takes the newest kept session. When its XCLIENT values differ from the session's, it sends XCLIENT and LHLO again. They always differ on a backend that lists `SESSION` in XCLIENT, since each transaction has its own session ID. Dovecot keeps a field that a later XCLIENT leaves out, so a transaction with no value for a field that a session got earlier, such as `DESTNAME` from a client without a TLS server name, leaves that session alone and connects anew. If the kept session fails at that first command, dovproxy connects again and retries once. A kept session ends when the backend sends anything or closes it, when the backend leaves `up`, when its fence agent reports the storage check stalled, on `dovproxyctl backend flush-cache`, and when a reload changes `backend.tls`. A session that is in a transaction at that moment ends with the transaction. A reload that changes `idle` ends the kept sessions, and so do drain and shutdown, after which the proxy keeps none. Each kept session holds one lmtp process on the backend, since lmtp runs with `client_limit = 1`. A move doesn't wait for kept sessions, only for open transactions.

doveadm commands keep one connection each. Dovecot 2.4.5's doveadm server can send a command's rows after its status line once its process has served a command before, so on a kept connection the proxy couldn't tell where a reply ends.

On SIGTERM a proxy that leads the cluster first hands the Raft leadership to another proxy, for up to 5 seconds. Then dovproxy fails readiness and waits `drain.delay`. Then it stops accepting, gives the open sessions `drain.grace` to finish, and ends the rest the way Dovecot does at shutdown. It waits up to 5 seconds for them to close. An LMTP session that has the whole message and is still waiting for the backends' replies gets longer. A backend may have saved the message already, and Postfix would deliver it again if dovproxy cut the session. So dovproxy waits for those replies and sends its 421 after them, for up to 125 seconds after the end of the message, the reply timeout of Dovecot's LMTP proxy. The pod's `terminationGracePeriodSeconds` has to cover the 5-second hand-off, `drain.delay`, `drain.grace` and those 125 seconds, 170 seconds with the defaults.

## The Raft store

Each proxy keeps its own Raft log, the term and vote Raft must not forget, and snapshots of the table. `cluster.raft.store` picks where. Whatever the store, only Raft decides what the proxies agree on.

- `memory`, the default, keeps them in the proxy's memory. Nothing goes to disk.
- `dir` keeps them in `data_dir`, `/var/lib/dovproxy/raft` unless set, in a BoltDB file and snapshot files. Mount what you like there: a local or block volume, an emptyDir or a host path. Never NFS. An NFS outage would stall Raft.
- `valkey` keeps them in Valkey, in keys of the proxy's own. Valkey never holds the shared table, since on a Valkey cluster two proxies could read it from different nodes and get different answers. Each proxy reads back only its own keys.

`data_dir` with any store but `dir` fails the config load.

A 0.2.0 config without `data_dir` kept its Raft state in `/var/lib/dovproxy/raft`. This version keeps it in memory. Add `store: dir` to keep the table across the upgrade.

Raft state carries no mark of the cluster that wrote it. A proxy that finds state from an earlier run can win an election and replace the table with the old one, or route from the old one. So before a proxy starts with `dir` or `valkey` after it ran with another store, delete the old `data_dir`, claims or keys.

This version keeps a proxy's log and snapshot in other Valkey keys than earlier versions did, and ignores the old `<prefix>{<id>}:log` and `<prefix>{<id>}:snapshot`. Before a proxy first starts with this version, delete the keys an earlier version left for it, `<prefix>{<id>}:*`. The proxy then rejoins empty and copies the table from the leader. Upgrade the proxies one at a time, so the others keep the table. The Valkey user needs these commands in this version. The Raft store sends EVALSHA, EVAL, GET, SET, MGET, HGET, HMGET, HSET, HDEL, HEXISTS, EXISTS, DEL, ZADD, ZRANGE, ZREM, ZCOUNT and ZREMRANGEBYSCORE, and WAIT when `wait.replicas` is set. The bans' table, counts and known-good pairs send EVALSHA, EVAL, TIME, GET, SET, MGET, DEL, PEXPIRE, PEXPIREAT, ZADD, ZRANGE, ZREM, ZSCAN, ZSCORE, ZCOUNT, ZCARD, ZREMRANGEBYSCORE and ZREMRANGEBYRANK. The client itself sends HELLO, AUTH, PING, SELECT and CLIENT SETINFO, CLUSTER SHARDS and CLUSTER SLOTS on a Valkey cluster, and ROLE with Sentinel.

A proxy that starts with no Raft state asks the other proxies whether they have any. If one has, it waits and asks again every 2 seconds, so it still bootstraps if that state goes away. The leader still lists it as a member and sends it the log or a snapshot, so it rejoins under its own ID with the whole table. A proxy with `memory` comes back this way from every restart. A store that holds a term or a vote but no log entries and no snapshot counts as empty. The proxy sets the term and the vote back to 0 at start.

An empty proxy has forgotten the votes it cast and the entries it acknowledged. If it voted freely, it could help elect a leader whose log lacks changes it had acknowledged, or vote twice in one term, and the proxies' tables would disagree. So it refuses every vote request until a leader has brought it up to date. Its first valid lease after the start proves that, since the lease waits until the proxy has applied the leader's commit index, and from then on it votes as usual. Before that, it lets a vote request through only in one case. Two election timeouts have passed since Raft started, and a round of the question above got a reply with the last log entry from every proxy in `peers` or the DNS answer, the candidate among them. The last such round decides. If no proxy in it reported a later entry than the candidate's, the vote request goes through. Until then the proxy doesn't stand for election either, unless the last such round shows no proxy with a later entry than its own, or the leader hands leadership to it. Raft hands leadership over only once the proxy's log matches the leader's. A fresh cluster forms this way, since the proxies that bootstrapped hold the latest entry. With `cluster.raft.dns`, a voter whose pod is gone or pending isn't in the DNS answer. A round can then complete without it, even if that voter holds entries no other proxy has.

What each store keeps with five voters:

| Event | `memory` | `dir` on an emptyDir | `dir` on a PVC or host path | `valkey` |
|---|---|---|---|---|
| The container restarts | rejoins empty, copies the table | keeps its state | keeps its state | keeps its state, if Valkey lost no write |
| The pod is deleted on its own | rejoins empty, copies the table | rejoins empty, copies the table | keeps its state | keeps its state, if Valkey lost no write |
| Three or four voters go at once | no leader until all five answer, recent changes can be lost | no leader until all five answer, recent changes can be lost | keeps its state | keeps its state, if Valkey lost no write |
| All five go at once | the table starts over | the table starts over | keeps its state | keeps its state, if Valkey lost no write |

On Kubernetes with `cluster.raft.dns`, "until all five answer" means until every pod that DNS lists answers.

Up to two of five can come back empty at the same time without a loss. The three that kept their state elect a leader among themselves, and it holds every committed change.

When three or four go at once, no leader comes up until every proxy answers again, since the empty ones refuse their votes until then. Then the proxy with the latest log wins with their votes, and the cluster carries on from its log. An entry that only the lost proxies held is gone. That can be the last changes before they went. Without a leader no lease is renewed. If that takes longer than `lease.ttl`, the backends' fence leases lapse first.

A proxy that stays down counts too. With three proxies on `memory`, one down and another restarted leaves no leader until the first is back. If it isn't coming back, take it out of `peers` and reload the others, or delete its pod so it leaves DNS.

When all five go at once, every proxy comes back empty, a proxy that `bootstrap` names starts a new cluster, and the table starts over. Assignments, moves, dead marks and job progress are gone. So are backends added with `dovproxyctl backend add`, weights set with `backend weight`, and draining or maintenance states. List the backends that must survive in `backend.static`, or use a store that keeps the table. Each user gets a backend by hash at the next login, which may not be the one they had. A graceful delete of all five, the way Kubernetes deletes pods, can go either way. The pods drain for different times. If one that still has the table wins an election before it exits, the others copy the table from it. If it exits first, the table starts over.

With more proxies than `voters`, no proxy can lead when fewer than a majority of the voters kept their state and a proxy beyond `voters` holds a later entry than each of them. This includes all the voters coming back empty while a proxy beyond `voters` keeps its state. The empty voters wait for a candidate as recent as that proxy, and a proxy that isn't a voter never stands for election. Restart the proxies beyond `voters` with their state deleted. If a voter kept its state, the cluster carries on from it. If none did, the cluster starts a new table.

With `valkey`, every proxy that shares one Valkey shares its failures, so a Valkey failure hits all of them at once.

- While Valkey doesn't answer or refuses writes, a proxy that has to save its term or vote, store its first log entry, truncate its log, or read waits and tries again every half second. It keeps its open sessions. Its lease lapses, so it refuses new logins, and it carries on once Valkey answers. A leader whose log write fails steps down at once.
- Every write runs as one Lua script. When a store opens, it writes a new owner token. From then on the script refuses the writes of an older process with the same ID, and that older process stops at its next term change. If Valkey loses the new token, the store takes its keys back from the process it replaced at its next write. If Valkey loses two takeovers of the same proxy in a row, or loses one while the answer to the next one is lost, the newest process can't write. Once Raft runs, its next term change stops the process, and the restart takes the keys over. Before Raft runs, the process keeps failing to start. A restart ends either case. Each write also carries a counter, and the script refuses one that isn't above the last, so a write that arrives late can't undo a newer one. A snapshot older than the stored one is refused too.
- Valkey answers a write before its replicas have it and before it is on disk. A failover to a replica loses the writes it hadn't passed on. So does a restart of a Valkey that persists nothing, saves snapshots, or uses the default `appendfsync everysec`. Run it with `appendonly yes` and `appendfsync always`, and with `maxmemory-policy noeviction`, since an evicted key takes a log entry, a snapshot, the log's index or the vote with it.
- A proxy whose writes Valkey lost repairs what it can. At start, a log that misses an entry above its snapshot, or entries or a snapshot without a term, make it delete its own keys and start empty, with its votes held as above. While it runs it checks every 10 seconds. It takes a snapshot over missing log entries, and writes again the term and vote it last saved if Valkey no longer holds them. Raft still loses those entries, as it would on a failed disk, and on every proxy at once when they share the Valkey that lost them. Until the check writes a lost vote again, the proxy can vote a second time in that term.

```yaml
cluster:
  raft:
    store: valkey
    valkey:
      prefix: "dovproxy:raft:"
      wait:
        replicas: 1
        timeout: 1s
```

The store reaches Valkey through the top-level `valkey` block, which [Valkey](#valkey) describes, and the load fails without that block. `cluster.raft.valkey` holds only `prefix` and `wait`.

- `prefix`, `dovproxy:raft:` unless set, starts every key. Each log entry of a proxy has a string key of its own, `<prefix>{<id>}:entry:<index>`. The sorted set `<prefix>{<id>}:entries:<n>` holds the indexes of the n-th block of 65,536, counting from 0, and the sorted set `<prefix>{<id>}:entrysets` lists the blocks that hold an index. The hash `<prefix>{<id>}:stable` holds the term and the vote. The latest snapshot sits in the string keys `<prefix>{<id>}:snap:<snapshot id>:<n>`, and the hash `<prefix>{<id>}:snapmeta` names them with the snapshot's meta and their count. The hash `<prefix>{<id>}:fence` holds the owner token and the write counter. The ID in braces is a hash tag, so a Valkey cluster keeps all of a proxy's keys in one slot and each write goes to one node. The prefix can't hold braces. Two dovproxy clusters that share a Valkey need different prefixes or databases.
- `wait.replicas` makes each write wait until that many replicas hold it, for up to `wait.timeout`, 1s unless set, and fails the write if fewer do. Raft then counts a write only once a replica holds it, and a failover to a replica that has it loses nothing Raft counted. A failover can still promote a replica that lacks the write. While fewer replicas answer, Raft can't commit, a proxy that has to save its term waits, and the proxies' leases lapse. The default, 0, waits for none.

When Sentinel fails over, the failover loses the writes the replica hadn't received, including any the old primary takes before dovproxy moves to the new one. To avoid that, set `wait.replicas` to the number of replicas. If there are more replicas than `wait.replicas`, another one can still acknowledge a write that the promoted one lacks. With `wait.replicas` at the number of replicas, one or more, every write after a failover also fails until the old primary is back as a replica, about 15 seconds after a `SENTINEL FAILOVER`.

No key comes near 30 MB, even with 500,000 users:

- An entry key holds one log entry in a binary form, with its data compressed by deflate when it is longer than 1 KiB. The leader refuses a command whose JSON takes more than 1 MiB before it reaches Raft, so no entry key grows past that. An import command of 2,000 users takes about 29 KB.
- An `entries:<n>` set holds at most 65,536 indexes, about 70 bytes each, so it stays under 4.6 MB however fast the log grows. Raft keeps 10,240 entries after a snapshot and takes the next snapshot once 8,192 more pile up, so the log usually spans one or two sets. `entrysets` holds one member per set, so a log of a billion entries needs about 15,300 members, about 1 MB.
- Raft's snapshot is compressed by deflate as it is written and split into chunk keys of at most 16 MiB. The table of 500,000 users makes a 40 MB snapshot, which compresses to 6 MB, one chunk.
- `stable`, `snapmeta` and `fence` hold a few short fields each.

A new snapshot writes its chunks first. Then one script switches `snapmeta` to them and deletes the chunks of the snapshot it replaces. It refuses the switch while one of the new chunks is missing. A proxy that stops before the switch keeps the old snapshot, and its next snapshot or start deletes the chunks it left.

The Valkey user needs these commands on the keys under `prefix`: EVALSHA and EVAL, GET, SET, MGET, HGET, HMGET, HSET, HDEL, HEXISTS, EXISTS, DEL, ZADD, ZRANGE, ZREM, ZCOUNT and ZREMRANGEBYSCORE. Valkey checks the commands a script runs against the user too. Add WAIT when `wait.replicas` is set, CLUSTER SHARDS and CLUSTER SLOTS on a Valkey cluster, and ROLE with Sentinel. The client also sends HELLO, AUTH, PING, SELECT and CLIENT SETINFO, which the `@connection` category covers:

```
ACL SETUSER dovproxy on >password ~dovproxy:raft:* +@connection +evalsha +eval +get +set +mget +hget +hmget +hset +hdel +hexists +exists +del +zadd +zrange +zrem +zcount +zremrangebyscore +wait +cluster|shards +cluster|slots +role
```

## Valkey

The top-level `valkey` block names the Valkey that `cluster.raft.store: valkey` and the login bans use. Each proxy opens one client for it. The Raft store and the bans share that client, so a proxy holds one set of connections to the sentinels and the primary. With the block, the bans keep everything in Valkey, the bans themselves, the counts and the known-good pairs, with or without a cluster block and whatever the store, as [Login bans](#login-bans) describes. Without the block nothing uses Valkey.

```yaml
valkey:
  addresses: ["valkey.example.net:6379"]
  user: dovproxy
  password_file: /etc/dovproxy/valkey-password
  database: 0
  tls:
    ca_file: /etc/dovproxy/valkey-ca.pem
    cert_file: /etc/dovproxy/valkey.pem
    key_file: /etc/dovproxy/valkey.key
  timeout:
    connect: 5s
    command: 5s
```

A `valkey` block that sets neither `addresses` nor `sentinel.master_set` fails the load. These keys sat under `cluster.raft.valkey` in earlier versions. A config that still sets one there fails to load, and the error names its new key. dovproxy reads the block once, at start. A reload that changes it logs `valkey changed; it takes effect on restart` and keeps the running client.

- `addresses` takes one address for a standalone Valkey. For a Valkey cluster, list any of its nodes. With Sentinel, leave it out and set the `sentinel` block below, since the sentinels name the primary.
- `user` and `password_file` log in. dovproxy reads the file again for each new connection. To change the password without failed logins, add the new one on the primary and every replica with `ACL SETUSER dovproxy >newpassword`, change the file on every proxy, then remove the old one with `ACL SETUSER dovproxy <oldpassword`. These steps are for a user that only dovproxy logs in as. Save both changes on each server, with `ACL SAVE` when it uses an `aclfile` and `CONFIG REWRITE` when it doesn't, or a restart brings the old password back. Valkey doesn't copy ACL users to its replicas, so a replica you skip refuses dovproxy once it is promoted. dovproxy opens connections as it needs them. While the file holds a password the server refuses, each new connection fails, a leader whose write fails steps down, and the bans count nothing. With `user` empty the user is `default`, and the same commands work on it. The replicas and the sentinels log in as `default` too, unless `masteruser` or `auth-user` gives them another user. So before you remove the old password, also change `masterauth` on the primary and every replica, with `CONFIG SET masterauth newpassword` and `CONFIG REWRITE`, and the set's `auth-pass` on every sentinel, with `SENTINEL SET myprimary auth-pass newpassword`. Otherwise they can't log in again after a dropped connection. `CONFIG SET requirepass` removes the old password at once, so logins fail until the file has the new one.
- `database` picks the database. A Valkey cluster has only 0.
- `tls` turns on with `ca_file`. `cert_file` and `key_file` add a client certificate. dovproxy reads the three files again for each new connection. It checks the server's certificate against the host in the address it dials. On a Valkey cluster it dials the addresses the nodes announce, so their certificates must name those addresses, IPs included when the nodes announce IPs. The sentinels use the same three files, and dovproxy dials the primary at the address they give. It also dials the sentinels it learns at the addresses they announce, so their certificates must name those addresses.
- `timeout.connect` limits each connect and `timeout.command` each command, 5s each unless set.

With Sentinel, the block looks like this. `database`, `tls` and `timeout` stay as above.

```yaml
valkey:
  user: ""
  password_file: /etc/dovproxy/valkey-password
  sentinel:
    master_set: myprimary
    addresses: ["sentinel-a.example.net:26379", "sentinel-b.example.net:26379"]
    user: ""
    password_file: /etc/dovproxy/sentinel-password
```

- `sentinel.master_set` turns Sentinel on. It is the name in the sentinels' `sentinel monitor` line.
- `sentinel.addresses` lists the sentinels. List every one. dovproxy learns the others from the first that answers, but forgets them when it replaces its client, as described below. It then needs a sentinel from this list that answers.
- `sentinel.user` logs in to the sentinels. The `user` above it logs in to the primary.
- `sentinel.password_file` holds the sentinels' password, and the `password_file` above it the primary's. dovproxy reads the file again for each new connection to that side, so a changed password needs no restart. Change either one as described for `password_file` above, the sentinels' on every sentinel. A sentinel has no `CONFIG REWRITE`, so save the change there with `SENTINEL FLUSHCONFIG`, or with `ACL SAVE` when it uses an `aclfile`. With `sentinel.user` empty, also run `SENTINEL CONFIG SET sentinel-pass newpassword` on every sentinel before you remove the old password, because the sentinels log in to each other as `default` too, unless `sentinel-user` names another user.

When Sentinel fails over, dovproxy moves to the new primary, within about 5 seconds if it missed the announcement.

With Sentinel, dovproxy replaces its client when calls to Valkey fail and the last good answer is 10 seconds old. While the primary refuses it, valkey-go's Sentinel client starts a new retry loop on each failed refresh, and only closing the client ends them. dovproxy also limits its connects to the sentinels to 5 a second, after a first 10.

A refresh can also fail while the primary still answers, for example when the sentinels no longer know `master_set` or refuse the password. The same happens when the sentinels are down behind a proxy or load balancer that still accepts connections, because dovproxy counts such sentinels as reachable. A healthy client connects to the sentinels a few times in all, so dovproxy logs a warning when one client reaches 100 connects. The count starts again after a minute in which dovproxy tried no sentinel. At 3000, about 10 minutes at that rate, it replaces the client even though the primary answers. It then can't use Valkey until a sentinel names a primary it can reach. Every proxy that shares the sentinels does this at about the same time. With `cluster.raft.store: valkey` the leases then lapse and logins fail on all of them until a sentinel knows the set again, and the bans count nothing meanwhile. Act on the warning before that.

The block's user needs the `@connection` category, which covers the HELLO, AUTH, PING, SELECT and CLIENT SETINFO the client sends. It also needs CLUSTER SHARDS and CLUSTER SLOTS on a Valkey cluster, and ROLE with Sentinel. The Raft store above and the bans in [Login bans](#login-bans) list the commands they add.

The sentinel user needs SENTINEL SENTINELS, SENTINEL GET-MASTER-ADDR-BY-NAME, SUBSCRIBE and UNSUBSCRIBE, access to the sentinels' event channels, and the same `@connection` category:

```
ACL SETUSER dovproxy on >password &* +@connection +subscribe +unsubscribe +sentinel|sentinels +sentinel|get-master-addr-by-name
```

## Backends, moves and failover

With a `cluster` block the proxies also keep a table of backends. Backends come from `backend.static`, from `backend.dns` or from `dovproxyctl backend add`. A new backend starts down and takes users once a majority of the proxies probe it up. `dovproxyctl backend list` shows the table. `user move`, `backend drain -flush`, `flush` and `rebalance` move users. A move stops new logins for the user, kicks the user on the old backend, waits until no process of the user is left there and then sends logins to the new backend. A move between storage pools first has the old backend copy the mail to the new one with `doveadm sync`, and runs a final sync after the kick. Both syncs go with `tcps:` to the new backend's ssl doveadm listener. Its fence agent names that listener in `fence.doveadm.listener` and sends it with each lease renewal, and `deploy/fence/README.md` says how to set it up. The old backend checks the listener's certificate with the `ssl_client_*` settings at the top level of its dovecot.conf, so its `ssl_client_ca_file` must hold only the private CA that signed it. `user move` refuses a move to a backend in another pool whose fence agent sends no listener, with an error that names the backend and `fence.doveadm.listener`. The leader runs the kick, the count and the old backend's end of the syncs through each backend's doveadm listener, the first one in dovecot.conf without `ssl` and `haproxy`, with the `doveadm_password` that dovecot.conf gives. So a load with a `cluster` block reads the doveadm settings, as `doveadm.proxy` and jobs do. Set `doveadm_password` at the top level of every backend's dovecot.conf, not only inside `local` blocks. The old backend's doveadm server runs the copy's syncs, and Dovecot 2.4.5 gives a sync's connection to the new backend only the top-level settings. With the password only in `local` blocks, every copy fails, and the old backend logs `doveadm_password not set, can't authenticate to remote server`. doveadm reads a user name with `*` or `?`, or one that looks like an address or a network, as more than that one user. `user move` refuses such a user, and the leader cancels its queued moves, except a failover off a dead backend, which kicks no one. Bulk moves list the users they leave where they are, with the reason: a user that already has a move, one whose database fields pin it to another backend than the target, one whose fields put it in another group than its backend's, one that no up and active backend of its group can take, one whose move would need a copy of its mail from its backend while that backend is confirmed dead, and one whose move would copy its mail to a backend with no ssl doveadm listener.

Queued moves off a dead backend that copy no mail start first, then the other failovers, then the rest. The leader cancels a queued move, and logs it, when the move's target leaves `backend.static` or `backend.dns` before the move starts. Once the backend is back, run the `user move` or bulk move again. Failover and database-field moves queue again by themselves. The leader also cancels a queued drain, flush, rebalance or failover move when a login after the move was queued shows database fields that rule out the target. That user stays where it is.

The settings, with their defaults where they have one:

```yaml
backend:
  static:
    - id: mail1
      address: 192.0.2.11
      group: archive
  probe:
    interval: 2s
    fail_rounds: 3
moves:
  max_parallel: 20
  retry_after: 5m
  deadline:
    stop: 30s
    kick: 30s
    activate: 30s
failover:
  confirm: manual
```

`group` is empty unless set. Users with no group land on backends with no group. `backend.dns` replaces `backend.static` and takes one name, a list of names, or a list of `name` and `group` entries. The backends of a name are its `_imap._tcp` SRV records, and each one's ID is the first label of its target.

`failover.confirm` decides what proves a down backend dead before its users move elsewhere. `manual` waits for `dovproxyctl backend confirm-dead`. Run it only once the backend is powered off, cut off from its storage, or its pod is gone. A backend that is only frozen, such as a paused container or a stopped VM, runs a command a client sent before the freeze as soon as it thaws. Its fence agent thaws with it and self-fences a moment later, too late for that command. If the backend's users have moved by then, that command writes next to their new backend and can corrupt the mailbox. `command` runs `failover.command` with the backend's ID, and exit 0 means dead. `kubernetes` watches the pods of `failover.kubernetes.namespace`, or of the service account's namespace. The pod named for the backend is dead once it is deleted, or once the kubelet reports every one of its containers terminated. It is also dead when it was created after the backend went down, or in a later second than the backend's fence agent last renewed its lease with the leader, since that agent then ran in an earlier pod of that name. A pod created in the same second as that renewal doesn't count. Before it answers dead, the confirmer reads the pod from the API server, and that copy alone decides, so a watch that fell behind never moves users. A pod the watch never listed settles nothing, so a wrong namespace or a backend ID that isn't the pod name leaves the move to `confirm-dead`. The leader starts the watch when it takes over, so it sees a pod deleted before the first question, and stops it when it no longer leads.

Once a backend is confirmed dead, each proxy closes its LMTP connections to it. The recipients of those sessions get the reply for a lost backend connection, so the backend's moves don't wait out the LMTP timeouts.

A dead backend's users move only to the other backends of its storage pool or, when none of those can take them, to the backends of the pool's mirror. Among those, their database fields decide, as the proxies last saw them at a login. A user pinned to one of them moves there once it takes users. A user with a group moves to an up and active one of that group, and a user with no fields seen yet to one of the dead backend's group. A user pinned to the dead backend, or one whose fields send it to no backend there, stays and gets the temporary failure until the backend is back, a backend can take it, or `dovproxyctl user move` moves it. The leader cancels such a user's queued failover, drain, flush or rebalance move when its fields rule out the move's target. A dead mark goes when the backend is up again, when its fence agent holds a lease again, or when its storage check passes again after it failed. The leader then cancels the backend's queued failover moves, and their users stay. An admin's `user move` off a backend confirmed dead to its pool's mirror copies nothing, as a failover there doesn't, so it takes the place of the user's queued failover. A failover move that has started goes on, and kicks the user on the old backend first once that backend is up and its dead mark has gone.

On Kubernetes:

- The kubernetes confirmer lists and then watches pods, and reads a pod again before it confirms its backend dead, so the proxies' role needs `get`, `list` and `watch` on pods.
- `backend.dns` on a headless Service needs `publishNotReadyAddresses: true` on that Service, as the Raft Service does. Without it a backend pod that fails readiness leaves the SRV records. Its row is then marked gone and takes no new users, and the leader deletes it once it has none left. From then on its fence agent gets no lease until the pod is ready again.

Each backend runs a fence agent, `dovproxy fence`, which answers the backend's userdb whether the backend owns a user. `deploy/fence/README.md` says how to set it up. The agent reads `backend.tls` from its own file when it starts. It connects to `fence.doveadm.address` over TLS with `fence.id` as the name, unless that ID is in `plaintext`.

The cluster can take two CAs:

- `cluster.tls.ca_file` signs the proxies' certificates. A certificate from it reaches every endpoint, Raft included, so this CA must sign nothing else.
- `cluster.tls.agent_ca_file` signs the fence agents' and the replicators' certificates. The proxies take a certificate from it on the agents' endpoints only, `/v1/agent/` and `/v1/replica/report`. Raft, every other RPC endpoint and forwarded admin writes refuse it.

An agent certificate speaks for one backend. On `/v1/agent/` a proxy takes a request about a backend only from a certificate with a DNS SAN equal to the backend ID, or with that ID as its CN when it has no DNS SAN. Any other request gets 403 `forbidden`, and the proxy logs the certificate's names and the first 255 bytes of the backend ID it asked about, once a minute for each certificate and backend. A request body over 1 MiB from an agent certificate gets 413, and the proxy logs the certificate's names and the path. Every RPC request has one `cluster.lease.ttl` to send its body. An endpoint's reply has one `cluster.lease.ttl` to go out once the proxy starts to write it. Any other reply on the RPC listener has until four times the `cluster.lease.ttl`, or 60 s if that is longer, after the proxy has read the request's head. That covers the 403 to an agent certificate on a path it may not call, a 404 or 405, the HTTP server's own error replies and its `100 Continue`. When the request has a body, the bound comes from the TTL in force when the head arrived, so it follows a reload. Otherwise it comes from the TTL the proxy started with. Anything else the proxy writes on an RPC connection between requests, such as its TLS answer to a client's key update, has until 6 s past the longer of two limits, counted from the end of the TLS handshake or of the previous request. One is four times the TTL in force, or 60 s if that is longer. The other is the idle limit in the next sentence. The 6 s are the 5 s a request's head has once its first bytes arrive, plus 1 s. Before each batch of 1000 moves that `backend drain -flush`, `flush` or `rebalance` queues, the proxy starts that bound over on the request's connection. A proxy closes an RPC connection that sits idle for four times the `cluster.lease.ttl` it started with, or for 60 s if that is longer. The proxies and the agents close their own idle RPC connections after twice the TTL they started with, or after 30 s if that is shorter, so a client drops an idle connection before the proxy at the other end closes it, whatever TTL each side has. A renewal whose `dovecot` value is neither empty nor a decimal PID gets 400, and the proxy logs it once a minute for each certificate and backend. So does a renewal whose `listener` is neither empty nor `tcps:host:port`, without the log line. Issue each fence agent its own certificate with its `fence.id` as the DNS SAN; `deploy/fence/README.md` shows how. An agent with a certificate from `agent_ca_file` that doesn't name its `fence.id` doesn't start, and keeps the certificate it has when renewed files don't name it. A stolen agent key then holds its own backend's lease only. It can keep that backend from failing over and pause the moves of its storage pool by reporting its storage as failing, but it can't renew, watch or report for any other backend. It can also report a listener on a host of its choosing. A move from another pool into its backend then sends the user's mail and the old backend's `doveadm_password` to that host. Only the old backend's check of the listener's certificate stops that, and `deploy/fence/README.md` says which CA that check may trust.

A replicator certificate speaks for one side. On `/v1/replica/report` a proxy takes a report only from a certificate with a DNS SAN equal to the side it reports, or with that side as its CN when it has no DNS SAN. Any other report gets 403 `forbidden`, and the proxy logs the certificate's names and the side, once a minute for each certificate and side.

Without `agent_ca_file` the proxies refuse every agent certificate, and each load logs a warning. An agent can still join with a peer certificate, which reaches everything and may ask about any backend.

Run doveadm commands for users through dovproxy, never as a local cron job with `doveadm -A` on a backend. A proxy holds a user's move until the doveadm commands it proxies for that user have ended. A local command bypasses that. With the fence on, a local `doveadm -A` also fails every user the backend doesn't own and still exits 0, so a cron job that checks the exit code never notices.

## Plain hosts

`deploy/systemd/` has a unit for each part. Install the binary as `/usr/local/bin/dovproxy` and the config as `/etc/dovproxy/dovproxy.yaml`, then `systemctl enable --now` the units a host needs.

- `dovproxy.service` runs the proxy as the user `dovproxy` (`useradd --system --home-dir /var/lib/dovproxy --shell /usr/sbin/nologin dovproxy`), with `CAP_NET_BIND_SERVICE` for the mail ports and `/var/lib/dovproxy` for the Raft data of `store: dir`. With the default `memory` store, a power cut that takes every proxy host at once takes the table too. That user has to read dovecot.conf, every file it names, certificate keys included, and the master password file. A stop drains, and the unit gives it 170 seconds. `failover.command` runs inside this unit's limits: as `dovproxy`, with `NoNewPrivileges`, `ProtectHome` and no capability but `CAP_NET_BIND_SERVICE`. A fence script can't use sudo or a setuid tool, or read a key under `/root` or `/home`. Such a script fails every time, and the backend waits for `confirm-dead`.
- `dovecot-auth.service` runs Dovecot with only the auth service on each proxy host. It conflicts with `dovecot.service`, so disable or mask `dovecot.service` on a proxy host, which the distribution's package may have enabled. With both enabled, systemd drops one of them at boot, and if it keeps `dovecot.service`, a full Dovecot holds the mail ports dovproxy needs.
- `dovproxy-fence.service` runs the fence agent on each backend host, as root with only `CAP_KILL` and `CAP_DAC_OVERRIDE`. It starts before `dovecot.service` and stops after it.
- `dovproxy-replicate.service` runs the replicator as root on each storage server whose pool has a mirror.

dovproxy reads `/etc/dovecot/dovecot.conf` and must not see the auth role, so `dovecot-auth.service` starts Dovecot with `/etc/dovecot-auth/dovecot.conf`:

```
dovecot_config_version = 2.4.5
!include /etc/dovecot/dovecot.conf
!include /etc/dovecot-auth/auth.conf
```

Dovecot refuses a file whose first setting isn't `dovecot_config_version`, and an include doesn't count. `auth.conf` turns the mail services off, frees the doveadm port for dovproxy, and gives the `dovproxy` group the userdb and master sockets. If dovecot.conf gives `service stats` an `inet_listener`, set its port to 0 here too, or this Dovecot serves auth metrics that count every login dovproxy counts. The unit creates `/run/dovecot-auth`.

```
protocols =
service doveadm {
  inet_listener doveadm {
    port = 0
  }
}
service auth {
  unix_listener /run/dovecot-auth/auth-client {
    type = login
    mode = 0666
  }
  unix_listener /run/dovecot-auth/auth-userdb {
    type = userdb
    group = dovproxy
    mode = 0660
  }
  unix_listener /run/dovecot-auth/auth-master {
    type = master
    group = dovproxy
    mode = 0660
  }
}
```

Backends and peers come from static lists in `dovproxy.yaml`, and `failover.confirm` is `command` with a fence script, or `manual`. A load balancer in front of the proxies checks `/readyz`, and firewall rules keep everything but the proxies away from the backends.

## Submission

With no `submission` block, dovproxy serves submission in backend mode when dovecot.conf's `protocols` lists `submission`. The block sets `mode`:

- `backend` takes the `submission-login` listeners from dovecot.conf. After the login dovproxy logs in to the user's backend and passes the session through, as it does for IMAP.
- `dovecot` takes the same listeners. After the login dovproxy relays the mail itself, as Dovecot's submission service does, to `submission_relay_host` with the `submission_*` settings dovecot.conf gives for `protocol submission`.
- `own` binds the listeners of the block and relays to `relay`.

Backend and dovecot mode need `submission` in `protocols`. Own mode doesn't. The other keys are for own mode only, and a load that sets them in another mode fails:

```yaml
submission:
  mode: own
  listeners:
    - listen: "*:587"
      tls: starttls
    - listen: "*:465"
      tls: implicit
  max_mail_size: 40M
  max_recipients: unlimited
  relay:
    host: smtp.example.com
    port: 25
    tls: starttls
    master_user: submit
    password_file: /etc/dovproxy/relay-password
```

`listen` is host:port. A host of `*` is every IPv4 address and `::` every IPv6 one. `tls` is `starttls` or `implicit`, and `haproxy: true` makes the listener read a PROXY protocol header first. The listeners take their certificates and login settings from dovecot.conf's settings for `protocol submission`. `max_mail_size` is 40M by default and `max_recipients` unlimited.

`relay.host` has no default. `relay.port` is 25 by default, and `relay.tls` is `none`, `starttls` or `implicit`, `none` by default. dovproxy checks the relay's certificate with dovecot.conf's `ssl_client_*` settings for `protocol submission`. With `user` and `password_file` it logs in to the relay as that user. With `master_user` and `password_file` it logs in as the master user for the user who logged in to dovproxy. With `trusted: true` it logs in to nothing and sends the relay XCLIENT, with the fields the relay lists, before the first MAIL. A trusted relay takes no `user`, `master_user` or `password_file`.

## doveadm

```yaml
doveadm:
  proxy: true
  extra_mail_commands: ["quota get", "quota recalc"]
```

`proxy: true` binds the `inet_listener`s of dovecot.conf's `service doveadm`. A listener with `type = http`, or named `http` or `<name>-http`, serves the HTTP API, and the others serve the TCP protocol. Clients log in with the `doveadm_password` or `doveadm_api_key` that dovecot.conf gives, as on a backend. A command for one user runs on that user's backend. A command with `-A` or a user mask runs for each matching user on that user's backend, four users at a time on one backend. `who` and `kick` run on every backend. With `proxy` on, a doveadm listener with `ssl = yes` fails the load, and so does an empty `dovecot.auth.userdb_socket`, since the proxy looks users up and lists them through it. With `proxy` off, dovproxy binds no doveadm listener.

`extra_mail_commands` names plugin commands that act on the user a command names, next to the built-in mail commands, such as `quota get`. A name is lowercase words of letters, digits and `-`, one space apart.

`dovproxyctl doveadm` runs a command through the proxy's own doveadm client. It works with `proxy` off too, once the load reads the backends' doveadm settings, which a `cluster` block or a job also makes it do.

## Jobs

The `jobs` block runs a doveadm command on a schedule for the users that match a mask. It needs a `cluster` block. The Raft leader runs every job and writes each user's progress to the Raft log, so a new leader picks a run up where the old one stopped and runs no user twice.

```yaml
jobs:
  timezone: UTC
  expunge-trash:
    schedule: "0 3 * * *"
    command: [expunge, mailbox, Trash, savedbefore, 30d]
    users: "*"
    per_backend: 4
```

`timezone` is the zone of every schedule, UTC when unset. Each other key names a job. A name has letters, digits, `.`, `_` and `-`, and starts with a letter or digit.

- `schedule` is a five-field cron schedule. A start up to a minute late still runs, so a leader change at that moment loses nothing. The leader skips a start that comes while the job's last run is still going.
- `command` is a doveadm mail command and its arguments, one word per item. It may not pick users itself.
- `users` is `*` for every user, or a mask with `*` and `?`. The leader matches it against the users the auth-userdb socket lists and the users the cluster has assigned.
- `per_backend` is how many users run at once on one backend, 4 by default.

The command runs on the user's backend, and again on a backend of each other pool that holds the user's mail, such as the mirror pool. The leader skips a user that is being moved and tries it again at the end of the run. Jobs reach the backends' doveadm servers on the first doveadm listener in dovecot.conf without `ssl` and `haproxy`, with the `doveadm_password` dovecot.conf gives, and a load with a job and no such listener fails. Like the doveadm proxy, jobs need `dovecot.auth.userdb_socket`. `dovproxyctl job list`, `job run <name>`, `job status <name>` and `job history [<name>]` show and start the runs.

## Login bans

The `bans` block bans users and client address ranges that fail logins, and ranges whose connections never log in. Without the block dovproxy bans nothing. A `bans` key turns bans on even with no value, and every key it leaves out takes its default.

```yaml
bans:
  whitelist: [192.0.2.0/24, "2001:db8::/48"]
  reply: fail              # fail | ban | close
  forwarded_ip: true
  prefix:
    ipv4: 32
    ipv6: 64
  known_good:
    keep: 30d
    prefix:
      ipv4: 32
      ipv6: 64
    max_per_user: 100
  user:
    failures: 10
    window: 15m
    ban: 30m
    skip_known_good: true
  ip:
    failures: 20
    users: 3
    window: 15m
    ban: 1h
    skip_known_good: true
  driveby:
    connections: 50
    window: 10m
    ban: 1h
  valkey:
    prefix: "dovproxy:bans:"
```

Each value above is the default, except `whitelist`, which is empty unless set. Durations take Go's units and Prometheus's `d`, `w` and `y`, such as `30d` or `1d12h`.

- A failed login is a login auth answered with a FAIL that carries no failure code. Dovecot answers a wrong password and an unknown user this way. A `code=temp_fail` reply, `code=user_disabled` for a disabled account, any other code that login-common knows, a `nologin` reply and a login a ban refused don't count.
- A drive-by is an IMAP, POP3, ManageSieve or submission connection that ends with no login that auth answered and none that a ban refused. It failed its TLS handshake, or it got the greeting and then timed out, broke the protocol, closed, or tried a login that auth never answered, such as an aborted AUTHENTICATE or one with an unknown mechanism. A connection the proxy ended doesn't count, and neither does one that never got the greeting because auth was down. A connection whose PROXY header has the LOCAL command doesn't count either, since load balancers send their health checks that way. LMTP and doveadm count nothing. Put load balancers and monitoring hosts in `whitelist`, because any other check that connects and closes is a drive-by.
- With `forwarded_ip`, the address that counts is the one a trusted host forwards. That is the source in a PROXY header from a host in `haproxy_trusted_networks`, or `x-originating-ip` in IMAP `ID` or `ADDR` in `XCLIENT` from a host in `login_trusted_networks`. A host that forwards nothing counts as itself. Without `forwarded_ip`, the connecting address counts. A ban covers the first `prefix.ipv4` or `prefix.ipv6` bits of the address.
- `user.failures` failed logins for one user within `user.window` ban that user for `user.ban`. The user is the name in auth's FAIL reply. `ip.failures` failed logins from one range within `ip.window`, for at least `ip.users` users, ban the range for `ip.ban`. `driveby.connections` drive-bys from one range within `driveby.window` ban the range for `driveby.ban`. Set `failures` or `connections` to 0 to turn a rule off.
- A login that auth accepts and no ban refuses marks its user known good from the `known_good.prefix` range of its address, for `known_good.keep`. Being known good never skips auth. With `user.skip_known_good`, a user ban lets the user in from their known-good ranges. With `ip.skip_known_good`, an ip or drive-by ban lets in the users known good from that range. Each user keeps at most `known_good.max_per_user` pairs, and a new pair past that drops the user's oldest. 0 sets no limit. The limit holds in the Raft table and in memory. In Valkey each pair expires on its own, so the limit doesn't apply there. Valkey keeps at most 50,000 users for each range instead, the ones who logged in from it last. A new pair past that drops the oldest, and that user is no longer known good from the range until they log in from it again, so `skip_known_good` doesn't let them through there meanwhile.
- dovproxy never counts an address in `whitelist`, and no ban refuses a login from one, a user ban included.
- `reply` sets what a refused login gets. `fail` sends the normal authentication failure. `ban` sends a temporary failure with the text `Temporarily banned.`, as IMAP `NO [UNAVAILABLE]`, POP3 `-ERR [SYS/TEMP]`, ManageSieve `NO (TRYLATER)` and submission `454 4.7.0`. `close` closes the connections of a range an ip or drive-by ban covers, before TLS and before the greeting, so it turns away known-good users too. Under `close` a user ban answers as `fail` does.
- A refused login's reply waits until Dovecot's `auth_failure_delay` has passed since the client sent the last line of the login, or since auth accepted it, as auth holds its own FAIL. A login a ban refuses before auth still gets the challenges auth would send first: LOGIN's `Username:` and `Password:` prompts, or one empty challenge for another mechanism without an initial response. The client can't tell a ban from a wrong password by the timing or by the exchange. dovproxy reads `auth_failure_delay` for each protocol through doveconf when the `bans` block is present, and again at each reload.

dovproxy checks a login's range before the auth cache and auth. If `ip.skip_known_good` is off, or no user is known good from the range, it refuses the login without asking auth. Otherwise it asks auth or the auth cache who the user is, and refuses the login unless that user is known good there. dovproxy has no code for any SASL mechanism, so it learns the user only from the answer of auth or the auth cache. It checks a user ban at that point, before the session cache. A ban that covers the login then refuses whatever auth answered, except a temporary failure, which passes through. That includes a right password, an OK with `nologin` and a FAIL with any code. The refusal waits `auth_failure_delay` from auth's answer, unless auth's FAIL already took that long, so a right password and a wrong one answer after about the same time.

Without Valkey, each proxy counts in its own memory. A count that reaches its limit commits one ban through Raft, with its kind, target, end time and counts. Every proxy enforces the ban, it survives a restart, and it ends by itself at its end time. An attacker spread over N proxies gets up to N times the attempts before the first ban. Known-good pairs go through Raft too. A proxy commits a pair the first time it sees it, and again once its entry is older than half of `known_good.keep`. The leader dates each ban, unban and known-good command with its own clock. A table keeps an ended ban or pair for a day after its end before it drops it, and a lookup always uses the entry's own end. Without a cluster block either, the bans and the pairs live in the proxy's memory and a restart clears them.

With the top-level `valkey` block, which [Valkey](#valkey) describes, the bans, the counts and the known-good pairs live in that Valkey under `bans.valkey.prefix`, so every proxy that shares it counts against the same numbers and enforces the same bans. That holds with or without a cluster block, whatever `cluster.raft.store` is, and the bans use the client the proxy shares with the Raft store. Nothing of the bans then goes through Raft. A Valkey call waits at most `valkey.timeout.command`, and so do the known-good lookups of one login all together. Once 64 calls are waiting, new ones fail at once. Those refused calls don't mark Valkey as down in the log. A failed call counts nothing, and a known-good lookup that fails is a miss. Counting and marking run in the background and never hold up a login. The counts and the pairs live in sorted sets, and each of their commands touches one key, so the keys work on a Valkey cluster:

| Key after `bans.valkey.prefix` | Members | Score | Expires |
|---|---|---|---|
| `fail:user:<user>` | one per failed login | Unix milliseconds | `user.window` after the last |
| `fail:ip:<range>` | one per failed login | Unix milliseconds | `ip.window` after the last |
| `users:ip:<range>` | the users those failures named | their last failure | `ip.window` after the last |
| `driveby:<range>` | one per drive-by | Unix milliseconds | `driveby.window` after the last |
| `good:<range>` | the users known good from the range, at most 50,000 | their last login | `known_good.keep` after the last |

`<range>` is the network in CIDR form, such as `192.0.2.10/32` or `2001:db8::/64`. A count keeps at most its limit of members, and a ban deletes the counts of its target. A user name longer than 254 bytes goes into key names and members as `#` and the hex SHA-256 of the name, in the counts, the known-good pairs and the bans' members and keys. A ban's JSON keeps the name as given.

Two kinds of key hold the bans themselves. Both carry the hash tag `{bans}`, so each script touches one slot of a Valkey cluster, and `bans.valkey.prefix` can't hold braces:

| Key after `bans.valkey.prefix` | Type | Holds | Expires |
|---|---|---|---|
| `{bans}:set:<n>`, n from 0 to 15 | sorted set | a member `<kind> <target>` for each ban, such as `ip 192.0.2.10/32`, scored by the ban's end in Unix milliseconds. The FNV-1a hash of the member picks its set | never |
| `{bans}:ban:<kind> <target>` | string | the ban as JSON as it started, with its start, end, counts and source. An extension moves the score and this key's expiry, not the JSON | an hour after the ban's end |

No key may grow past 30 MB. Each ban's JSON has a key of its own, and the 16 sets hold only the members. With Valkey's overhead a member takes at most about 400 bytes, for a user name of 254 bytes, so a set stays under 30 MB up to about 75,000 bans, some 1.2 million in all. dovproxy reads each set 1000 members at a time with ZSCAN and the bans' keys 1000 at a time with MGET, each read within `valkey.timeout.command`, so no reply carries the whole table.

A ban starts with one Lua script, which takes the ban's length and dates its end with Valkey's clock. If the ban already holds, the script keeps the later of the two ends. Otherwise it writes both keys and reports a new ban. When it replaces a ban whose end passed and that no proxy removed yet, it returns that ban too, and the proxy logs its `ban ended` before the new `ban started`. The proxy whose script started the ban logs `ban started` and counts it, so two proxies that start the same ban at once log it once. Every second each proxy runs a second script. It removes the bans whose end passed on Valkey's clock and returns them, and the proxy logs `ban ended` for each ban it removed. So each end is logged once.

Each proxy keeps a copy of the table and reads it again every second. It also reads it before its first login check, at start and when a reload turns bans on. If Valkey doesn't answer then, a proxy that is starting has an empty copy, and a reload keeps the copy it had when bans went off. Either way it keeps reading every second. A login checks only the copy, and the reads and scripts run in the background, so Valkey never holds up a login. A ban holds at once on the proxy that started it and within a second on the others. While Valkey doesn't answer, the copy stays as it was and each ban in it stops at its own end by the proxy's clock. Ends that pass meanwhile are logged once Valkey answers again. `dovproxyctl ban list`, `ban add` and `ban remove` work on this table as they do on the Raft table, and `dovproxy_bans_active` counts the copy.

Proxies that share a Valkey through Sentinel, which works without a cluster block too, as in a Kubernetes Deployment:

```yaml
valkey:
  password_file: /etc/dovproxy/valkey-password
  sentinel:
    master_set: myprimary
    addresses: ["sentinel-a.example.net:26379", "sentinel-b.example.net:26379"]
    password_file: /etc/dovproxy/sentinel-password
bans:
  valkey:
    prefix: "dovproxy:bans:"
```

A reload applies a new `bans.valkey.prefix`. The bans and counts under the old prefix stay in Valkey but no longer apply. A change to the `valkey` block takes a restart.

The Valkey user needs ZADD, ZREMRANGEBYSCORE, ZREMRANGEBYRANK, ZCARD, ZSCORE, ZCOUNT, PEXPIRE and DEL on the bans' keys for the counts and the pairs. The table of bans also needs EVALSHA, EVAL, TIME, GET, SET, PEXPIREAT, ZRANGE, ZREM, ZSCAN and MGET, since Valkey checks the commands a script runs against the user too. This adds all of them to the user:

```
ACL SETUSER dovproxy ~dovproxy:bans:* +zadd +zremrangebyscore +zremrangebyrank +zcard +zscore +zcount +pexpire +del +evalsha +eval +time +get +set +pexpireat +zrange +zrem +zscan +mget
```

A user that only the bans use also needs `on`, its password, and the connection commands [Valkey](#valkey) lists:

```
ACL SETUSER dovproxy on >password ~dovproxy:bans:* +@connection +zadd +zremrangebyscore +zremrangebyrank +zcard +zscore +zcount +pexpire +del +evalsha +eval +time +get +set +pexpireat +zrange +zrem +zscan +mget +cluster|shards +cluster|slots +role
```

`ban started` carries the ban's kind, target, start, end, counts and source, the proxy that counted it, by its cluster ID, or by its host name with the `valkey` block and no cluster block. With Valkey, the proxy whose script started the ban logs it, and the proxy that removed an ended ban from Valkey logs `ban ended`, as above. Without Valkey, the cluster's leader logs `ban started` when it commits a ban and `ban ended` once the end passes, and without a cluster block the proxy logs both. The proxy that serves `dovproxyctl ban remove` logs it with `reason=removed`. With Valkey it logs each ban the removal took out of Valkey. A ban whose end already passed stays for the once-a-second script, so its end line says `reason=expired`. A refused login's `authentication failed` line has `reason=banned:<kind>`. No ban metric has a user label:

- `dovproxy_ban_failures_total` counts failed logins by the rule that counted them, user or ip
- `dovproxy_ban_drivebys_total` counts drive-bys by protocol and reason
- `dovproxy_bans_started_total` counts bans by kind, with Valkey on the proxy whose script started each one, else on the leader that committed it, or on the proxy without a cluster block
- `dovproxy_bans_active` is the bans that hold now, by kind
- `dovproxy_ban_refusals_total` counts refused logins, and connections `close` turned away, by protocol and kind
- `dovproxy_ban_known_good_total` counts logins a ban let through as known good, by protocol and kind

The Login bans row of the Grafana dashboard has a panel for each.

```
dovproxyctl ban list
dovproxyctl ban add ip 192.0.2.7 1h
dovproxyctl ban add ip 198.51.100.0/24 30d
dovproxyctl ban add user alice@example.com 2h
dovproxyctl ban remove ip 192.0.2.7
```

An address takes the `prefix` bits. A network in CIDR form keeps its prefix length, with its host bits cleared and an IPv4-mapped network written as IPv4. `ban add` on a target that is already banned keeps the later end. `ban remove ip` ends the range's ip and drive-by bans. While bans are off, the commands answer 404.

In a cluster without the `valkey` block, add the `bans` block only once every proxy runs a version with bans. An older leader refuses ban commits, and an older follower leaves bans and known-good pairs out of its table and its snapshots.

## License

MIT. See `LICENSE`.
