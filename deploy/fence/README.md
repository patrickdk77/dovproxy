# The backend fence

Each Dovecot backend ends its userdb chain with a Lua userdb that asks the dovproxy fence agent on the same host whether this backend owns the user. Copy these two files to put it on a backend.

- `fence.lua` goes to `/etc/dovecot/fence.lua`. It posts the user name to `http://127.0.0.1:7002/fence`, the agent's `fence.listen`, with the lookup's protocol in the query, as in `/fence?protocol=imap`. A 200 with the epoch is a yes. Anything else, including an agent that is down or takes more than a second, is a temporary failure.
- `fence.conf` has the userdb blocks. Add them to the backend's config and rename `prefetch` and `sql` to the userdbs it has. The result settings matter. Without them the fence fails open: a refused user logs in, or an unknown user becomes a success.

Turn the fence on only once every user has an assignment, for example after `dovproxyctl user import`. The agent says no to a user the cluster has not assigned to its backend, apart from the doveadm cases below.

## doveadm and other pools

The agent says yes when the cluster assigns the user to its backend and its lease is valid. For a lookup whose protocol is `doveadm` it also says yes in three more cases, still only with a valid lease:

- The user is assigned to a backend of the pool that mirrors this backend's pool. The replicator's `doveadm sync` needs this to write the user's mail on this side.
- A move copies the user's mail to this backend's pool, and the move is at its copy step or its final sync.
- A move takes the user from this backend to another pool and has reached its final sync. That sync runs on this backend after logins here already get a no for the user.

IMAP, POP3, LMTP, ManageSieve and submission lookups get the first rule only, and so does a lookup that sends no protocol.

A move from another pool copies the mail to the new backend's own ssl doveadm listener. The agent names it in `fence.doveadm.listener` as `tcps:host:port` and sends it to the leader with each lease renewal, and a value with another scheme fails the load. Without a listener, no move that copies mail goes to the backend. `user move` refuses such a move, `flush`, `backend drain -flush` and `rebalance` leave the user where it is, and so do database fields that send the user there. The listener is an `inet_listener` of `service doveadm` with `ssl = yes`. The old backend runs the sync and checks the listener's certificate with the `ssl_client_*` settings at the top level of its dovecot.conf. Its `ssl_client_ca_file` must hold only the private CA that signs the backends' doveadm certificates, and it must not set `ssl_client_ca_dir` to a directory of public CAs. The certificate has to name the host in `listener`. On a TLS backend the listener serves the backend certificate, so the backend CA is that private CA, as the README at the top of the repository explains. A stolen agent key can name any host as its listener, and this check is all that keeps the user's mail and the old backend's `doveadm_password` from going there.

## The agent

Run `dovproxy fence -config /etc/dovproxy/dovproxy.yaml` next to each backend, in a sidecar or a systemd unit. It reads the `cluster` block, to find the proxies and reach them over the cluster's mutual TLS, and the `fence` block:

```yaml
cluster:
  raft:
    dns: dovproxy-raft.mail.example
  tls:
    ca_file: /etc/dovproxy/tls/ca.crt
    cert_file: /etc/dovproxy/tls/agent.crt
    key_file: /etc/dovproxy/tls/agent.key
    agent_ca_file: /etc/dovproxy/tls/agent-ca.crt
  lease:
    ttl: 10s
fence:
  id: dovecot-0
  storage:
    path: /var/mail
  doveadm:
    address: 127.0.0.1:24245
    password_file: /etc/dovproxy/doveadm-password
    listener: tcps:dovecot-0.mail.example:24246
```

`fence.id` defaults to the first label of the host name, which in a StatefulSet is the pod name and the backend ID. The storage check writes `<fence.storage.path>/.dovproxy-fence/<id>`, so the path has to be on the mail volume.

The agent has to share two namespaces with Dovecot:

- the network namespace, because the Lua userdb reaches it on 127.0.0.1;
- the process namespace, because when it loses its lease it kills each mail process `doveadm who` still lists, by the PID doveadm reports.

On Kubernetes that means a sidecar in the backend pod with `shareProcessNamespace: true`. The agent runs as root, or as the mail user with the `CAP_KILL` capability, so it can kill the mail processes. On a plain host it runs as a systemd unit on the backend.

## Certificates

The agent's certificate comes from a CA of its own, the one the proxies name in `cluster.tls.agent_ca_file`. The proxies take that certificate on the agents' endpoints only, so a backend's key can't join Raft, assign users or send admin commands. In the agent's file, `ca_file` is the proxies' CA, which it checks the proxies against, and `agent_ca_file` the CA its own certificate chains to. A proxy without `agent_ca_file` refuses every agent certificate. An agent with a certificate from the proxies' own CA works too, but that certificate is a full peer.

Each agent needs a certificate of its own, bound to its backend. The proxies renew a backend's lease and send it the backend's users only for a certificate whose DNS SAN is the backend ID, the agent's `fence.id`. A certificate with no DNS SAN is bound by its CN instead. Every other request gets 403 `forbidden`, and the proxy logs the certificate's names and the backend it asked about, once a minute for each certificate and backend. A key stolen from one backend then holds that backend's lease only. The thief can keep that backend from failing over after it dies, and can pause moves by reporting its storage as failing, but can't renew, watch or report for another backend.

The agent checks its own certificate by the same rule. With a certificate from the agent CA that doesn't name its `fence.id`, it logs the error and doesn't start. When it rereads renewed files whose certificate doesn't name its `fence.id`, it keeps the certificate it has and logs a warning, so a renewal from the wrong template doesn't fence a running backend. A certificate from the proxies' CA skips the check, as it does on the proxies.

With OpenSSL, for the backend `dovecot-0` and the agent CA's files `agent-ca.crt` and `agent-ca.key`:

```sh
openssl genpkey -algorithm ML-DSA-87 -provparam ml-dsa.output_formats=seed-only -out agent.key
openssl req -new -key agent.key -subj "/CN=dovecot-0" -out agent.csr
printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=DNS:dovecot-0\n' > agent.ext
openssl x509 -req -in agent.csr -CA agent-ca.crt -CAkey agent-ca.key -CAcreateserial \
	-days 90 -extfile agent.ext -out agent.crt
```

The key is ML-DSA-87, which takes OpenSSL 3.5 or later; on a host with an older one, run the commands in the shell this command opens:

```sh
docker run --rm -it -e OWNER="$(id -u):$(id -g)" -v "$PWD:/w" -w /w alpine:3.25 sh -c 'apk add -q openssl && sh; chown -R "$OWNER" .'
```

`-provparam ml-dsa.output_formats=seed-only` writes the key as its seed alone, because Go 1.27 refuses a key that also holds the expanded form. The pods of a StatefulSet share one template, so on Kubernetes the certificate has to come from something that issues one per pod with the pod name in the DNS SAN, such as a CSI driver, rather than one Secret for every backend.

The agent rereads its TLS files every 2 seconds and on SIGHUP, so a certificate cert-manager renews in a Secret takes effect before the old one expires. Other settings need a restart.

## The lease

The agent holds a lease from the leader, as each proxy does, and answers no to every user once it lapses. The agent's lease runs for the smaller of its own `cluster.lease.ttl` and the leader's. Give both the same value. A longer TTL on the agent buys nothing, and a shorter one makes it lapse sooner than the leader expects.

After a lapse the agent kicks every user with one `doveadm kick` of the mask `*`, lists the mail processes `doveadm who` still shows and kills each one. It answers no until one such self-fence has worked, even once the lease is back, and tries again every second until one does. It also self-fences when a renewal reply says the leader's table holds its lease as expired while its own lease is still valid, and then answers no until a renewal sent after that reply succeeds.

## Doveadm

The agent reaches the local Dovecot over the doveadm protocol at `fence.doveadm.address`. Dovecot picks the `doveadm_password` it checks by the connection's local address, so the password the config gives that address has to be the one in `password_file`. Every backend sets `doveadm_password` at the top level of dovecot.conf, because a move between pools copies the mail with a sync that gets only the top-level settings. The README at the top of the repository says more. That password applies on 127.0.0.1 too. The agent reads anvil's PID with `doveadm process status` to see Dovecot restart. That command talks to the master process's socket, `$base_dir/master`, which master creates for root with mode 0600, so the backend's `service doveadm` must run as root, its default. With another user, doveadm-server can't start and the agent never sees a restart.

Don't run a cron job with `doveadm -A` on a backend. Mail commands for users go through dovproxy, which holds a user's move until the commands it proxies for that user have ended. A local `doveadm -A` bypasses that, and the fence makes it fail each user the backend doesn't own while it still exits 0, so the job never notices.
