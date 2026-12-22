# dovproxy

dovproxy is a proxy for Dovecot 2.4. It sits in front of Dovecot backends and handles the client side of IMAP, POP3 and ManageSieve: TLS, STARTTLS, the PROXY protocol and the login. Every login goes to Dovecot's own auth service over the auth-client protocol, so any mechanism Dovecot supports works. After a login, dovproxy logs in to the user's backend as a master user and passes the session through.

It reads its listeners, certificates and TLS settings from dovecot.conf by running `doveconf`, and makes its TLS decisions through OpenSSL 3.5, the library Dovecot links. Settings Dovecot doesn't know go in `dovproxy.yaml`.

What it does now:

- static backends, with a routing file that maps users to backends
- an auth cache and a session cache for chosen source networks, so a webmail client that logs in and out on every page reuses a parked backend connection
- Prometheus metrics on the admin port, and a Grafana dashboard in `deploy/grafana`
- `/readyz` and `/healthz` on the admin port, and a drain on SIGTERM
- `dovproxy replicate`, which keeps one storage server's mail in sync with a mirror using Dovecot events and `doveadm sync`, set up in the `replicate` block of `dovproxy.yaml`

## Build

dovproxy links OpenSSL 3.5 and zlib through cgo. `make build` builds `bin/dovproxy` in a `golang:1.27-alpine3.25` container, the Alpine release the Dovecot image uses.

The Dockerfile builds an image that holds only the binary. It runs inside the Dovecot image, which has doveconf and the libraries it links:

```
docker build --build-arg BUILD_VERSION=<version> -t dovproxy:<version> .
```

## Test

`make test` runs go vet and the unit tests with the race detector in the same container. `CGO_CPUS` picks the CPUs the container may use.

## Run

```
dovproxy proxy -config /etc/dovproxy/dovproxy.yaml
dovproxy config -config /etc/dovproxy/dovproxy.yaml
dovproxy replicate -config /etc/dovproxy/dovproxy.yaml
```

`dovproxy config` loads the config and doveconf and prints what the proxy would use.

A small `dovproxy.yaml`:

```yaml
dovecot:
  config: /etc/dovecot/dovecot.conf
  auth:
    client_socket: /run/dovecot-auth/auth-client
    userdb_socket: /run/dovecot-auth/auth-userdb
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

The routing file maps users to backend IDs. `"*": mail1` sends every user to `mail1`.

Each backend needs a master passdb that accepts the proxy's master user from the proxies' addresses. The proxies' addresses also go in the backend's `login_trusted_networks`, so the backend logs the client's address instead of the proxy's.

## License

MIT. See `LICENSE`.
