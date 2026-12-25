package cluster

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

const codeForbidden = "forbidden"

var errForbidden = errors.New("forbidden")

// agentCert is the context key of the leaf certificate of a client whose certificate
// does not chain to cluster.tls.ca_file.
type agentCert struct{}

// agentPath reports whether a certificate from cluster.tls.agent_ca_file may call the
// RPC endpoint p: the fence agents' endpoints and the replicators' report.
func agentPath(p string) bool {
	return p == "/v1/replica/report" || strings.HasPrefix(p, "/v1/agent/")
}

// maxAgentBody is the largest request body a client whose certificate does not chain
// to cluster.tls.ca_file may send.
const maxAgentBody = 1 << 20

// rpcAuth refuses every endpoint but the agent ones to a client whose certificate does
// not chain to cluster.tls.ca_file, and hands the agent endpoints its certificate and
// at most maxAgentBody bytes of its body.
func (n *Node) rpcAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var leaf *x509.Certificate
		var body *cappedBody
		if r.TLS == nil || !n.tls.isPeer(r.TLS.PeerCertificates) {
			if p := r.URL.Path; r.URL.RawPath != "" || p != path.Clean(p) || !agentPath(p) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(rpcErr{Error: "an agent certificate may call only the agent endpoints", Code: codeForbidden})
				return
			}
			if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				leaf = r.TLS.PeerCertificates[0]
			}
			r = r.WithContext(context.WithValue(r.Context(), agentCert{}, leaf))
			body = &cappedBody{ReadCloser: http.MaxBytesReader(w, r.Body, maxAgentBody)}
			r.Body = body
		}
		next.ServeHTTP(w, r)
		if body != nil && body.over {
			var dns []string
			cn := ""
			if leaf != nil {
				dns, cn = leaf.DNSNames, leaf.Subject.CommonName
			}
			n.log.Warn("refused an agent request body over the size limit", "path", r.URL.Path, "limit", maxAgentBody,
				"dns_names", dns, "common_name", cn, "remote", r.RemoteAddr)
		}
	})
}

// cappedBody notes when a read went past the limit of the body it wraps.
type cappedBody struct {
	io.ReadCloser
	over bool
}

func (b *cappedBody) Read(p []byte) (int, error) {
	k, err := b.ReadCloser.Read(p)
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		b.over = true
	}
	return k, err
}

// certNames are the backend IDs an agent certificate is bound to: its DNS SANs, or its
// CN when it has no DNS SAN.
func certNames(c *x509.Certificate) []string {
	switch {
	case c == nil:
		return nil
	case len(c.DNSNames) > 0:
		return c.DNSNames
	case c.Subject.CommonName != "":
		return []string{c.Subject.CommonName}
	}
	return nil
}

// agentFor refuses a request about backend id from an agent certificate that does not
// name it. A peer certificate may ask about any backend.
func (n *Node) agentFor(r *http.Request, id string) error {
	return n.certFor(r, id, "backend", "refused an agent certificate that does not name the backend it asked for",
		"this agent certificate does not name backend %q")
}

// replicaFor refuses a replicator's report of side from an agent certificate that does
// not name the side. A peer certificate may report any side.
func (n *Node) replicaFor(r *http.Request, side string) error {
	return n.certFor(r, side, "side", "refused a replicator certificate that does not name the side it reported",
		"this replicator certificate does not name side %q")
}

// certFor refuses a request about id, logged under key, from an agent certificate that
// does not name id, with the log line msg and the error text refusal.
func (n *Node) certFor(r *http.Request, id, key, msg, refusal string) error {
	v := r.Context().Value(agentCert{})
	if v == nil {
		return nil
	}
	leaf, _ := v.(*x509.Certificate)
	if slices.Contains(certNames(leaf), id) {
		return nil
	}
	var dns []string
	cn := ""
	var raw []byte
	if leaf != nil {
		dns, cn, raw = leaf.DNSNames, leaf.Subject.CommonName, leaf.Raw
	}
	short := id[:min(len(id), refusalIDLog)]
	if n.refused.due(raw, key+"\x00"+id, time.Now()) {
		n.log.Warn(msg, "path", r.URL.Path, key, short, "dns_names", dns, "common_name", cn, "remote", r.RemoteAddr)
	}
	return fmt.Errorf("%w: "+refusal, errForbidden, short)
}

// refusalEvery is how often the refusal of one certificate asking about one backend
// is logged.
const refusalEvery = time.Minute

// refusalMax bounds the pairs of certificate and backend ID that refusalLog tracks
// within one refusalEvery; past it, a new pair is not logged.
const refusalMax = 1024

// refusalIDLog is how many bytes of the backend ID a refusal's line and reply carry.
const refusalIDLog = 255

// refusalLog holds when the refusal of each pair of certificate and backend ID was
// last logged.
type refusalLog struct {
	mu    sync.Mutex
	at    map[refusalKey]time.Time
	swept time.Time
}

type refusalKey struct {
	cert, id [sha256.Size]byte
}

// due reports whether the refusal of the certificate raw asking about id is to be
// logged at now, and notes it when it is.
func (l *refusalLog) due(raw []byte, id string, now time.Time) bool {
	k := refusalKey{cert: sha256.Sum256(raw), id: sha256.Sum256([]byte(id))}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.at == nil {
		l.at = map[refusalKey]time.Time{}
	}
	if now.Sub(l.swept) >= refusalEvery {
		maps.DeleteFunc(l.at, func(_ refusalKey, t time.Time) bool { return now.Sub(t) >= refusalEvery })
		l.swept = now
	}
	if t, ok := l.at[k]; ok && now.Sub(t) < refusalEvery || !ok && len(l.at) >= refusalMax {
		return false
	}
	l.at[k] = now
	return true
}

// NamesAgent checks that t's certificate may speak for backend id: a certificate that
// chains to cluster.tls.ca_file may, and any other must name id the way the proxies
// require, in a DNS SAN, or in its CN when it has no DNS SAN.
func (t *TLS) NamesAgent(id string) error { return t.names("fence.id", "backend", id) }

// NamesSide is NamesAgent for a replicator's side id.
func (t *TLS) NamesSide(id string) error { return t.names("replicate.id", "side", id) }

func (t *TLS) names(key, what, id string) error {
	if t == nil || len(t.cert.Certificate) == 0 {
		return nil
	}
	leaf := t.cert.Leaf
	if leaf == nil {
		var err error
		if leaf, err = x509.ParseCertificate(t.cert.Certificate[0]); err != nil {
			return fmt.Errorf("cluster.tls.cert_file: %w", err)
		}
	}
	chain := []*x509.Certificate{leaf}
	for _, der := range t.cert.Certificate[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("cluster.tls.cert_file: %w", err)
		}
		chain = append(chain, c)
	}
	if verifyChain(chain, t.pool) == nil || slices.Contains(certNames(leaf), id) {
		return nil
	}
	return fmt.Errorf("cluster.tls.cert_file: the certificate does not name %s %q in a DNS SAN, or in its CN when it has no DNS SAN, "+
		"so the proxies refuse it for this %s (DNS SANs %v, CN %q)", key, id, what, leaf.DNSNames, leaf.Subject.CommonName)
}
