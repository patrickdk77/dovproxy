package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"dovproxy/internal/config"

	"github.com/hashicorp/raft"
)

// TLS is the cluster's mutual TLS material: the CA every peer certificate must chain
// to, this proxy's certificate, and the CA of the agents' certificates when
// cluster.tls.agent_ca_file names one.
type TLS struct {
	pool   *x509.CertPool
	cert   tls.Certificate
	agents *x509.CertPool
}

// LoadTLS reads cluster.tls. It returns nil when the files are not set, which the
// config allows only for a cluster of one peer. Each error names its key.
func LoadTLS(cl *config.Cluster) (*TLS, error) { return loadTLS(cl, false) }

// LoadAgentTLS reads cluster.tls for a fence agent or a replicator. Its certificate
// may chain to cluster.tls.agent_ca_file, when set, or to ca_file; the proxies it
// connects to must chain to ca_file.
func LoadAgentTLS(cl *config.Cluster) (*TLS, error) { return loadTLS(cl, true) }

func loadTLS(cl *config.Cluster, agent bool) (*TLS, error) {
	if cl.TLS.CAFile == "" && cl.TLS.CertFile == "" && cl.TLS.KeyFile == "" {
		return nil, nil
	}
	caPEM, err := os.ReadFile(cl.TLS.CAFile)
	if err != nil {
		return nil, fmt.Errorf("cluster.tls.ca_file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("cluster.tls.ca_file: no certificate in %s", cl.TLS.CAFile)
	}
	certPEM, err := os.ReadFile(cl.TLS.CertFile)
	if err != nil {
		return nil, fmt.Errorf("cluster.tls.cert_file: %w", err)
	}
	keyPEM, err := os.ReadFile(cl.TLS.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("cluster.tls.key_file: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		if !x509.NewCertPool().AppendCertsFromPEM(certPEM) {
			return nil, fmt.Errorf("cluster.tls.cert_file: no certificate in %s", cl.TLS.CertFile)
		}
		return nil, fmt.Errorf("cluster.tls.key_file: %w", err)
	}
	leaf := cert.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return nil, fmt.Errorf("cluster.tls.cert_file: %w", err)
		}
	}
	chain := []*x509.Certificate{leaf}
	for _, der := range cert.Certificate[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("cluster.tls.cert_file: %w", err)
		}
		chain = append(chain, c)
	}
	t := &TLS{pool: pool, cert: cert}
	if cl.TLS.AgentCAFile != "" {
		b, err := os.ReadFile(cl.TLS.AgentCAFile)
		if err != nil {
			return nil, fmt.Errorf("cluster.tls.agent_ca_file: %w", err)
		}
		t.agents = x509.NewCertPool()
		if !t.agents.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("cluster.tls.agent_ca_file: no certificate in %s", cl.TLS.AgentCAFile)
		}
	}
	if err := verifyChain(chain, pool); err != nil {
		if !agent || t.agents == nil || verifyChain(chain, t.agents) != nil {
			return nil, fmt.Errorf("cluster.tls.cert_file: %w", err)
		}
	}
	return t, nil
}

// AgentCA reports whether cluster.tls.agent_ca_file names a CA.
func (t *TLS) AgentCA() bool { return t != nil && t.agents != nil }

// Same reports whether t and o hold the same CAs and certificate chain.
func (t *TLS) Same(o *TLS) bool {
	if t == nil || o == nil {
		return t == o
	}
	if !t.pool.Equal(o.pool) || (t.agents == nil) != (o.agents == nil) || (t.agents != nil && !t.agents.Equal(o.agents)) {
		return false
	}
	return slices.EqualFunc(t.cert.Certificate, o.cert.Certificate, bytes.Equal)
}

// verifyChain accepts any extended key usage, because one certificate serves every proxy
// as client and server. tls.RequireAndVerifyClientCert would demand the clientAuth usage
// of it, so the server asks for any certificate and checks the chain here. Any
// certificate the CA signs is a full peer, so the CA must sign nothing else.
func verifyChain(chain []*x509.Certificate, pool *x509.CertPool) error {
	if len(chain) == 0 {
		return errors.New("no peer certificate")
	}
	opts := x509.VerifyOptions{Roots: pool, Intermediates: x509.NewCertPool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
	for _, c := range chain[1:] {
		opts.Intermediates.AddCert(c)
	}
	_, err := chain[0].Verify(opts)
	return err
}

// tlsState holds the material in use, which a reload may swap.
type tlsState struct{ cur atomic.Pointer[TLS] }

func (s *tlsState) verify(cs tls.ConnectionState) error {
	return verifyChain(cs.PeerCertificates, s.cur.Load().pool)
}

// isPeer reports whether a verified chain is a peer's, from cluster.tls.ca_file.
func (s *tlsState) isPeer(chain []*x509.Certificate) bool {
	return verifyChain(chain, s.cur.Load().pool) == nil
}

// rpcServer takes a client certificate that chains to the peers' CA or to the agents'
// CA. The RPC handler limits an agent's certificate to the agent endpoints.
func (s *tlsState) rpcServer() *tls.Config {
	c := s.server()
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		t := s.cur.Load()
		err := verifyChain(cs.PeerCertificates, t.pool)
		if err != nil && t.agents != nil && verifyChain(cs.PeerCertificates, t.agents) == nil {
			return nil
		}
		return err
	}
	return c
}

// server requires a client certificate that chains to the CA. Peers share one
// certificate whatever their names, so neither side checks a host name.
func (s *tlsState) server() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		ClientAuth:       tls.RequireAnyClientCert,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c := s.cur.Load().cert
			return &c, nil
		},
		VerifyConnection: s.verify,
	}
}

func (s *tlsState) client() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.SecP384r1MLKEM1024},
		InsecureSkipVerify: true, // #nosec G402 -- VerifyConnection checks the peer's chain against the current CA pool
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			c := s.cur.Load().cert
			return &c, nil
		},
		VerifyConnection: s.verify,
	}
}

// stream is raft's StreamLayer over the mutual TLS listener. Addr is the address the
// other peers know this proxy by, which raft sends them as its own.
type stream struct {
	net.Listener
	advertise string
	tls       *tlsState
	mapAddr   func(string) string
	handshake time.Duration
}

type peerAddr string

func (a peerAddr) Network() string { return "tcp" }
func (a peerAddr) String() string  { return string(a) }

func (s *stream) Addr() net.Addr { return peerAddr(s.advertise) }

// Accept hands raft a connection whose handshake runs, with a time limit, on its first
// read or write. raft sets no deadline on the connections it accepts.
func (s *stream) Accept() (net.Conn, error) {
	c, err := s.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &handshakeConn{Conn: c.(*tls.Conn), limit: s.handshake}, nil
}

type handshakeConn struct {
	*tls.Conn
	limit time.Duration
	once  sync.Once
	err   error
}

func (c *handshakeConn) handshake() error {
	c.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), c.limit)
		defer cancel()
		if c.err = c.HandshakeContext(ctx); c.err != nil {
			_ = c.Close()
		}
	})
	return c.err
}

func (c *handshakeConn) Read(b []byte) (int, error) {
	if err := c.handshake(); err != nil {
		return 0, err
	}
	return c.Conn.Read(b)
}

func (c *handshakeConn) Write(b []byte) (int, error) {
	if err := c.handshake(); err != nil {
		return 0, err
	}
	return c.Conn.Write(b)
}

func (s *stream) Dial(addr raft.ServerAddress, timeout time.Duration) (net.Conn, error) {
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: s.tls.client()}
	return d.DialContext(context.Background(), "tcp", s.mapAddr(string(addr)))
}
