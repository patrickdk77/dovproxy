package cluster

import (
	"context"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

// tcpGate forwards each TCP connection it accepts to an address. While shut, it closes
// the connections it carries and every new one at once.
type tcpGate struct {
	ctx   context.Context
	ln    net.Listener
	to    string
	mu    sync.Mutex
	shut  bool
	conns map[net.Conn]bool
}

func newTCPGate(t *testing.T, to string) *tcpGate {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := &tcpGate{ctx: t.Context(), ln: ln, to: to, conns: map[net.Conn]bool{}}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go g.pipe(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		g.set(true)
	})
	return g
}

func (g *tcpGate) addr() string { return g.ln.Addr().String() }

func (g *tcpGate) hold(c net.Conn) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.shut {
		_ = c.Close()
		return false
	}
	g.conns[c] = true
	return true
}

func (g *tcpGate) drop(cs ...net.Conn) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, c := range cs {
		_ = c.Close()
		delete(g.conns, c)
	}
}

func (g *tcpGate) pipe(c net.Conn) {
	if !g.hold(c) {
		return
	}
	u, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(g.ctx, "tcp", g.to)
	if err != nil {
		g.drop(c)
		return
	}
	if !g.hold(u) {
		g.drop(c)
		return
	}
	go func() {
		_, _ = io.Copy(u, c)
		g.drop(c, u)
	}()
	_, _ = io.Copy(c, u)
	g.drop(c, u)
}

// set shuts the gate or opens it again.
func (g *tcpGate) set(shut bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.shut = shut
	if shut {
		for c := range g.conns {
			_ = c.Close()
		}
		clear(g.conns)
	}
}

// peerCut stands between the peers of a test cluster: peer i reaches peer j's Raft and
// RPC listeners through gates of its own, which cut shuts.
type peerCut struct {
	c     *testCluster
	n     int
	gates map[[2]int][2]*tcpGate
}

func newPeerCut(t *testing.T, c *testCluster, n int) *peerCut {
	t.Helper()
	p := &peerCut{c: c, n: n, gates: map[[2]int][2]*tcpGate{}}
	for i := range n {
		for j := range n {
			if i != j {
				p.gates[[2]int{i, j}] = [2]*tcpGate{newTCPGate(t, p.listen(j, 0)), newTCPGate(t, p.listen(j, 1))}
			}
		}
	}
	return p
}

func (p *peerCut) listen(j, service int) string {
	return net.JoinHostPort(peerHost(j), strconv.Itoa(p.c.port[service]))
}

// mapAddr is peer i's mapAddr.
func (p *peerCut) mapAddr(i int) func(string) string {
	return func(a string) string {
		for j := range p.n {
			for service := range 2 {
				if j != i && a == p.listen(j, service) {
					return p.gates[[2]int{i, j}][service].addr()
				}
			}
		}
		return a
	}
}

// cut shuts the link between peers i and j, both ways.
func (p *peerCut) cut(i, j int) { p.set(i, j, true) }

// heal opens the link between peers i and j again.
func (p *peerCut) heal(i, j int) { p.set(i, j, false) }

func (p *peerCut) set(i, j int, shut bool) {
	for _, k := range [][2]int{{i, j}, {j, i}} {
		for _, g := range p.gates[k] {
			g.set(shut)
		}
	}
}
