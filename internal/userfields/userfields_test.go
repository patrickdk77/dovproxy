package userfields

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"dovproxy/internal/authclient"
	"dovproxy/internal/route"
	"dovproxy/internal/userdb"
)

var testBackends = []route.Backend{{ID: "b1", Address: "192.0.2.10"}, {ID: "b2", Address: "mail-b2.example.com"}}

func testEnv() Env {
	return Env{
		User:      "alice@example.com",
		Backends:  testBackends,
		Port:      143,
		Local:     netip.MustParseAddrPort("192.0.2.1:143"),
		RealLocal: netip.MustParseAddr("192.0.2.2"),
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			switch host {
			case "b1-alias.example.com":
				return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
			case "elsewhere.example.com":
				return []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("198.51.100.8")}, nil
			case "self.example.com":
				return []netip.Addr{netip.MustParseAddr("192.0.2.2")}, nil
			case "self-second.example.com":
				return []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("192.0.2.2")}, nil
			case "mail-b2.example.com":
				return []netip.Addr{netip.MustParseAddr("192.0.2.20")}, nil
			}
			return nil, errors.New("no such host")
		},
	}
}

// kv builds fields from "key=value" and bare "key" strings.
func kv(ss ...string) []Field {
	out := make([]Field, 0, len(ss))
	for _, s := range ss {
		k, v, ok := strings.Cut(s, "=")
		out = append(out, Field{Key: k, Value: v, Flag: !ok})
	}
	return out
}

func TestMergeUserdbOverPassdb(t *testing.T) {
	got := Merge(kv("a=1", "b=2", "a=3"), kv("b=4", "c=5"))
	want := kv("a=3", "b=4", "c=5")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Merge = %v, want %v", got, want)
	}
}

// host, hostip and port come from the reply that sets host.
func TestMergeHostFieldsFromOneReply(t *testing.T) {
	for _, c := range []struct {
		name           string
		passdb, userdb []Field
		want           []Field
	}{
		{"userdb host drops the passdb hostip and port", kv("host=a.example.com", "hostip=192.0.2.30", "port=1143", "x=1"), kv("host=198.51.100.7"),
			kv("x=1", "host=198.51.100.7")},
		{"userdb host keeps its own hostip and port", kv("host=a.example.com", "hostip=192.0.2.30", "port=1143"), kv("host=b.example.com", "hostip=198.51.100.7", "port=2143"),
			kv("host=b.example.com", "hostip=198.51.100.7", "port=2143")},
		{"passdb host keeps its port over a userdb port", kv("host=198.51.100.7", "port=1143"), kv("port=2143", "hostip=192.0.2.30", "y=2"),
			kv("host=198.51.100.7", "port=1143", "y=2")},
		{"without a host the fields merge key by key", kv("port=1143"), kv("port=2143"), kv("port=2143")},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := Merge(c.passdb, c.userdb); !reflect.DeepEqual(got, c.want) {
				t.Fatalf("Merge = %v, want %v", got, c.want)
			}
		})
	}
}

func TestWantOf(t *testing.T) {
	w := WantOf(kv("dovproxy_backend=b1", "dovproxy_group=g1", "x=y", "dovproxy_backend=b2", "dovproxy_group=g2"))
	if w != (route.Want{Backend: "b2", Group: "g2"}) {
		t.Fatalf("WantOf = %+v", w)
	}
}

func TestHostFailureAfter(t *testing.T) {
	if d := (Result{}).HostFailureAfter(); d != 30*time.Second {
		t.Errorf("default %v, want 30s", d)
	}
	if d := (Result{FailureAfterSet: true}).HostFailureAfter(); d != 0 {
		t.Errorf("set to 0: %v", d)
	}
}

func TestFromAuthAndUserdb(t *testing.T) {
	a := FromAuth([]authclient.Param{{Key: "nologin", Flag: true}, {Key: "reason", Value: "x"}})
	if !reflect.DeepEqual(a, []Field{{Key: "nologin", Flag: true}, {Key: "reason", Value: "x"}}) {
		t.Fatalf("FromAuth = %v", a)
	}
	u := FromUserdb([]userdb.Field{{Key: "host", Value: "h"}})
	if !reflect.DeepEqual(u, []Field{{Key: "host", Value: "h"}}) {
		t.Fatalf("FromUserdb = %v", u)
	}
}

func TestDecideEachField(t *testing.T) {
	ip := netip.MustParseAddrPort
	for _, c := range []struct {
		name   string
		fields []Field
		want   Result
	}{
		{"none", nil, Result{DestUser: "alice@example.com"}},
		{"dovproxy_backend", kv("dovproxy_backend=b2"), Result{Want: route.Want{Backend: "b2"}, DestUser: "alice@example.com"}},
		{"dovproxy_group", kv("dovproxy_group=g1"), Result{Want: route.Want{Group: "g1"}, DestUser: "alice@example.com"}},
		{"session cache no", kv("dovproxy_session_cache=no"), Result{NoSessionCache: true, DestUser: "alice@example.com"}},
		{"session cache NO", kv("dovproxy_session_cache=NO"), Result{NoSessionCache: true, DestUser: "alice@example.com"}},
		{"session cache yes", kv("dovproxy_session_cache=yes"), Result{DestUser: "alice@example.com"}},
		{"session cache flag", kv("dovproxy_session_cache"), Result{DestUser: "alice@example.com"}},
		{"nologin", kv("nologin"), Result{Nologin: true, DestUser: "alice@example.com"}},
		{"nologin reason", kv("nologin=y", "reason=Moved"), Result{Nologin: true, Reason: "Moved", HasReason: true, DestUser: "alice@example.com"}},
		{"reason alone", kv("reason=Moved"), Result{Reason: "Moved", HasReason: true, DestUser: "alice@example.com"}},
		{"destuser", kv("destuser=bob@example.com"), Result{DestUser: "bob@example.com"}},
		{"proxy_timeout seconds", kv("proxy_timeout=3"), Result{Timeout: 3 * time.Second, DestUser: "alice@example.com"}},
		{"proxy_timeout interval", kv("proxy_timeout=1500ms"), Result{Timeout: 1500 * time.Millisecond, DestUser: "alice@example.com"}},
		{"proxy_timeout minutes", kv("proxy_timeout=2 mins"), Result{Timeout: 2 * time.Minute, DestUser: "alice@example.com"}},
		{"proxy_timeout 0", kv("proxy_timeout=0"), Result{DestUser: "alice@example.com"}},
		{"source_ip", kv("source_ip=192.0.2.3"), Result{Source: netip.MustParseAddr("192.0.2.3"), DestUser: "alice@example.com"}},
		{"source_ip empty", kv("source_ip="), Result{DestUser: "alice@example.com"}},
		{"proxy_not_trusted", kv("proxy_not_trusted"), Result{NotTrusted: true, DestUser: "alice@example.com"}},
		{"proxy", kv("proxy"), Result{DestUser: "alice@example.com"}},
		{"proxy_maybe", kv("proxy_maybe"), Result{DestUser: "alice@example.com"}},
		{"port alone", kv("port=993"), Result{DestUser: "alice@example.com"}},
		{"hostip alone", kv("hostip=198.51.100.7"), Result{DestUser: "alice@example.com"}},
		{"proxy_host_immediate_failure_after", kv("proxy_host_immediate_failure_after=5s"), Result{FailureAfter: 5 * time.Second, FailureAfterSet: true, DestUser: "alice@example.com"}},
		{"proxy_refresh", kv("proxy_refresh=10"), Result{DestUser: "alice@example.com"}},
		{"host is a backend address", kv("host=192.0.2.10"), Result{Want: route.Want{Backend: "b1"}, DestUser: "alice@example.com"}},
		{"host is a backend name", kv("host=MAIL-B2.example.com"), Result{Want: route.Want{Backend: "b2"}, DestUser: "alice@example.com"}},
		{"host resolves to a backend", kv("host=b1-alias.example.com"), Result{Want: route.Want{Backend: "b1"}, DestUser: "alice@example.com"}},
		{"host with port is still the backend", kv("host=192.0.2.10", "port=10143"), Result{Want: route.Want{Backend: "b1"}, DestUser: "alice@example.com"}},
		{"host outside", kv("host=198.51.100.7"), Result{Direct: ip("198.51.100.7:143"), Host: "198.51.100.7", DestUser: "alice@example.com"}},
		{"host outside with port", kv("host=198.51.100.7", "port=1143"), Result{Direct: ip("198.51.100.7:1143"), Host: "198.51.100.7", DestUser: "alice@example.com"}},
		{"host name outside takes the first address", kv("host=elsewhere.example.com"), Result{Direct: ip("198.51.100.7:143"), Host: "elsewhere.example.com", DestUser: "alice@example.com"}},
		{"hostip names the address", kv("host=unresolvable.example.com", "hostip=198.51.100.9"), Result{Direct: ip("198.51.100.9:143"), Host: "unresolvable.example.com", DestUser: "alice@example.com"}},
		{"hostip is a backend", kv("host=unresolvable.example.com", "hostip=192.0.2.10"), Result{Want: route.Want{Backend: "b1"}, DestUser: "alice@example.com"}},
		{"IPv6 host in brackets", kv("host=[2001:db8::7]", "port=1143"), Result{Direct: ip("[2001:db8::7]:1143"), Host: "[2001:db8::7]", DestUser: "alice@example.com"}},
		{"proxy_maybe to itself", kv("proxy_maybe", "host=192.0.2.2", "destuser=bob@example.com"), Result{DestUser: "alice@example.com"}},
		{"proxy_maybe to itself by name", kv("proxy_maybe", "host=self.example.com", "port=143"), Result{DestUser: "alice@example.com"}},
		{"proxy_maybe to itself on another port", kv("proxy_maybe", "host=192.0.2.2", "port=1143"), Result{Direct: ip("192.0.2.2:1143"), Host: "192.0.2.2", DestUser: "alice@example.com"}},
		{"proxy_maybe elsewhere", kv("proxy_maybe", "host=198.51.100.7"), Result{Direct: ip("198.51.100.7:143"), Host: "198.51.100.7", DestUser: "alice@example.com"}},
		{"proxy to itself is the loop check, not proxy_maybe", kv("proxy", "host=192.0.2.2"), Result{Direct: ip("192.0.2.2:143"), Host: "192.0.2.2", DestUser: "alice@example.com"}},
		{"the loop check needs the same user", kv("host=192.0.2.1", "destuser=bob@example.com"), Result{Direct: ip("192.0.2.1:143"), Host: "192.0.2.1", DestUser: "bob@example.com"}},
		{"ssl to itself with proxy_maybe proxies nothing", kv("proxy_maybe", "host=192.0.2.2", "ssl=yes"), Result{Ignored: []string{"ssl"}, DestUser: "alice@example.com"}},
		{"host given as the address of a backend configured by name", kv("host=192.0.2.20"), Result{Want: route.Want{Backend: "b2"}, DestUser: "alice@example.com"}},
		{"proxy_maybe to a name whose second address is this server", kv("proxy_maybe", "host=self-second.example.com"), Result{DestUser: "alice@example.com"}},
		{"proxy_maybe to an address of auth_proxy_self", kv("proxy_maybe", "host=198.51.100.50"), Result{DestUser: "alice@example.com"}},
		{"proxy_maybe to itself drops an empty destuser", kv("proxy_maybe", "host=192.0.2.2", "destuser="), Result{DestUser: "alice@example.com"}},
		{"proxy_maybe to itself drops a destuser with a control character", kv("proxy_maybe", "host=192.0.2.2", "destuser=bob\x01@example.com"), Result{DestUser: "alice@example.com"}},
		{"ssl to a host outside", kv("host=198.51.100.7", "ssl=yes"), Result{Direct: ip("198.51.100.7:993"), Host: "198.51.100.7", TLS: TLSSSL, DestUser: "alice@example.com"}},
		{"ssl any-cert with a port", kv("host=198.51.100.7", "port=1993", "ssl=any-cert"), Result{Direct: ip("198.51.100.7:1993"), Host: "198.51.100.7", TLS: TLSSSL, AnyCert: true, DestUser: "alice@example.com"}},
		{"starttls to a host outside", kv("host=198.51.100.7", "starttls=yes"), Result{Direct: ip("198.51.100.7:143"), Host: "198.51.100.7", TLS: TLSStartTLS, DestUser: "alice@example.com"}},
		{"ssl and starttls is starttls", kv("host=198.51.100.7", "ssl=any-cert", "starttls=yes"), Result{Direct: ip("198.51.100.7:143"), Host: "198.51.100.7", TLS: TLSStartTLS, AnyCert: true, DestUser: "alice@example.com"}},
		{"ssl to a backend is ignored", kv("host=192.0.2.10", "ssl=yes"), Result{Want: route.Want{Backend: "b1"}, Ignored: []string{"ssl"}, DestUser: "alice@example.com"}},
		{"starttls without host is ignored", kv("starttls=any-cert"), Result{Ignored: []string{"starttls"}, DestUser: "alice@example.com"}},
		{"ssl with proxy_maybe and no host is ignored", kv("proxy_maybe", "ssl=yes"), Result{Ignored: []string{"ssl"}, DestUser: "alice@example.com"}},
		{"ssl with nologin", kv("nologin", "host=198.51.100.7", "ssl=yes"), Result{Nologin: true, DestUser: "alice@example.com"}},
		{"proxy with nologin proxies", kv("proxy", "nologin", "reason=Moved", "host=198.51.100.7"), Result{Direct: ip("198.51.100.7:143"), Host: "198.51.100.7", Reason: "Moved", HasReason: true, DestUser: "alice@example.com"}},
		{"proxy with nologin and no host goes to a backend", kv("nologin", "proxy"), Result{DestUser: "alice@example.com"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			env := testEnv()
			env.SSLPort = 993
			env.ProxySelf = []netip.Addr{netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("198.51.100.50"), netip.MustParseAddr("2001:db8::50")}
			got, err := Decide(context.Background(), c.fields, env)
			if err != nil {
				t.Fatal(err)
			}
			got.Warnings = nil
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("got  %+v\nwant %+v", got, c.want)
			}
		})
	}
}

// A host IP that matches no backend while a backend configured by name does not
// resolve may be that backend's address: the login gets auth's temp failure, not a
// direct connection. A host that matches another backend still goes there.
func TestDecideBackendNameDoesNotResolve(t *testing.T) {
	env := testEnv()
	env.Backends = append(env.Backends, route.Backend{ID: "b3", Address: "down.example.com"})
	for _, host := range []string{"198.51.100.7", "elsewhere.example.com"} {
		_, err := Decide(context.Background(), kv("host="+host), env)
		var fe *Error
		if !errors.As(err, &fe) || fe.Kind != Lookup || fe.Field != "host" || !strings.Contains(fe.Msg, "down.example.com") {
			t.Errorf("host %s: %v, want a Lookup error naming the backend", host, err)
		}
	}
	for host, b := range map[string]string{"192.0.2.10": "b1", "192.0.2.20": "b2", "mail-b2.example.com": "b2"} {
		r, err := Decide(context.Background(), kv("host="+host), env)
		if err != nil || r.Want.Backend != b {
			t.Errorf("host %s: %+v %v, want backend %s", host, r, err, b)
		}
	}
}

func TestDecideRefusals(t *testing.T) {
	for _, c := range []struct {
		name   string
		fields []Field
		kind   Kind
		field  string
	}{
		{"empty host", kv("host="), Invalid, "host"},
		{"bad hostip", kv("hostip=999.1.2.3"), Invalid, "hostip"},
		{"port 0", kv("port=0"), Invalid, "port"},
		{"port too big", kv("port=65536"), Invalid, "port"},
		{"port with sign", kv("port=+143"), Invalid, "port"},
		{"port not a number", kv("port=imap"), Invalid, "port"},
		{"bad source_ip", kv("source_ip=nowhere"), Invalid, "source_ip"},
		{"proxy_timeout without units", kv("proxy_timeout=3 x"), Invalid, "proxy_timeout"},
		{"proxy_timeout empty", kv("proxy_timeout="), Invalid, "proxy_timeout"},
		{"bad proxy_host_immediate_failure_after", kv("proxy_host_immediate_failure_after=5"), Invalid, "proxy_host_immediate_failure_after"},
		{"bad proxy_refresh", kv("proxy_refresh=5s"), Invalid, "proxy_refresh"},
		{"validation before nologin", kv("nologin", "port=0"), Invalid, "port"},
		{"host does not resolve", kv("host=nowhere.example.com"), Lookup, "host"},
		{"host and hostip differ", kv("host=198.51.100.7", "hostip=198.51.100.8"), Proxy, "hostip"},
		{"host names another backend than dovproxy_backend", kv("dovproxy_backend=b2", "host=192.0.2.10"), Proxy, "host"},
		{"host outside with dovproxy_backend", kv("dovproxy_backend=b1", "host=198.51.100.7"), Proxy, "host"},
		{"loop", kv("host=192.0.2.1"), Proxy, "host"},
		{"empty destuser", kv("destuser="), Proxy, "destuser"},
		{"destuser with a control character", kv("destuser=bob\x01@example.com"), Credentials, "destuser"},
		{"destuser with DEL", kv("destuser=bob\x7f@example.com"), Credentials, "destuser"},
		{"proxy_maybe elsewhere keeps the destuser checks", kv("proxy_maybe", "host=198.51.100.7", "destuser="), Proxy, "destuser"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Decide(context.Background(), c.fields, testEnv())
			var fe *Error
			if !errors.As(err, &fe) {
				t.Fatalf("err = %v, want a field error", err)
			}
			if fe.Kind != c.kind || fe.Field != c.field {
				t.Fatalf("got kind %d field %s (%v), want kind %d field %s", fe.Kind, fe.Field, fe, c.kind, c.field)
			}
		})
	}
}

func TestDecideCombined(t *testing.T) {
	r, err := Decide(context.Background(), kv("host=198.51.100.7", "port=1143", "destuser=old@example.net",
		"proxy_timeout=7", "source_ip=192.0.2.4", "proxy_not_trusted", "dovproxy_session_cache=no", "dovproxy_group=g1"), testEnv())
	if err != nil {
		t.Fatal(err)
	}
	want := Result{Direct: netip.MustParseAddrPort("198.51.100.7:1143"), Host: "198.51.100.7", DestUser: "old@example.net",
		Timeout: 7 * time.Second, Source: netip.MustParseAddr("192.0.2.4"), NotTrusted: true, NoSessionCache: true}
	if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], GroupField) {
		t.Fatalf("warnings %v, want one about %s", r.Warnings, GroupField)
	}
	r.Warnings = nil
	if !reflect.DeepEqual(r, want) {
		t.Fatalf("got  %+v\nwant %+v", r, want)
	}

	r, err = Decide(context.Background(), kv("dovproxy_backend=b1", "host=192.0.2.10", "destuser=Bob@Example.com", "proxy_timeout=2s"), testEnv())
	if err != nil {
		t.Fatal(err)
	}
	if r.Want.Backend != "b1" || r.Direct.IsValid() || r.DestUser != "Bob@Example.com" || r.Timeout != 2*time.Second {
		t.Fatalf("got %+v", r)
	}

	r, err = Decide(context.Background(), kv("nologin", "reason=Moved", "host=198.51.100.7", "ssl=yes"), testEnv())
	if err != nil || !r.Nologin || r.Reason != "Moved" || r.Direct.IsValid() {
		t.Fatalf("nologin with proxy fields: %+v %v", r, err)
	}

	r, err = Decide(context.Background(), kv("dovproxy_session_cache=maybe"), testEnv())
	if err != nil || !r.NoSessionCache || len(r.Warnings) != 1 {
		t.Fatalf("a value neither yes nor no: %+v %v", r, err)
	}
}

func TestDecideNeedsNoLookupForABackendName(t *testing.T) {
	env := testEnv()
	env.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		t.Fatal("looked up a host that names a backend")
		return nil, nil
	}
	r, err := Decide(context.Background(), kv("host=mail-b2.example.com"), env)
	if err != nil || r.Want.Backend != "b2" {
		t.Fatalf("got %+v %v", r, err)
	}
}

func TestDecidePrecedence(t *testing.T) {
	for _, c := range []struct {
		name           string
		passdb, userdb []Field
		check          func(Result) bool
	}{
		{"userdb dovproxy_backend wins", kv("dovproxy_backend=b1"), kv("dovproxy_backend=b2"), func(r Result) bool { return r.Want.Backend == "b2" }},
		{"passdb dovproxy_backend stays", kv("dovproxy_backend=b1"), kv("dovproxy_group=g1"), func(r Result) bool { return r.Want == route.Want{Backend: "b1", Group: "g1"} }},
		{"userdb session cache yes wins", kv("dovproxy_session_cache=no"), kv("dovproxy_session_cache=yes"), func(r Result) bool { return !r.NoSessionCache }},
		{"userdb session cache no wins", kv("dovproxy_session_cache=yes"), kv("dovproxy_session_cache=no"), func(r Result) bool { return r.NoSessionCache }},
		{"passdb nologin stays", kv("nologin", "reason=from passdb"), kv("host=198.51.100.7"), func(r Result) bool { return r.Nologin && r.Reason == "from passdb" }},
		{"userdb reason wins", kv("nologin", "reason=from passdb"), kv("reason=from userdb"), func(r Result) bool { return r.Nologin && r.Reason == "from userdb" }},
		{"userdb host wins", kv("host=192.0.2.10"), kv("host=198.51.100.7"), func(r Result) bool { return r.Direct == netip.MustParseAddrPort("198.51.100.7:143") }},
		{"userdb host name goes where it resolves, not to the passdb hostip", kv("host=192.0.2.10", "hostip=192.0.2.10", "port=1143"), kv("host=elsewhere.example.com"),
			func(r Result) bool { return r.Direct == netip.MustParseAddrPort("198.51.100.7:143") }},
		{"userdb destuser wins", kv("destuser=a@example.com"), kv("destuser=b@example.com"), func(r Result) bool { return r.DestUser == "b@example.com" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, err := Decide(context.Background(), Merge(c.passdb, c.userdb), testEnv())
			if err != nil || !c.check(r) {
				t.Fatalf("got %+v %v", r, err)
			}
		})
	}
}
