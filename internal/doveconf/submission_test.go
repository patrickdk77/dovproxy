package doveconf

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func loadSubmission(t *testing.T, fixture, mode string, edit func(*FixtureRunner)) (*Snapshot, *FixtureRunner, error) {
	t.Helper()
	fx, err := ReadFixture(readFile(t, "testdata/"+fixture))
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(fx)
	}
	rec := &countRunner{inner: fx}
	snap, err := (&Loader{Runner: rec, SubmissionMode: mode}).Load(context.Background())
	return snap, fx, err
}

// countRunner notes the runs a load makes.
type countRunner struct {
	inner *FixtureRunner
	mu    sync.Mutex
	runs  []string
}

func (c *countRunner) Run(ctx context.Context, args ...string) ([]byte, error) {
	return c.RunOpts(ctx, RunOpts{}, args...)
}

func (c *countRunner) RunOpts(ctx context.Context, o RunOpts, args ...string) ([]byte, error) {
	c.mu.Lock()
	c.runs = append(c.runs, optsKey(o)+strings.Join(args, " "))
	c.mu.Unlock()
	return c.inner.RunOpts(ctx, o, args...)
}

const submissionQuery = "doveconf -P -f protocol=submission hostname submission_max_mail_size submission_max_recipients submission_logout_format " +
	"submission_add_received_header mail_utf8_extensions submission_relay_host submission_relay_port submission_relay_trusted submission_relay_user " +
	"submission_relay_master_user submission_relay_password submission_relay_ssl submission_relay_ssl_verify submission_relay_rawlog_dir " +
	"submission_relay_max_idle_time submission_relay_connect_timeout submission_relay_command_timeout rawlog_dir"

// protocols listing submission with no submission block is backend mode: the
// submission-login listeners and the login settings for protocol submission.
func TestSubmissionBackendLoad(t *testing.T) {
	snap, _, err := loadSubmission(t, "sub-backend.txt", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if snap.SubmissionMode != "backend" || !slices.Contains(snap.Protocols, "submission") {
		t.Fatalf("mode %q protocols %v", snap.SubmissionMode, snap.Protocols)
	}
	var got []string
	for _, ln := range snap.Listeners {
		if ln.Protocol == "submission" {
			got = append(got, ln.Name+":"+strconv.Itoa(ln.Port)+":"+boolS(ln.SSL)+":"+boolS(ln.HAProxy))
		}
	}
	if strings.Join(got, " ") != "submission_haproxy:10587:no:yes submission:587:no:no submissions:465:yes:no" {
		t.Errorf("listeners %v", got)
	}
	if snap.Submission.LoginMaxMailSize != 0 {
		t.Errorf("submission-login's max mail size %d, want unlimited", snap.Submission.LoginMaxMailSize)
	}
	st := snap.Settings("submission", netip.Addr{}, netip.Addr{}, "submit.example.com")
	if st == nil || st.CertFile != "/etc/dovecot/subm.crt" {
		t.Errorf("local_name context %+v", st)
	}
}

func boolS(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// Without submission in protocols and without a submission block, the load makes the
// runs it made before.
func TestSubmissionOffMakesNoRuns(t *testing.T) {
	_, rec := loadCount(t, "")
	for _, r := range rec.runs {
		if strings.Contains(r, "submission") {
			t.Errorf("run %q", r)
		}
	}
	if _, _, err := loadSubmission(t, "sample.txt", "backend", nil); err == nil || !strings.Contains(err.Error(), "does not list submission") {
		t.Errorf("backend mode without submission in protocols: %v", err)
	}
}

func loadCount(t *testing.T, mode string) (*Snapshot, *countRunner) {
	fx, err := ReadFixture(readFile(t, "testdata/sample.txt"))
	if err != nil {
		t.Fatal(err)
	}
	rec := &countRunner{inner: fx}
	snap, err := (&Loader{Runner: rec, SubmissionMode: mode}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return snap, rec
}

func TestSubmissionDovecotLoad(t *testing.T) {
	snap, _, err := loadSubmission(t, "sub-dovecot.txt", "dovecot", nil)
	if err != nil {
		t.Fatal(err)
	}
	s := snap.Submission
	if s.MaxMailSize != 20<<20 || s.MaxRecipients != 3 || !s.AddReceivedHeader || s.RelayHost != "192.0.2.25" || s.RelayPort != 587 ||
		s.RelaySSL != "starttls" || !s.RelaySSLVerify || s.RelayTrusted || s.RelayUser != "%{user}" || s.RelayMasterUser != "relaymaster" ||
		s.RelayPassword != "relay-example-secret" || s.RelayConnectTimeout.Seconds() != 30 || s.RelayCommandTimeout.Minutes() != 5 {
		t.Errorf("settings %+v", s)
	}
	if snap.RelayTLS["ssl_client_ca_file"] != "/etc/dovecot/ca.crt" || snap.RelayTLS["ssl_client_require_valid_cert"] != "yes" || snap.RelayTLS["ssl_cipher_list"] != "" {
		t.Errorf("relay TLS %v", snap.RelayTLS)
	}
	if st := snap.Settings("submission", netip.Addr{}, netip.Addr{}, ""); st.LoginGreeting != "Submission ready." {
		t.Errorf("greeting %q", st.LoginGreeting)
	}
	if st := snap.Settings("imap", netip.Addr{}, netip.Addr{}, ""); st.LoginGreeting == "Submission ready." {
		t.Error("protocol submission block reached imap")
	}
}

// own mode reads no submission_* setting and no submission-login service, only the
// login settings for protocol submission and the relay's TLS client settings.
func TestSubmissionOwnLoad(t *testing.T) {
	fx, err := ReadFixture(readFile(t, "testdata/sub-own.txt"))
	if err != nil {
		t.Fatal(err)
	}
	rec := &countRunner{inner: fx}
	snap, err := (&Loader{Runner: rec, SubmissionMode: "own"}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rec.runs {
		if strings.Contains(r, "submission_") || strings.Contains(r, "service/submission-login") {
			t.Errorf("own mode ran %q", r)
		}
	}
	if snap.Submission != nil || snap.SubmissionMode != "own" || snap.Settings("submission", netip.Addr{}, netip.Addr{}, "") == nil {
		t.Errorf("own snapshot: mode %q submission %+v", snap.SubmissionMode, snap.Submission)
	}
	if snap.RelayTLS["ssl_client_ca_file"] != "/etc/dovecot/ca.crt" {
		t.Errorf("relay TLS %v", snap.RelayTLS)
	}
}

// dovecot mode refuses a submission setting it cannot honor, naming it.
func TestSubmissionRefusesUnhonoredSettings(t *testing.T) {
	setVal := func(key, val string) func(*FixtureRunner) {
		return func(fx *FixtureRunner) {
			out := string(fx.Out[submissionQuery])
			lines := strings.Split(out, "\n")
			for i, l := range lines {
				if strings.HasPrefix(l, key+" = ") {
					lines[i] = key + " = " + val
				}
			}
			fx.Out[submissionQuery] = []byte(strings.Join(lines, "\n"))
		}
	}
	inName := func(line string) func(*FixtureRunner) {
		return func(fx *FixtureRunner) {
			for _, k := range []string{"doveconf -P -n", "doveconf [raw] -P -n"} {
				fx.Out[k] = []byte(strings.Replace(string(fx.Out[k]), "local_name submit.example.com {\n", "local_name submit.example.com {\n  "+line+"\n", 1))
			}
		}
	}
	addDump := func(block string) func(*FixtureRunner) {
		return func(fx *FixtureRunner) {
			for _, k := range []string{"doveconf -P -n", "doveconf [raw] -P -n"} {
				fx.Out[k] = append(fx.Out[k], []byte(block)...)
			}
		}
	}
	for _, c := range []struct {
		edit func(*FixtureRunner)
		want string
	}{
		{setVal("submission_relay_rawlog_dir", "/tmp/r"), "submission_relay_rawlog_dir = /tmp/r, which dovproxy does not honor"},
		{setVal("rawlog_dir", "/tmp/r"), "rawlog_dir = /tmp/r, which dovproxy does not honor"},
		{setVal("submission_logout_format", "x"), "submission_logout_format = x, which dovproxy does not honor"},
		{setVal("mail_utf8_extensions", "yes"), "mail_utf8_extensions = yes, which dovproxy does not honor"},
		{setVal("submission_max_recipients", "0"), "submission_max_recipients must not be 0"},
		{setVal("submission_relay_max_idle_time", "0"), "submission_relay_max_idle_time must not be 0"},
		{setVal("hostname", "%{user}.example"), "hostname = %{user}.example has a variable"},
		{setVal("submission_relay_host", ""), "submission_relay_host is unset"},
		{addDump("submission_client_workarounds = whitespace-before-path\n"), "submission_client_workarounds = whitespace-before-path, which dovproxy does not honor"},
		{addDump("submission_client_workarounds = implicit-auth-external\n"), "submission_client_workarounds = implicit-auth-external, which dovproxy does not honor"},
		{inName("submission_relay_host = 192.0.2.26"), "submission_relay_host is set inside a local_name block"},
	} {
		_, _, err := loadSubmission(t, "sub-dovecot.txt", "dovecot", c.edit)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("want %q, got %v", c.want, err)
		}
	}
	// backend mode runs no submission service of its own, so only the login side
	// counts there.
	if _, _, err := loadSubmission(t, "sub-dovecot.txt", "backend", setVal("submission_relay_rawlog_dir", "/tmp/r")); err != nil {
		t.Errorf("backend mode: %v", err)
	}
	if _, _, err := loadSubmission(t, "sub-dovecot.txt", "backend", addDump("submission_client_workarounds = implicit-auth-external\n")); err == nil ||
		!strings.Contains(err.Error(), "implicit-auth-external, which dovproxy does not honor") {
		t.Errorf("backend mode with implicit-auth-external: %v", err)
	}
}

func TestParseSizeLimit(t *testing.T) {
	for in, want := range map[string]uint64{"40M": 40 << 20, "40 M": 40 << 20, "1kB": 1024, "1KiB": 1024, "10B": 10, "7": 7,
		"unlimited": 0, "0": 0, "2G": 2 << 30} {
		if got, err := ParseSizeLimit(in); err != nil || got != want {
			t.Errorf("ParseSizeLimit(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "M", "1X", "1MBx", "99999999999999999999", "18446744073709551615T"} {
		if _, err := ParseSizeLimit(bad); err == nil {
			t.Errorf("ParseSizeLimit(%q) took it", bad)
		}
	}
	for in, want := range map[string]uint64{"3": 3, "0": 0, "unlimited": 0} {
		if got, err := ParseCount(in); err != nil || got != want {
			t.Errorf("ParseCount(%q) = %d, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "-1", "1x", "+1"} {
		if _, err := ParseCount(bad); err == nil {
			t.Errorf("ParseCount(%q) took it", bad)
		}
	}
}

// Settings dovecot mode reads, set in service submission { }, fail the load, each
// named: doveconf has no filter for the submission service.
func TestSubmissionServiceBlockRefused(t *testing.T) {
	block := "service submission {\n  submission_relay_port = 2525\n  submission_max_mail_size = 5M\n  ssl_client {\n    ca_file = /etc/ssl/x.pem\n  }\n}\n"
	add := func(fx *FixtureRunner) {
		for _, k := range []string{"doveconf -P -n", "doveconf [raw] -P -n"} {
			fx.Out[k] = append(fx.Out[k], []byte(block)...)
		}
	}
	_, _, err := loadSubmission(t, "sub-dovecot.txt", "dovecot", add)
	if err == nil || !strings.Contains(err.Error(), "service submission: submission_relay_port, submission_max_mail_size, ssl_client set in the service block") {
		t.Errorf("dovecot mode: %v", err)
	}
	if _, _, err := loadSubmission(t, "sub-dovecot.txt", "backend", add); err != nil {
		t.Errorf("backend mode: %v", err)
	}
}

// A dovecot.conf whose protocols list submission and none of imap, pop3 and sieve
// loads, and so does own mode without any of them.
func TestSubmissionOnlyProtocol(t *testing.T) {
	only := func(from, to string) func(*FixtureRunner) {
		return func(fx *FixtureRunner) {
			for k, v := range fx.Out {
				fx.Out[k] = []byte(strings.ReplaceAll(string(v), "protocols = "+from+"\n", "protocols = "+to+"\n"))
			}
		}
	}
	for _, c := range []struct{ fixture, mode, from, protos string }{{"sub-backend.txt", "", "imap submission", "submission"}, {"sub-own.txt", "own", "imap", ""}} {
		snap, _, err := loadSubmission(t, c.fixture, c.mode, only(c.from, c.protos))
		if err != nil {
			t.Errorf("%s with protocols = %s: %v", c.fixture, c.protos, err)
			continue
		}
		if !slices.Equal(snap.Protocols, []string{"submission"}) {
			t.Errorf("%s: protocols %v", c.fixture, snap.Protocols)
		}
	}
	if _, _, err := loadSubmission(t, "sub-own.txt", "", only("imap", "lmtp")); err == nil || !strings.Contains(err.Error(), "enables none of imap, pop3 and sieve") {
		t.Errorf("no protocol at all: %v", err)
	}
}

// The relay timeouts are SET_TIME_MSECS, which takes any prefix of the millisecond
// units.
func TestSubmissionRelayTimeoutUnits(t *testing.T) {
	snap, _, err := loadSubmission(t, "sub-dovecot.txt", "dovecot", func(fx *FixtureRunner) {
		for k, out := range fx.Out {
			if strings.Contains(k, "submission_relay_connect_timeout") {
				v := strings.Replace(string(out), "submission_relay_connect_timeout = 30 secs", "submission_relay_connect_timeout = 500 millis", 1)
				fx.Out[k] = []byte(strings.Replace(v, "submission_relay_command_timeout = 5 mins", "submission_relay_command_timeout = 1500 mse", 1))
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if s := snap.Submission; s.RelayConnectTimeout != 500*time.Millisecond || s.RelayCommandTimeout != 1500*time.Millisecond {
		t.Errorf("connect timeout %v, command timeout %v", s.RelayConnectTimeout, s.RelayCommandTimeout)
	}
}

// service submission-login { hostname } is submission-login's alone; the submission
// service keeps the one outside it.
func TestSubmissionLoginHostname(t *testing.T) {
	snap, _, err := loadSubmission(t, "sub-dovecot.txt", "dovecot", func(fx *FixtureRunner) {
		for _, k := range []string{"doveconf -P -f protocol=master service/submission-login", "doveconf [raw] -P -f protocol=master service/submission-login"} {
			if out, ok := fx.Out[k]; ok {
				fx.Out[k] = []byte(strings.Replace(string(out), "service submission-login {\n", "service submission-login {\n  hostname = login.example\n", 1))
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if snap.Submission.LoginHostname != "login.example" || snap.Submission.Hostname == "login.example" {
		t.Errorf("hostnames %q and %q", snap.Submission.LoginHostname, snap.Submission.Hostname)
	}
}
