package doveconf

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Submission are the settings of Dovecot's submission-login and submission services
// that dovproxy reads in backend and dovecot mode. A size or count of 0 is no limit.
type Submission struct {
	// Hostname is the submission service's, LoginHostname submission-login's.
	Hostname      string
	LoginHostname string

	// What submission-login reads: its pre-login EHLO. LoginMailUTF8 is
	// mail_utf8_extensions, which only backend mode takes.
	LoginMaxMailSize uint64
	LoginWorkarounds []string
	LoginBackendCaps []string
	LoginMailUTF8    bool

	// What the submission service reads after login.
	MaxMailSize         uint64
	MaxRecipients       uint64
	BackendCaps         []string
	AddReceivedHeader   bool
	RelayHost           string
	RelayPort           int
	RelayTrusted        bool
	RelayUser           string
	RelayMasterUser     string
	RelayPassword       string
	RelaySSL            string
	RelaySSLVerify      bool
	RelayConnectTimeout time.Duration
	RelayCommandTimeout time.Duration
}

// submissionNames are the single-value settings the submission run asks for.
var submissionNames = []string{
	keyHostname,
	"submission_max_mail_size",
	"submission_max_recipients",
	"submission_logout_format",
	"submission_add_received_header",
	keyMailUTF8Extensions,
	"submission_relay_host",
	"submission_relay_port",
	"submission_relay_trusted",
	"submission_relay_user",
	"submission_relay_master_user",
	"submission_relay_password",
	"submission_relay_ssl",
	"submission_relay_ssl_verify",
	"submission_relay_rawlog_dir",
	"submission_relay_max_idle_time",
	"submission_relay_connect_timeout",
	"submission_relay_command_timeout",
	"rawlog_dir",
}

// submissionLists are the boollists, which the dump's levels give.
var submissionLists = []string{"submission_client_workarounds", "submission_backend_capabilities"}

// submissionVars are the settings whose variables a login expands for the user.
var submissionVars = map[string]bool{"submission_relay_user": true, "submission_relay_master_user": true, "submission_relay_password": true}

// submissionLoad is what Load hands loadSubmission.
type submissionLoad struct {
	enabled     []string
	dump        *Block
	defaults    *Block
	exact       func(RunOpts, ...string) (*Block, *Block, error)
	run         func(RunOpts, ...string) (*Block, error)
	lists       listBuilder
	groups      []string
	remotes     []string
	rep         map[string]string
	sharedNames bool
	results     map[ctxKey]*Settings
}

// loadSubmission reads what submission.mode needs. backend and dovecot mode read the
// submission-login listeners and the submission settings, and every mode reads the
// login settings for protocol submission. With no submission block in dovproxy.yaml,
// a protocols that lists submission means backend mode.
func (l *Loader) loadSubmission(ctx context.Context, snap *Snapshot, in submissionLoad) error {
	mode := l.SubmissionMode
	listed := slices.Contains(in.enabled, protoSubmission)
	if mode == "" {
		if !listed {
			return nil
		}
		mode = "backend"
	}
	if mode != submissionOwn && !listed {
		return fmt.Errorf("submission.mode is %s, but protocols does not list submission", mode)
	}
	snap.SubmissionMode = mode
	if mode != submissionOwn {
		if err := l.submissionService(ctx, snap, in, mode); err != nil {
			return err
		}
	}
	if mode != "backend" {
		tlsSet, _, err := in.exact(RunOpts{}, "-N", "-P", "-f", "protocol=submission")
		if err != nil {
			return err
		}
		defs, err := in.run(RunOpts{}, append([]string{"-d", "-P", "-f", "protocol=submission", "ssl_client/"}, RelayTLSKeys...)...)
		if err != nil {
			return err
		}
		snap.RelayTLS = relayTLS(tlsSet, defs)
	}
	protoSets := false
	in.dump.Walk(func(_ []*Block, b *Block) {
		if b.Type == blockProtocol && (b.Name == protoSubmission || strings.HasPrefix(b.Name, "!")) && setsRead(b, "") {
			protoSets = true
		}
	})
	var jobs []job
	for _, g := range in.groups {
		for _, r := range in.remotes {
			jobs = append(jobs, newJob(protoSubmission, g, r, ""))
		}
	}
	shared := in.sharedNames && !protoSets
	for _, g := range in.groups {
		for _, r := range in.remotes {
			for _, n := range snap.LocalNames {
				if !shared || in.rep[n] == n {
					jobs = append(jobs, newJob(protoSubmission, g, r, n))
				}
			}
		}
	}
	got, _, err := l.runJobs(ctx, jobs, in.lists, RunOpts{})
	snap.Runs += len(jobs)
	if err != nil {
		return err
	}
	for k, st := range got {
		in.results[k] = st
	}
	for _, g := range in.groups {
		for _, r := range in.remotes {
			for _, n := range snap.LocalNames {
				src := n
				if shared {
					src = in.rep[n]
				}
				in.results[ctxKey{protoSubmission, g, r, n}] = got[ctxKey{protoSubmission, g, r, src}]
			}
		}
	}
	snap.Protocols = append(snap.Protocols, protoSubmission)
	return nil
}

func (l *Loader) submissionService(ctx context.Context, snap *Snapshot, in submissionLoad, mode string) error {
	svcOut, _, err := in.exact(RunOpts{}, "-P", "-f", "protocol=master", "service/submission-login")
	if err != nil {
		return err
	}
	svc := svcOut.Child(blockService, "submission-login")
	if svc == nil {
		return fmt.Errorf("doveconf printed no service submission-login")
	}
	var lns []Listener
	for _, lb := range svc.Children("inet_listener") {
		ln, lerr := l.parseListener(protoSubmission, lb, svc, in.dump, in.defaults)
		if lerr != nil {
			return lerr
		}
		if ln.Port > 0 {
			lns = append(lns, ln)
		}
	}
	if err = l.listenIPs(snap, lns); err != nil {
		return err
	}
	var svcErr error
	in.dump.Walk(func(_ []*Block, b *Block) {
		if b.Type == blockService && b.Name == "submission-login" && svcErr == nil {
			if key := serviceRead(b, ""); key != "" {
				svcErr = fmt.Errorf("service submission-login: %s is set in a service block, which dovproxy does not read", key)
			}
		}
	})
	if svcErr != nil {
		return svcErr
	}
	if err = submissionFilterError(in.dump); err != nil {
		return err
	}
	if mode == submissionDovecot {
		if err = submissionServiceError(in.dump); err != nil {
			return err
		}
	}
	snap.Runs++
	blk, err := l.namedQuery(ctx, RunOpts{}, []string{"-f", "protocol=submission"}, submissionNames)
	if err != nil {
		return err
	}
	sub, err := parseSubmission(blk, svc, in, mode)
	if err != nil {
		return err
	}
	snap.Listeners = append(snap.Listeners, lns...)
	snap.Submission = sub
	return nil
}

// submissionFilterError refuses a submission setting inside a local, remote or
// local_name block: dovproxy reads them once, for protocol submission.
func submissionFilterError(dump *Block) error {
	var err error
	dump.Walk(func(path []*Block, b *Block) {
		if err != nil || (b.Type != blockLocal && b.Type != blockRemote && b.Type != blockLocalName) {
			return
		}
		for _, kv := range b.Settings {
			if slices.Contains(submissionNames, kv.Key) || slices.Contains(submissionLists, kv.Key) {
				err = fmt.Errorf("%s: %s is set inside a %s block; dovproxy reads the submission settings for protocol submission only", blockName(path, b), kv.Key, b.Type)
				return
			}
		}
		for _, c := range b.Blocks {
			if slices.Contains(submissionLists, c.Type) && c.Name == "" {
				err = fmt.Errorf("%s: %s is set inside a %s block; dovproxy reads the submission settings for protocol submission only", blockName(path, b), c.Type, b.Type)
				return
			}
		}
	})
	return err
}

// submissionServiceError refuses the settings dovecot mode reads when they are set in
// service submission { }. The submission process reads its config with its service
// name, and service/submission filters apply to it, but doveconf's -f knows no service
// filter, so dovproxy cannot read them the way that process does.
func submissionServiceError(dump *Block) error {
	var keys []string
	dump.Walk(func(path []*Block, b *Block) {
		if b.Type != blockService || b.Name != protoSubmission {
			return
		}
		for _, kv := range b.Settings {
			if slices.Contains(submissionNames, kv.Key) || slices.Contains(submissionLists, kv.Key) || slices.Contains(RelayTLSKeys, kv.Key) {
				keys = append(keys, kv.Key)
			}
		}
		for _, c := range b.Blocks {
			if slices.Contains(submissionLists, c.Type) && c.Name == "" || c.Type == "ssl_client" {
				keys = append(keys, c.Type)
			}
		}
	})
	if len(keys) == 0 {
		return nil
	}
	return fmt.Errorf("service submission: %s set in the service block; doveconf has no filter for the submission service, so dovproxy cannot read them as that service does", strings.Join(keys, ", "))
}

// submissionDefaults are Dovecot 2.4.5's defaults (submission-settings.c) of the
// settings dovproxy cannot honor any other value of.
var submissionDefaults = map[string]string{
	"submission_logout_format":    "in=%{input} out=%{output}",
	keyMailUTF8Extensions:         "no",
	"submission_relay_rawlog_dir": "",
	"rawlog_dir":                  "",
}

func parseSubmission(blk, svc *Block, in submissionLoad, mode string) (*Submission, error) {
	get := func(k string) string { v, _ := blk.Get(k); return v }
	for _, k := range submissionNames {
		if _, ok := blk.Get(k); !ok {
			return nil, fmt.Errorf("doveconf printed no %s", k)
		}
		_, fixed := submissionDefaults[k]
		if v := get(k); strings.Contains(v, "%") && !submissionVars[k] && !fixed && (mode == submissionDovecot || k == keyHostname) {
			return nil, fmt.Errorf("submission: %s = %s has a variable, which dovproxy does not expand", k, v)
		}
	}
	s := &Submission{Hostname: get(keyHostname), LoginHostname: get(keyHostname)}
	if v, ok := svc.Get(keyHostname); ok {
		s.LoginHostname = v
	}
	f := filterCtx{proto: protoSubmission}
	login := func(key string) ([]string, error) {
		var l boollist
		lv, err := levelOf(svc, key)
		if err != nil {
			return nil, err
		}
		l.apply(lv)
		for _, b := range append(f.levels(in.dump), in.dump, in.defaults) {
			lv, err := levelOf(b, key)
			if err != nil {
				return nil, err
			}
			l.apply(lv)
		}
		return l.items, nil
	}
	var err error
	if s.LoginWorkarounds, err = login("submission_client_workarounds"); err != nil {
		return nil, err
	}
	if s.LoginBackendCaps, err = login("submission_backend_capabilities"); err != nil {
		return nil, err
	}
	if s.BackendCaps, err = mergedList(in.dump, in.defaults, f, "submission_backend_capabilities"); err != nil {
		return nil, err
	}
	workarounds, err := mergedList(in.dump, in.defaults, f, "submission_client_workarounds")
	if err != nil {
		return nil, err
	}
	loginSize := get("submission_max_mail_size")
	if v, ok := svc.Get("submission_max_mail_size"); ok {
		loginSize = v
	}
	if s.LoginMaxMailSize, err = ParseSizeLimit(loginSize); err != nil {
		return nil, fmt.Errorf("submission_max_mail_size: %w", err)
	}
	for _, w := range s.LoginWorkarounds {
		switch ASCIILower(w) {
		case "exotic-backend", "whitespace-before-path", "mailbox-for-path":
		case "implicit-auth-external":
			return nil, fmt.Errorf("submission: submission_client_workarounds = %s, which dovproxy does not honor", w)
		default:
			return nil, fmt.Errorf("submission_client_workarounds: Unknown workaround: %s", w)
		}
	}
	utf8, berr := ParseBool(get(keyMailUTF8Extensions))
	if berr != nil || utf8 && mode != submissionBackend {
		return nil, fmt.Errorf("submission: mail_utf8_extensions = %s, which dovproxy does not honor", get(keyMailUTF8Extensions))
	}
	s.LoginMailUTF8 = utf8
	if mode != submissionDovecot {
		return s, nil
	}
	for _, w := range workarounds {
		if ASCIILower(w) != "exotic-backend" {
			return nil, fmt.Errorf("submission: submission_client_workarounds = %s, which dovproxy does not honor", w)
		}
	}
	for k, def := range submissionDefaults {
		if get(k) != def {
			return nil, fmt.Errorf("submission: %s = %s, which dovproxy does not honor; the default is %q", k, get(k), def)
		}
	}
	if s.MaxMailSize, err = ParseSizeLimit(get("submission_max_mail_size")); err != nil {
		return nil, fmt.Errorf("submission_max_mail_size: %w", err)
	}
	if get("submission_max_recipients") == "0" {
		return nil, fmt.Errorf("submission_max_recipients must not be 0")
	}
	if s.MaxRecipients, err = ParseCount(get("submission_max_recipients")); err != nil {
		return nil, fmt.Errorf("submission_max_recipients: %w", err)
	}
	if s.AddReceivedHeader, err = ParseBool(get("submission_add_received_header")); err != nil {
		return nil, fmt.Errorf("submission_add_received_header: %w", err)
	}
	s.RelayHost = get("submission_relay_host")
	if s.RelayHost == "" {
		return nil, fmt.Errorf("submission: No relay host configured for submission proxy (submission_relay_host is unset)")
	}
	if s.RelayPort, err = parsePort(get("submission_relay_port")); err != nil {
		return nil, fmt.Errorf("submission_relay_port: %w", err)
	}
	if s.RelayTrusted, err = ParseBool(get("submission_relay_trusted")); err != nil {
		return nil, fmt.Errorf("submission_relay_trusted: %w", err)
	}
	if s.RelaySSLVerify, err = ParseBool(get("submission_relay_ssl_verify")); err != nil {
		return nil, fmt.Errorf("submission_relay_ssl_verify: %w", err)
	}
	s.RelayUser, s.RelayMasterUser, s.RelayPassword = get("submission_relay_user"), get("submission_relay_master_user"), get("submission_relay_password")
	switch s.RelaySSL = get("submission_relay_ssl"); s.RelaySSL {
	case "no", "smtps", "starttls":
	default:
		return nil, fmt.Errorf("submission_relay_ssl: Invalid value: %s", s.RelaySSL)
	}
	if d, derr := ParseDuration(get("submission_relay_max_idle_time")); derr != nil {
		return nil, fmt.Errorf("submission_relay_max_idle_time: %w", derr)
	} else if d == 0 {
		return nil, fmt.Errorf("submission_relay_max_idle_time must not be 0")
	}
	if s.RelayConnectTimeout, err = parseMsecs(get("submission_relay_connect_timeout")); err != nil {
		return nil, fmt.Errorf("submission_relay_connect_timeout: %w", err)
	}
	if s.RelayCommandTimeout, err = parseMsecs(get("submission_relay_command_timeout")); err != nil {
		return nil, fmt.Errorf("submission_relay_command_timeout: %w", err)
	}
	return s, nil
}

// parseMsecs follows the SET_TIME_MSECS parser: unlimited and infinite are
// SET_TIME_MSECS_INFINITE, and anything else goes to str_parse_get_interval_msecs.
func parseMsecs(v string) (time.Duration, error) {
	if v == valUnlimited || v == valInfinite {
		return time.Duration(^uint32(0)) * time.Millisecond, nil
	}
	return ParseIntervalMsecs(v)
}

// RelayTLSKeys are the settings Dovecot's SMTP client takes its TLS setup from.
var RelayTLSKeys = []string{keySSLClientRequireValidCert, keySSLClientCAFile, "ssl_client_ca_dir", keySSLClientCertFile,
	keySSLClientKeyFile, "ssl_client_key_password", "ssl_cipher_list", "ssl_min_protocol", "ssl_cipher_suites", "ssl_curve_list",
	"ssl_options", "ssl_peer_certificate_fingerprint_hash", "ssl_crypto_device"}

// relayTLS follows how a client context takes a setting: from an ssl_client { }
// block first, an empty one included, then one set outside it, then the block's
// default, then the default. set is doveconf -N, defs is -d with the ssl_client
// filter.
func relayTLS(set, defs *Block) map[string]string {
	vals := map[string]string{}
	for _, key := range RelayTLSKeys {
	levels:
		for _, b := range []*Block{set, defs} {
			if c := b.Child("ssl_client", ""); c != nil {
				for _, k := range []string{key, strings.TrimPrefix(key, "ssl_client_")} {
					if v, ok := c.Get(k); ok {
						vals[key] = v
						break levels
					}
				}
			}
			if v, ok := b.Get(key); ok {
				vals[key] = v
				break
			}
		}
	}
	return vals
}
