package frontend

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"testing"

	"dovproxy/internal/doveconf"
)

// The lmtp settings expand with the table mail_storage_service_get_var_expand_params
// builds for an lmtp client with an empty user: the variables it leaves empty stay
// empty, userdb gives nothing, and the event has the protocol and the TLS server name.
// At the start of a connection the raw mail user's settings come first, with its own
// tables. Every lda and lmtp setting expands, and parses as its type.
func TestLMTPSettingsExpand(t *testing.T) {
	remote, local := netip.MustParseAddrPort("198.51.100.7:41000"), netip.MustParseAddrPort("203.0.113.24:24")
	base := func() *doveconf.Settings {
		return &doveconf.Settings{LoginGreeting: "Dovecot ready.", LMTP: &doveconf.LMTPSettings{RecipientDelimiter: "+", BaseDir: "/run/dovecot"}}
	}
	unused := func(k, v string) func(*doveconf.Settings) {
		return func(s *doveconf.Settings) {
			if s.LMTP.Run == nil {
				s.LMTP.Run = map[string]string{}
			}
			s.LMTP.Run[k] = v
		}
	}
	ranked := func(k string, rank int) func(*doveconf.Settings) {
		return func(s *doveconf.Settings) {
			if s.LMTP.Ranks.Values == nil {
				s.LMTP.Ranks.Values = map[string]int{}
			}
			s.LMTP.Ranks.Values[k] = rank
		}
	}
	entries := func(k string, e ...doveconf.RankedEntry) func(*doveconf.Settings) {
		return func(s *doveconf.Settings) { s.LMTP.Ranks.Entries = map[string][]doveconf.RankedEntry{k: e} }
	}
	quota := func(v string) func(*doveconf.Settings) {
		return func(s *doveconf.Settings) { s.LMTP.MailPlugins, s.LMTP.QuotaMailSizeRaw = []string{"quota"}, v }
	}
	roots := func(r ...doveconf.QuotaRoot) func(*doveconf.Settings) {
		return func(s *doveconf.Settings) {
			s.LMTP.MailPlugins, s.LMTP.QuotaRoots = []string{"quota"}, r
			unused("quota_driver", "count")(s)
		}
	}
	both := func(fs ...func(*doveconf.Settings)) func(*doveconf.Settings) {
		return func(s *doveconf.Settings) {
			for _, f := range fs {
				f(s)
			}
		}
	}
	all := "u[%{user}] s[%{service}] li[%{local_ip}] ri[%{remote_ip}] se[%{session}] au[%{auth_user}] h[%{hostname}] " +
		"ln[%{local_name}] p[%{protocol}] mu[%{master_user}] lp[%{local_port}] rp[%{remote_port}] ud[%{userdb:home}] ep[%{event:protocol}]"
	want := "u[] s[lmtp] li[203.0.113.24] ri[198.51.100.7] se[] au[] h[" + hostname + "] ln[] p[lmtp] mu[] lp[24] rp[41000] ud[] ep[lmtp]"
	const (
		rawPrefix     = "Raw user initialization failed: mail_user settings: Failed to parse configuration: "
		quotaPrefix   = "Raw user initialization failed: Failed to initialize quota: quota settings: "
		rootPrefix    = "Raw user initialization failed: Failed to initialize quota: Quota root "
		storagePrefix = "Couldn't create internal raw storage: mail_storage settings: "
		ldaPrefix     = "lda settings: Failed to parse configuration: "
		lmtpPrefix    = "lmtp settings: Failed to parse configuration: "
	)
	ok := func(*doveconf.Settings) bool { return true }
	for _, c := range []struct {
		name  string
		set   func(*doveconf.Settings)
		local string
		tls   bool
		check func(*doveconf.Settings) bool
		err   string
		errRE string
	}{
		{name: "greeting", set: func(s *doveconf.Settings) { s.LoginGreeting = all }, check: func(s *doveconf.Settings) bool { return s.LoginGreeting == want }},
		{name: "hostname", set: func(s *doveconf.Settings) { s.LMTP.Hostname = "%{session}" }, check: func(s *doveconf.Settings) bool { return s.LMTP.Hostname == "" }},
		{name: "delimiter", set: func(s *doveconf.Settings) { s.LMTP.RecipientDelimiter = "%{protocol}" }, check: func(s *doveconf.Settings) bool { return s.LMTP.RecipientDelimiter == "lmtp" }},
		{name: "server name", local: "mx.example.com", set: func(s *doveconf.Settings) { s.LoginGreeting = "%{event:local_name}" },
			check: func(s *doveconf.Settings) bool { return s.LoginGreeting == "mx.example.com" }},
		{name: "no server name", set: func(s *doveconf.Settings) { s.LoginGreeting = "%{event:local_name}" },
			err: lmtpPrefix + "Failed to expand login_greeting setting variables: event: No such field 'local_name' in event"},
		{name: "unknown", set: func(s *doveconf.Settings) { s.LoginGreeting = "X %{foo}" },
			err: lmtpPrefix + "Failed to expand login_greeting setting variables: Unknown variable 'foo'"},
		{name: "lda first", set: func(s *doveconf.Settings) {
			s.LoginGreeting = "%{foo}"
			unused("lda_original_recipient_header", "X-%{bar}")(s)
		}, err: ldaPrefix + "Failed to expand lda_original_recipient_header setting variables: Unknown variable 'bar'"},
		{name: "trusted networks", set: func(s *doveconf.Settings) { s.LoginTrustedNetworksRaw = []string{"192.0.2.0/24", "%{remote_ip}/32"} },
			check: func(s *doveconf.Settings) bool {
				return doveconf.ContainsIP(s.LoginTrustedNetworks, remote.Addr()) && s.LMTP.TrustedNetworksError == ""
			}},
		{name: "trusted networks entry that is no network", set: func(s *doveconf.Settings) {
			s.LoginTrustedNetworksRaw = []string{"%{local_name}", "%{remote_ip}/32"}
			s.LMTP.TrustedNetworksError = "login_trusted_networks: Invalid network '%{local_name}'"
		}, check: func(s *doveconf.Settings) bool {
			return len(s.LoginTrustedNetworks) == 0 && s.LMTP.TrustedNetworksError == "login_trusted_networks: Invalid network ''"
		}},
		{name: "mail_plugins", set: func(s *doveconf.Settings) { s.LMTP.MailPlugins = []string{"sieve", "%{protocol}"} },
			check: func(s *doveconf.Settings) bool { return slices.Equal(s.LMTP.MailPlugins, []string{"sieve", "lmtp"}) }},
		{name: "verbose", set: func(s *doveconf.Settings) { s.LMTP.VerboseRaw = "%{userdb:x}yes" }, check: func(s *doveconf.Settings) bool { return s.LMTP.VerboseReplies }},
		{name: "utf8", set: func(s *doveconf.Settings) { s.LMTP.MailUTF8Raw = "%{protocol}" },
			err: lmtpPrefix + "Invalid setting mail_utf8_extensions=lmtp (before expansion: %{protocol}): Invalid boolean value: lmtp (use yes or no)"},
		{name: "env", set: func(s *doveconf.Settings) { s.LoginGreeting = "%{env:HOME}" },
			err: lmtpPrefix + "Failed to expand login_greeting setting variables: %{env:HOME} is not supported by dovproxy"},
		{name: "home", set: func(s *doveconf.Settings) { s.LoginGreeting = "x %{home}" },
			err: lmtpPrefix + "Failed to expand login_greeting setting variables: Unknown variable 'home'"},
		{name: "raw user hostname", set: func(s *doveconf.Settings) { s.LoginGreeting, s.LMTP.Hostname = "%{foo}", "%{bar}" },
			err: rawPrefix + "Failed to expand hostname setting variables: Unknown variable 'bar'"},
		{name: "hostname with a server name", local: "mx.example.com", set: func(s *doveconf.Settings) { s.LoginGreeting, s.LMTP.Hostname = "%{foo}", "%{bar}" },
			err: ldaPrefix + "Failed to expand hostname setting variables: Unknown variable 'bar'"},
		{name: "raw user mail_plugins", set: func(s *doveconf.Settings) { s.LMTP.MailPlugins = []string{"%{foo}"} },
			err: rawPrefix + "Failed to expand mail_plugins list key variables: Unknown variable 'foo'"},
		{name: "raw user mail_plugin_dir", set: unused("mail_plugin_dir", "/usr/lib/dovecot/%{foo}"),
			err: rawPrefix + "Failed to expand mail_plugin_dir setting variables: Unknown variable 'foo'"},
		{name: "mail_plugin_dir with a server name", local: "mx.example.com", set: unused("mail_plugin_dir", "/usr/lib/dovecot/%{foo}"),
			err: lmtpPrefix + "Failed to expand mail_plugin_dir setting variables: Unknown variable 'foo'"},
		{name: "raw user before lda", set: func(s *doveconf.Settings) {
			s.LMTP.MailPlugins = []string{"%{foo}"}
			unused("lda_original_recipient_header", "X-%{bar}")(s)
		}, err: rawPrefix + "Failed to expand mail_plugins list key variables: Unknown variable 'foo'"},
		{name: "string", set: unused("lmtp_rawlog_dir", "/tmp/%{foo}"),
			err: lmtpPrefix + "Failed to expand lmtp_rawlog_dir setting variables: Unknown variable 'foo'"},
		{name: "string expands", set: unused("lmtp_proxy_rawlog_dir", "/tmp/%{protocol}"), check: func(*doveconf.Settings) bool { return true }},
		{name: "boolean", set: unused("lmtp_proxy", "%{remote_ip}"),
			err: lmtpPrefix + "Invalid setting lmtp_proxy=198.51.100.7 (before expansion: %{remote_ip}): Invalid boolean value: 198.51.100.7 (use yes or no)"},
		{name: "lda boolean", set: unused("lda_mailbox_autocreate", "%{remote_ip}"),
			err: ldaPrefix + "Invalid setting lda_mailbox_autocreate=198.51.100.7 (before expansion: %{remote_ip}): Invalid boolean value: 198.51.100.7 (use yes or no)"},
		{name: "boolean expands", set: unused("lmtp_add_received_header", "%{literal('no')}"), check: func(*doveconf.Settings) bool { return true }},
		{name: "number", set: unused("lmtp_user_concurrency_limit", "%{remote_ip}"),
			err: lmtpPrefix + "Invalid setting lmtp_user_concurrency_limit=198.51.100.7 (before expansion: %{remote_ip}): Invalid number 198.51.100.7: Not a valid number"},
		{name: "number too large", set: unused("lmtp_user_concurrency_limit", "%{remote_port}000000"),
			err: lmtpPrefix + "Invalid setting lmtp_user_concurrency_limit=41000000000 (before expansion: %{remote_port}000000): Invalid number 41000000000: Number too large"},
		{name: "number expands", set: unused("lmtp_user_concurrency_limit", "%{remote_port}"), check: func(*doveconf.Settings) bool { return true }},
		{name: "number unlimited", set: unused("lmtp_user_concurrency_limit", "%{literal('unlimited')}"), check: func(*doveconf.Settings) bool { return true }},
		{name: "number zero", set: unused("lmtp_user_concurrency_limit", "%{literal('0')}"),
			err: `lmtp settings: Invalid settings: lmtp_user_concurrency_limit must not be 0 (did you mean "unlimited"?)`},
		{name: "check after the settings", set: func(s *doveconf.Settings) {
			unused("lmtp_user_concurrency_limit", "%{literal('0')}")(s)
			s.LMTP.MailUTF8Raw = "%{protocol}"
		}, err: lmtpPrefix + "Invalid setting mail_utf8_extensions=lmtp (before expansion: %{protocol}): Invalid boolean value: lmtp (use yes or no)"},
		{name: "enum", set: unused("lmtp_hdr_delivery_address", "%{protocol}"),
			err: lmtpPrefix + "Invalid setting lmtp_hdr_delivery_address=lmtp (before expansion: %{protocol}): Invalid value: lmtp"},
		{name: "enum expands", set: unused("lmtp_hdr_delivery_address", "%{literal('none')}"), check: func(*doveconf.Settings) bool { return true }},
		{name: "lmtp order", set: func(s *doveconf.Settings) {
			unused("lmtp_proxy_rawlog_dir", "%{foo}")(s)
			unused("lmtp_proxy", "%{bar}")(s)
		}, err: lmtpPrefix + "Failed to expand lmtp_proxy setting variables: Unknown variable 'bar'"},
		{name: "quota_mail_size", set: quota("%{literal('10M')}"), check: func(s *doveconf.Settings) bool { return s.LMTP.QuotaMailSize == 10<<20 }},
		{name: "quota_mail_size unlimited", set: quota("%{literal('infinite')}"), check: func(s *doveconf.Settings) bool { return s.LMTP.QuotaMailSize == 1<<64-1 }},
		{name: "quota_mail_size invalid", set: quota("%{user}"),
			err: quotaPrefix + "Failed to parse configuration: Invalid setting quota_mail_size=raw-mail-user (before expansion: %{user}): Invalid size: raw-mail-user"},
		{name: "quota_mail_size home", set: quota("%{home}"),
			err: quotaPrefix + "Failed to parse configuration: Invalid setting quota_mail_size=/run/dovecot/empty (before expansion: %{home}): Invalid size: /run/dovecot/empty"},
		{name: "quota_mail_size table", set: quota("%{owner_user}/%{owner_home}/%{protocol}/%{service}/%{auth_user}/%{master_user}/%{local_name}/%{local_ip}/%{remote_port}/%{userdb:foo}/%{event:protocol}/%{event:user}/%{hostname}/%{event:session}=%{session}"),
			errRE: `^` + regexp.QuoteMeta(quotaPrefix+"Failed to parse configuration: Invalid setting quota_mail_size=raw-mail-user//run/dovecot/empty/lmtp/lmtp/raw-mail-user//////lmtp/raw-mail-user/mx.example.net/") +
				`([A-Za-z0-9+/]{22})=([A-Za-z0-9+/]{22}) \(before`},
		{name: "quota_mail_size host name", set: func(s *doveconf.Settings) {
			quota("%{hostname}")(s)
			s.LMTP.Hostname = "h%{user}%{local_ip}"
		}, err: quotaPrefix + "Failed to parse configuration: Invalid setting quota_mail_size=hraw-mail-user (before expansion: %{hostname}): Invalid size: hraw-mail-user"},
		{name: "quota_mail_size unknown", set: quota("%{foo}"),
			err: quotaPrefix + "Failed to parse configuration: Failed to expand quota_mail_size setting variables: Unknown variable 'foo'"},
		{name: "quota_mail_size zero", set: quota("%{literal('0')}"),
			err: quotaPrefix + `Invalid settings: quota_mail_size must not be 0. (Did you mean "unlimited"?)`},
		{name: "quota_mail_size before lda", set: func(s *doveconf.Settings) {
			quota("%{foo}")(s)
			unused("lda_original_recipient_header", "X-%{bar}")(s)
		}, err: quotaPrefix + "Failed to parse configuration: Failed to expand quota_mail_size setting variables: Unknown variable 'foo'"},
		{name: "quota_mail_size without the plugin", set: func(s *doveconf.Settings) { s.LMTP.QuotaMailSizeRaw = "%{foo}" },
			check: func(*doveconf.Settings) bool { return true }},
		{name: "quota_mail_size with a server name", local: "mx.example.com", set: quota("%{foo}"), check: func(*doveconf.Settings) bool { return true }},
		{name: "later filter first", set: both(unused("lmtp_add_received_header", "%{remote_ip}"), unused("lmtp_rawlog_dir", "/tmp/%{foo}"),
			ranked("lmtp_rawlog_dir", 3)), err: lmtpPrefix + "Failed to expand lmtp_rawlog_dir setting variables: Unknown variable 'foo'"},
		{name: "one filter in define order", set: both(unused("lmtp_add_received_header", "%{remote_ip}"), unused("lmtp_rawlog_dir", "/tmp/%{foo}"),
			ranked("lmtp_rawlog_dir", 3), ranked("lmtp_add_received_header", 3)),
			err: lmtpPrefix + "Invalid setting lmtp_add_received_header=198.51.100.7 (before expansion: %{remote_ip}): Invalid boolean value: 198.51.100.7 (use yes or no)"},
		{name: "later filter first for the raw user", set: both(unused("mail_temp_dir", "/tmp/%{foo}"), func(s *doveconf.Settings) { s.LMTP.Hostname = "%{bar}" },
			ranked("hostname", 2)), err: rawPrefix + "Failed to expand hostname setting variables: Unknown variable 'bar'"},
		{name: "later filter first for a server name", local: "mx.example.com", set: both(unused("lmtp_rawlog_dir", "/tmp/%{foo}"),
			unused("lmtp_add_received_header", "%{bar}"), ranked("lmtp_rawlog_dir", 2), ranked("lmtp_add_received_header", 4)),
			err: lmtpPrefix + "Failed to expand lmtp_add_received_header setting variables: Unknown variable 'bar'"},
		{name: "default last", set: both(unused("mail_temp_dir", "/tmp/%{foo}"), unused("mail_home", "/home/%{bar}"), ranked("mail_home", 0)),
			err: rawPrefix + "Failed to expand mail_home setting variables: Unknown variable 'bar'"},
		{name: "entry of a replaced list", set: entries("mail_plugins", doveconf.RankedEntry{Entry: "%{foo}", Rank: 0}),
			err: rawPrefix + "Failed to expand mail_plugins list key variables: Unknown variable 'foo'"},
		{name: "list entries by filter", set: both(func(s *doveconf.Settings) { s.LoginTrustedNetworksRaw = []string{"%{foo}", "%{bar}"} },
			entries("login_trusted_networks", doveconf.RankedEntry{Entry: "%{foo}", Rank: 0}, doveconf.RankedEntry{Entry: "%{bar}", Rank: 5})),
			err: lmtpPrefix + "Failed to expand login_trusted_networks list key variables: Unknown variable 'bar'"},
		{name: "TLS read without a name", tls: true, set: func(s *doveconf.Settings) { s.LoginGreeting = "%{event:protocol}" },
			check: func(s *doveconf.Settings) bool { return s.LoginGreeting == "lmtp" }},
		{name: "TLS read without a name has no table", tls: true, set: func(s *doveconf.Settings) { s.LoginGreeting = "%{remote_ip}" },
			err: lmtpPrefix + "Failed to expand login_greeting setting variables: Unknown variable 'remote_ip'"},
		{name: "TLS read without a name has no server name", tls: true, set: func(s *doveconf.Settings) { s.LoginGreeting = "%{event:local_name}" },
			err: lmtpPrefix + "Failed to expand login_greeting setting variables: event: No such field 'local_name' in event"},
		{name: "TLS read without a name skips the raw user", tls: true, set: unused("mail_temp_dir", "/tmp/%{foo}"), check: ok},
		{name: "server name table", local: "mx.example.com", set: func(s *doveconf.Settings) { s.LoginGreeting = "%{remote_ip}" },
			err: lmtpPrefix + "Failed to expand login_greeting setting variables: Unknown variable 'remote_ip'"},
		{name: "server name table protocol", local: "mx.example.com", set: func(s *doveconf.Settings) { s.LoginGreeting = "%{event:protocol}" },
			check: func(s *doveconf.Settings) bool { return s.LoginGreeting == "lmtp" }},
		{name: "raw storage recipient_delimiter", set: func(s *doveconf.Settings) { s.LMTP.RecipientDelimiter = "%{foo}" },
			err: storagePrefix + "Failed to parse configuration: Failed to expand recipient_delimiter setting variables: Unknown variable 'foo'"},
		{name: "raw storage has home", set: func(s *doveconf.Settings) { s.LMTP.RecipientDelimiter = "%{home}" },
			err: ldaPrefix + "Failed to expand recipient_delimiter setting variables: Unknown variable 'home'"},
		{name: "raw storage after quota", set: both(quota("%{foo}"), func(s *doveconf.Settings) { s.LMTP.RecipientDelimiter = "%{bar}" }),
			err: quotaPrefix + "Failed to parse configuration: Failed to expand quota_mail_size setting variables: Unknown variable 'foo'"},
		{name: "mail_user string", set: unused("mail_temp_dir", "/tmp/%{foo}"),
			err: rawPrefix + "Failed to expand mail_temp_dir setting variables: Unknown variable 'foo'"},
		{name: "mail_user home", set: unused("mail_temp_dir", "%{home}/tmp"),
			err: rawPrefix + "Failed to expand mail_temp_dir setting variables: Unknown variable 'home'"},
		{name: "mail_home", set: unused("mail_home", "/home/%{foo}"),
			err: rawPrefix + "Failed to expand mail_home setting variables: Unknown variable 'foo'"},
		{name: "mail_log_prefix default", set: unused("mail_log_prefix", "%{service}(%{user})<%{process:pid}><%{session}>: "), check: ok},
		{name: "mail_home with filters dovproxy does not port", set: unused("mail_home", "/m/%{user | domain | rfill(2, '_') | substr(0, 1)}/%{user}"), check: ok},
		{name: "unknown variable before a filter dovproxy does not port", set: unused("mail_home", "/m/%{foo | rfill(2, '_')}"),
			err: rawPrefix + "Failed to expand mail_home setting variables: Unknown variable 'foo'"},
		{name: "unknown variable in a filter dovproxy does not port", set: unused("mail_home", "/m/%{user | rfill(2, foo)}"),
			err: rawPrefix + "Failed to expand mail_home setting variables: rfill: Unknown variable 'foo'"},
		{name: "process and env", set: both(unused("lmtp_rawlog_dir", "/tmp/rawlog/%{process:pid}"), unused("lda_original_recipient_header", "X-%{env:NOPE}")), check: ok},
		{name: "mail_user number", set: unused("first_valid_uid", "%{literal('x')}"),
			err: rawPrefix + "Invalid setting first_valid_uid=x (before expansion: %{literal('x')}): Invalid number x: Not a valid number"},
		{name: "mail_user before quota and storage", set: both(unused("mail_temp_dir", "/tmp/%{foo}"), unused("mail_path", "/tmp/%{bar}"), quota("%{baz}")),
			err: rawPrefix + "Failed to expand mail_temp_dir setting variables: Unknown variable 'foo'"},
		{name: "quota string", set: both(quota(""), unused("quota_exceeded_message", "x %{foo}")),
			err: quotaPrefix + "Failed to parse configuration: Failed to expand quota_exceeded_message setting variables: Unknown variable 'foo'"},
		{name: "quota string without the plugin", set: unused("quota_exceeded_message", "x %{foo}"), check: ok},
		{name: "quota number", set: both(quota(""), unused("quota_mailbox_count", "%{literal('x')}")),
			err: quotaPrefix + "Failed to parse configuration: Invalid setting quota_mailbox_count=x (before expansion: %{literal('x')}): Invalid number x: Not a valid number"},
		{name: "quota before storage", set: both(quota(""), unused("quota_exceeded_message", "x %{foo}"), unused("mail_path", "/tmp/%{bar}")),
			err: quotaPrefix + "Failed to parse configuration: Failed to expand quota_exceeded_message setting variables: Unknown variable 'foo'"},
		{name: "quota roots in order", set: roots(doveconf.QuotaRoot{Name: "User quota", Set: map[string]string{"quota_storage_size": "%{a}"}},
			doveconf.QuotaRoot{Name: "B", Set: map[string]string{"quota_storage_size": "%{b}"}}),
			err: rootPrefix + `User quota: quota_root settings (filter=quota/User\_quota): Failed to parse configuration: Failed to expand quota_storage_size setting variables: Unknown variable 'a'`},
		{name: "quota root after the quota settings", set: both(roots(doveconf.QuotaRoot{Name: "A", Set: map[string]string{"quota_storage_size": "%{a}"}}),
			unused("quota_exceeded_message", "%{foo}")),
			err: quotaPrefix + "Failed to parse configuration: Failed to expand quota_exceeded_message setting variables: Unknown variable 'foo'"},
		{name: "quota root inherits", set: both(roots(doveconf.QuotaRoot{Name: "A", Set: map[string]string{}}), unused("quota_storage_size", "%{x}"),
			unused("quota_storage_percentage", "%{y}"), ranked("quota_storage_percentage", 2)),
			err: rootPrefix + "A: quota_root settings (filter=quota/A): Failed to parse configuration: Failed to expand quota_storage_percentage setting variables: Unknown variable 'y'"},
		{name: "quota root block first", set: both(roots(doveconf.QuotaRoot{Name: "A", Set: map[string]string{"quota_storage_extra": "%{z}"}}),
			unused("quota_storage_percentage", "%{y}"), ranked("quota_storage_percentage", 2)),
			err: rootPrefix + "A: quota_root settings (filter=quota/A): Failed to parse configuration: Failed to expand quota_storage_extra setting variables: Unknown variable 'z'"},
		{name: "quota root block hides the base", set: both(roots(doveconf.QuotaRoot{Name: "A", Set: map[string]string{"quota_storage_size": "1G"}}),
			unused("quota_storage_size", "%{x}")), check: ok},
		{name: "quota root table", set: roots(doveconf.QuotaRoot{Name: "A", Set: map[string]string{"quota_storage_size": "%{home}|%{event:quota}|%{user}"}}),
			err: rootPrefix + "A: quota_root settings (filter=quota/A): Failed to parse configuration: Invalid setting quota_storage_size=/run/dovecot/empty|A|raw-mail-user (before expansion: %{home}|%{event:quota}|%{user}): Invalid size: /run/dovecot/empty|A|raw-mail-user"},
		{name: "quota root driver", set: roots(doveconf.QuotaRoot{Name: "A", Set: map[string]string{"quota_driver": "%{literal('bogus')}"}}),
			err: rootPrefix + "A: quota_root settings (filter=quota/A): Invalid settings: Unknown quota_driver: bogus"},
		{name: "quota root percentage", set: roots(doveconf.QuotaRoot{Name: "A", Set: map[string]string{"quota_message_percentage": "%{literal('0')}"}}),
			err: rootPrefix + "A: quota_root settings (filter=quota/A): Invalid settings: quota_message_percentage must not be 0"},
		{name: "quota roots without the plugin", set: both(roots(doveconf.QuotaRoot{Name: "A", Set: map[string]string{"quota_storage_size": "%{a}"}}),
			func(s *doveconf.Settings) { s.LMTP.MailPlugins = nil }), check: ok},
		{name: "storage string", set: unused("mail_path", "/tmp/mail/%{foo}"),
			err: storagePrefix + "Failed to parse configuration: Failed to expand mail_path setting variables: Unknown variable 'foo'"},
		{name: "storage table", set: unused("mmap_disable", "%{home}|%{user}|%{owner_home}|%{event:user}"),
			err: storagePrefix + "Failed to parse configuration: Invalid setting mmap_disable=/run/dovecot/empty|raw-mail-user|/run/dovecot/empty|raw-mail-user (before expansion: %{home}|%{user}|%{owner_home}|%{event:user}): Invalid boolean value: /run/dovecot/empty|raw-mail-user|/run/dovecot/empty|raw-mail-user (use yes or no)"},
		{name: "storage number", set: unused("mail_max_keyword_length", "%{literal('x')}"),
			err: storagePrefix + "Failed to parse configuration: Invalid setting mail_max_keyword_length=x (before expansion: %{literal('x')}): Invalid number x: Not a valid number"},
		{name: "storage time", set: unused("mail_max_lock_timeout", "%{literal('x')}"),
			err: storagePrefix + "Failed to parse configuration: Invalid setting mail_max_lock_timeout=x (before expansion: %{literal('x')}): Invalid time interval: x"},
		{name: "storage size", set: unused("mail_cache_max_size", "%{literal('x')}"),
			err: storagePrefix + "Failed to parse configuration: Invalid setting mail_cache_max_size=x (before expansion: %{literal('x')}): Invalid size: x"},
		{name: "storage enum", set: unused("mail_fsync", "%{literal('x')}"),
			err: storagePrefix + "Failed to parse configuration: Invalid setting mail_fsync=x (before expansion: %{literal('x')}): Invalid value: x"},
		{name: "storage list", set: entries("mail_cache_fields", doveconf.RankedEntry{Entry: "%{foo}"}),
			err: storagePrefix + "Failed to parse configuration: Failed to expand mail_cache_fields list key variables: Unknown variable 'foo'"},
		{name: "storage check", set: unused("mailbox_idle_check_interval", "%{literal('0')}"),
			err: storagePrefix + "Invalid settings: mailbox_idle_check_interval must not be 0"},
		{name: "storage check with a fixed setting", set: both(unused("mmap_disable", "no"), unused("mail_nfs_index", "%{literal('yes')}")),
			err: storagePrefix + "Invalid settings: mail_nfs_index=yes requires mmap_disable=yes"},
		{name: "storage check passes with fixed settings", set: both(unused("mmap_disable", "yes"), unused("mail_fsync", "always"),
			unused("mail_nfs_index", "%{literal('yes')}")), check: ok},
		{name: "storage check of a relative list index", set: unused("mailbox_list_index_prefix", "%{literal('rel/x')}"),
			err: storagePrefix + "Invalid settings: mailbox_list_index_prefix directory is relative, but mail_index_path is empty"},
		{name: "storage check of a header field", set: both(entries("mail_never_cache_fields", doveconf.RankedEntry{Entry: "hdr.%{hostname}"}),
			func(s *doveconf.Settings) {
				s.LMTP.Hostname = "a:b"
				s.LMTP.RunLists = map[string][]string{"mail_never_cache_fields": {"imap.envelope", "hdr.%{hostname}"}}
			}),
			err: storagePrefix + "Invalid settings: Invalid mail_never_cache_fields: a:b is not a valid header name"},
		{name: "storage check of an asterisk", set: both(entries("mail_cache_fields", doveconf.RankedEntry{Entry: "%{literal('*')}"}),
			func(s *doveconf.Settings) {
				s.LMTP.RunLists = map[string][]string{"mail_cache_fields": {"flags", "%{literal('*')}"}}
			}),
			err: storagePrefix + `Invalid settings: Invalid mail_cache_fields: has multiple values while having "*" set`},
		{name: "storage before lda", set: both(unused("mail_path", "/tmp/%{foo}"), unused("lda_original_recipient_header", "X-%{bar}")),
			err: storagePrefix + "Failed to parse configuration: Failed to expand mail_path setting variables: Unknown variable 'foo'"},
		{name: "raw user's settings with a server name", local: "mx.example.com", set: both(unused("mail_path", "/tmp/%{foo}"),
			unused("mail_temp_dir", "/tmp/%{foo}")), check: ok},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := base()
			c.set(st)
			var raw *rawUser
			vars := lmtpVars(remote, local, c.local)
			switch {
			case c.tls:
				vars = lmtpTLSVars("")
			case c.local == "":
				raw = &rawUser{hostDomain: "mx.example.net"}
			}
			got, err := lmtpExpand(st, vars, raw)
			switch {
			case c.errRE != "":
				m := regexp.MustCompile(c.errRE).FindStringSubmatch(fmt.Sprint(err))
				if m == nil || m[1] != m[2] {
					t.Errorf("error %v\nwant %s", err, c.errRE)
				}
			case c.err != "":
				if err == nil || err.Error() != c.err {
					t.Errorf("error %v\nwant %s", err, c.err)
				}
			case err != nil:
				t.Fatal(err)
			case !c.check(got):
				t.Errorf("settings %+v, lmtp %+v", got, got.LMTP)
			case got == st:
				t.Error("the expansion changed the shared settings")
			}
		})
	}
	if st := base(); func() *doveconf.Settings { g, _ := lmtpExpand(st, lmtpVars(remote, local, ""), &rawUser{}); return g }() != st {
		t.Error("settings without variables were copied")
	}
}

// The expansion handles every setting the loader reads for it, and each list as a list.
func TestLMTPUnusedSettingsHandled(t *testing.T) {
	own := []string{"base_dir", "hostname", "recipient_delimiter", "lmtp_verbose_replies", "mail_utf8_extensions", "quota_mail_size",
		"login_greeting", "login_trusted_networks", "mail_plugins"}
	var got, lists []string
	for _, defs := range [][]lmtpDef{lmtpMailUserDefs, lmtpQuotaDefs, lmtpQuotaRootDefs, lmtpMailStorageDefs, lmtpLDADefs, lmtpLMTPDefs} {
		for _, d := range defs {
			if d.typ == lmtpList && !slices.Contains(lists, d.key) {
				lists = append(lists, d.key)
			}
			if !slices.Contains(own, d.key) && !slices.Contains(got, d.key) {
				got = append(got, d.key)
			}
		}
	}
	read := slices.DeleteFunc(slices.Concat(doveconf.LMTPUnusedSettings, doveconf.LMTPRawUserSettings), func(k string) bool { return k == "quota" })
	slices.Sort(got)
	slices.Sort(read)
	if !slices.Equal(got, read) {
		t.Errorf("expanded %q\nread     %q", got, read)
	}
	slices.Sort(lists)
	if want := slices.Sorted(slices.Values(doveconf.LMTPListSettings)); !slices.Equal(lists, want) {
		t.Errorf("lists %q, want %q", lists, want)
	}
}

// The LMTP session greets with its settings expanded for the connection, with the
// PROXY header's addresses.
func TestLMTPGreetingVariables(t *testing.T) {
	ud := &lookups{}
	greeting := func(_ *Deps, cfg *Config) {
		cfg.Snap.Settings("lmtp", netip.Addr{}, netip.Addr{}, "").LoginGreeting = "%{remote_ip}:%{remote_port} %{local_ip}:%{local_port} [%{session}]"
	}
	h := newListenerHarness(t, Listener{Proto: "lmtp", Name: "lmtp_haproxy", HAProxy: true}, labUsers, trustLocal, greeting, withLMTP(ud))
	cl := h.dialFrom("127.0.0.2")
	cl.send("PROXY TCP4 203.0.113.7 192.0.2.30 41000 24\r\n")
	if g := cl.line(); g != "220 proxy.example.com 203.0.113.7:41000 192.0.2.30:24 []" {
		t.Errorf("greeting %q", g)
	}
	testClose(t, cl.c)
}
