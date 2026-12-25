package doveconf

const (
	protoIMAP       = "imap"
	protoSieve      = "sieve"
	protoSubmission = "submission"
	protoLMTP       = "lmtp"

	blockLocal     = "local"
	blockRemote    = "remote"
	blockLocalName = "local_name"
	blockProtocol  = "protocol"
	blockService   = "service"

	filterProtocolLMTP = "protocol=lmtp"

	keySSL                       = "ssl"
	keyListen                    = "listen"
	keyProtocols                 = "protocols"
	keyHostname                  = "hostname"
	keyHAProxyTimeout            = "haproxy_timeout"
	keyHAProxyTrustedNetworks    = "haproxy_trusted_networks"
	keyIMAP4rev2Enable           = "imap4rev2_enable"
	keyIMAPCapability            = "imap_capability"
	keyIMAPIDRetain              = "imap_id_retain"
	keyIMAPIDSend                = "imap_id_send"
	keyIMAPLiteralMinus          = "imap_literal_minus"
	keyLoginTrustedNetworks      = "login_trusted_networks"
	keyLoginPlugins              = "login_plugins"
	keyLoginSourceIPs            = "login_source_ips"
	keyMailPlugins               = "mail_plugins"
	keyMailUTF8Extensions        = "mail_utf8_extensions"
	keySieveCapability           = "managesieve_sieve_capability"
	keyNotifyCapability          = "managesieve_notify_capability"
	keyExtlistsCapability        = "managesieve_extlists_capability"
	keyLMTPClientWorkarounds     = "lmtp_client_workarounds"
	keyLMTPVerboseReplies        = "lmtp_verbose_replies"
	keySSLClientCAFile           = "ssl_client_ca_file"
	keySSLClientCertFile         = "ssl_client_cert_file"
	keySSLClientKeyFile          = "ssl_client_key_file"
	keySSLClientRequireValidCert = "ssl_client_require_valid_cert"

	valInfinite  = "infinite"
	valUnlimited = "unlimited"

	submissionOwn     = "own"
	submissionDovecot = "dovecot"
	submissionBackend = "backend"
)
