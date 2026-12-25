package frontend

const (
	protoIMAP       = "imap"
	protoPOP3       = "pop3"
	protoSubmission = "submission"
	protoSieve      = "sieve"
	protoLMTP       = "lmtp"

	serviceLMTP = "lmtp"
)

const (
	kwAUTH         = "AUTH"
	kwAUTHENTICATE = "AUTHENTICATE"
	kwBDAT         = "BDAT"
	kwCAPABILITY   = "CAPABILITY"
	kwDATA         = "DATA"
	kwEHLO         = "EHLO"
	kwENABLE       = "ENABLE"
	kwHELO         = "HELO"
	kwLOGIN        = "LOGIN"
	kwLOGOUT       = "LOGOUT"
	kwMAIL         = "MAIL"
	kwNIL          = "NIL"
	kwNOOP         = "NOOP"
	kwNOTIFY       = "NOTIFY"
	kwQUIT         = "QUIT"
	kwRSET         = "RSET"
	kwSTARTTLS     = "STARTTLS"
	kwVRFY         = "VRFY"
	kwXCLIENT      = "XCLIENT"

	mechLOGIN = "LOGIN"

	ehloAUTH     = "AUTH"
	ehloSTARTTLS = "STARTTLS"
	ehloVRFY     = "VRFY"
	ehloXCLIENT  = "XCLIENT"

	mailAUTH   = "AUTH"
	rcptNOTIFY = "NOTIFY"

	xclientADDR  = "ADDR"
	xclientHELO  = "HELO"
	xclientLOGIN = "LOGIN"
	xclientPORT  = "PORT"
)

const (
	idOriginatingIP   = "x-originating-ip"
	idOriginatingPort = "x-originating-port"
	idConnectedIP     = "x-connected-ip"
	idConnectedPort   = "x-connected-port"
	idConnectedName   = "x-connected-name"
	idProxyTTL        = "x-proxy-ttl"
	idSessionID       = "x-session-id"
	idSessionExtID    = "x-session-ext-id"
	idClientTransport = "x-client-transport"
)

const (
	varUser          = "user"
	varAuthUser      = "auth_user"
	varOriginalUser  = "original_user"
	varMasterUser    = "master_user"
	varLocalIP       = "local_ip"
	varLocalPort     = "local_port"
	varRemoteIP      = "remote_ip"
	varRemotePort    = "remote_port"
	varLocalName     = "local_name"
	varProtocol      = "protocol"
	varService       = "service"
	varSession       = "session"
	varSecured       = "secured"
	varHome          = "home"
	varHostname      = "hostname"
	varEventProtocol = "event:protocol"

	filterLookup   = "lookup"
	filterLower    = "lower"
	filterUpper    = "upper"
	filterUsername = "username"
	filterDomain   = "domain"

	provSystem  = "system"
	provDovecot = "dovecot"
	sysHostname = "hostname"
)

const (
	parserSSL       = "ssl"
	parserSSLServer = "ssl_server"

	setSSLClientCAFile           = "ssl_client_ca_file"
	setSSLClientCertFile         = "ssl_client_cert_file"
	setSSLClientKeyFile          = "ssl_client_key_file"
	setSSLClientRequireValidCert = "ssl_client_require_valid_cert"
	setSSLServerRequireCRL       = "ssl_server_require_crl"
	setMailPlugins               = "mail_plugins"
	setRecipientDelimiter        = "recipient_delimiter"
	setHostname                  = "hostname"

	sslModeRequired   = "required"
	missNone          = "none"
	capsNone          = "none"
	relayNone         = "none"
	handshakeImplicit = "implicit"
	relayImplicit     = "implicit"
	handshakeStartTLS = "starttls"
	stageStartTLS     = "starttls"
	stageXCLIENT      = "XCLIENT"
	relayStartTLS     = "starttls"
	modeBackend       = "backend"
)

const (
	securedTLS  = "TLS"
	securedConn = "secured"

	transportTLS     = "TLS"
	transportSecured = "secured"
)

const badLocalpartChar = "Invalid character in localpart"
