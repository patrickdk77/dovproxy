package frontend

import (
	"os"
	"strings"
	"time"

	"dovproxy/internal/authclient"
)

// authResult is client_auth_result in Dovecot 2.4.5 login-common.
type authResult int

const (
	resAuthFailed authResult = iota
	resAuthFailedReason
	resAuthzFailed
	resTempFail
	resPassExpired
	resSSLRequired
	resMechSSLRequired
	resMechInvalid
	resInvalidBase64
	resAborted
	resLoginDisabled
	resAnonymousDenied
	// resBanned is bans.reply ban, which each protocol answers as a temporary failure.
	resBanned
)

var resNames = [...]string{"auth", "auth", "authz", "temp", "expired", "ssl-required",
	"privacy", "unsupported", "syntax", "aborted", "nologin", "anonymous-denied", "banned"}

func (r authResult) String() string { return resNames[r] }

type authFail struct {
	res  authResult
	text string
	user string
	// alert is imap-login's "* BAD [ALERT]" notice for a password sent in cleartext.
	alert bool
	// cred is a FAIL auth gave for a wrong credential, and ban the kind of the ban
	// that refused the login.
	cred bool
	ban  string
}

// reason is what the log line of a refused login gives as its reason.
func (f *authFail) reason() string {
	if f.ban != "" {
		return "banned:" + f.ban
	}
	return f.res.String()
}

const (
	authFailedMsg = "Authentication failed."
	authTempMsg   = "Temporary authentication failure."
	abortedMsg    = "Authentication aborted by client."
	badBase64Msg  = "Invalid base64 in response"
)

// hostname is my_hostname, the host name.
var hostname = func() string { h, _ := os.Hostname(); return h }()

// tempFail is the text client_auth_handle_reply sends for code=temp_fail and for a
// lost auth connection: the host name and the local time.
func tempFail() *authFail {
	return &authFail{res: resTempFail, text: authTempMsg + " [" + hostname + ":" + time.Now().Format("2006-01-02 15:04:05") + "]"}
}

// client_auth_fail_codes in login-common; nologin alone gives login_disabled.
var knownFailCodes = map[string]bool{"authz_fail": true, "temp_fail": true, "user_disabled": true, "pass_expired": true,
	"invalid_base64": true, "auth_mech_invalid": true, "auth_mech_ssl_required": true, "anonymous_denied": true}

// mapFail follows client_auth_parse_args and the nologin branch of client_auth_handle_reply,
// which every FAIL with fields and every OK with nologin take.
func mapFail(rep authclient.Reply) *authFail {
	code := ""
	reason, hasReason := "", false
	for _, f := range rep.Fields {
		switch f.Key {
		case "nologin":
			code = "login_disabled"
		case "reason":
			reason, hasReason = f.Value, true
		case "code":
			// client_auth_fail_code_lookup: an unknown code leaves the code unassigned.
			if code == "" && knownFailCodes[f.Value] {
				code = f.Value
			}
		}
	}
	f := &authFail{}
	switch code {
	case "authz_fail":
		f.res = resAuthzFailed
		if !hasReason {
			reason, hasReason = "Authorization failed", true
		}
	case "temp_fail":
		t := tempFail()
		f.res, reason, hasReason = resTempFail, t.text, true
	case "pass_expired":
		f.res = resPassExpired
	case "invalid_base64":
		f.res = resInvalidBase64
	case "auth_mech_invalid":
		f.res = resMechInvalid
	case "auth_mech_ssl_required":
		f.res = resMechSSLRequired
	case "anonymous_denied":
		f.res = resAnonymousDenied
	case "login_disabled":
		f.res = resLoginDisabled
		if !hasReason {
			reason, hasReason = "Login disabled for this user", true
		}
	default:
		f.res = resAuthFailed
		if hasReason {
			f.res = resAuthFailedReason
		}
	}
	if !hasReason {
		reason = authFailedMsg
	}
	f.text = reason
	return f
}

// imapFailLine follows imap_client_auth_result.
func imapFailLine(tag string, f *authFail) string {
	var sb strings.Builder
	if f.alert {
		sb.WriteString("* BAD [ALERT] " + cleartextAlert + "\r\n")
	}
	code := ""
	verb := "NO"
	switch f.res {
	case resInvalidBase64, resAborted:
		verb = "BAD"
	case resAuthFailedReason, resMechInvalid:
		if !strings.HasPrefix(f.text, "[") {
			code = "ALERT"
		}
	case resAuthzFailed:
		code = "AUTHORIZATIONFAILED"
	case resTempFail, resBanned:
		code = "UNAVAILABLE"
	case resSSLRequired, resMechSSLRequired:
		code = "PRIVACYREQUIRED"
	case resPassExpired:
		code = "EXPIRED"
	case resLoginDisabled, resAnonymousDenied:
		code = "CONTACTADMIN"
	case resAuthFailed:
		code = "AUTHENTICATIONFAILED"
	}
	sb.WriteString(tag + " " + verb + " ")
	if code != "" {
		sb.WriteString("[" + code + "] ")
	}
	sb.WriteString(f.text + "\r\n")
	return sb.String()
}

// pop3FailLine follows pop3_client_auth_result and client_send_reply.
func pop3FailLine(f *authFail) string {
	switch f.res {
	case resTempFail, resBanned:
		return "-ERR [SYS/TEMP] " + f.text + "\r\n"
	case resAuthFailed, resAuthFailedReason, resAuthzFailed, resPassExpired, resSSLRequired,
		resLoginDisabled, resMechInvalid, resMechSSLRequired, resInvalidBase64:
		if strings.HasPrefix(f.text, "[") {
			return "-ERR " + f.text + "\r\n"
		}
		return "-ERR [AUTH] " + f.text + "\r\n"
	}
	return "-ERR " + f.text + "\r\n"
}

// sieveFailLine follows managesieve_client_auth_result.
func sieveFailLine(f *authFail) string {
	switch f.res {
	case resTempFail, resBanned:
		return sieveReply("NO", "TRYLATER", f.text)
	case resSSLRequired:
		return sieveReply("NO", "ENCRYPT-NEEDED", f.text)
	}
	return sieveReply("NO", "", f.text)
}
