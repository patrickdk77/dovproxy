package frontend

import (
	"context"
	"encoding/base64"
	"net/netip"
	"strings"
	"time"

	"dovproxy/internal/authclient"
	"dovproxy/internal/bans"
	"dovproxy/internal/config"
)

// bannedMsg is the text of bans.reply ban.
const bannedMsg = "Temporarily banned."

// banAddr is the address the bans count for this client.
func (s *Session) banAddr() netip.Addr { return s.d.Bans.Addr(s.client.Addr(), s.realClient.Addr()) }

// banClose reports whether bans.reply close turns this connection away before TLS.
func (s *Session) banClose() bool {
	if !s.d.Bans.CloseReply(s.ln.Proto, s.banAddr()) {
		return false
	}
	s.banClosed = true
	s.log.Info("connection closed: its address is banned")
	return true
}

// banFail is the answer to a login a ban of kind refused: the normal authentication
// failure, or with bans.reply ban a temporary failure that names the ban. A close
// reply answers a user ban as fail does.
func (s *Session) banFail(kind, user string) *authFail {
	if s.d.Bans.Reply() == config.BanReplyBan {
		return &authFail{res: resBanned, text: bannedMsg, user: user, ban: kind}
	}
	return &authFail{res: resAuthFailed, text: authFailedMsg, user: user, ban: kind}
}

// banBefore is the ban check before the auth cache and auth.
func (s *Session) banBefore() *authFail {
	s.banWait = bans.Wait{}
	refuse, wait := s.d.Bans.Check(s.ln.Proto, s.banAddr())
	if refuse != "" {
		return s.banFail(refuse, "")
	}
	s.banWait = wait
	return nil
}

// loginPrompts are the challenges of Dovecot's LOGIN mechanism
// (sasl-server-mech-login.c).
var loginPrompts = []string{"Username:", "Password:"}

// banSteps sends a login a ban refused before auth the challenges auth would send
// before it answers, and reads the client's responses: the LOGIN prompts for the steps
// the auth cache counts, or one empty challenge for another mechanism without an
// initial response. It returns the failure a response gives, as authExchange does.
func (s *Session) banSteps(mech string, ir *string, io saslIO) (*authFail, error) {
	var prompts []string
	switch need, steps := saslSteps(mech, ir); {
	case mech == mechLOGIN:
		prompts = loginPrompts[len(steps):need]
	case ir == nil:
		prompts = []string{""}
	}
	for _, p := range prompts {
		if err := io.challenge(base64.StdEncoding.EncodeToString([]byte(p))); err != nil {
			return nil, errClientGone
		}
		resp, f, err := io.response()
		if err != nil {
			return nil, errClientGone
		}
		s.banFrom = time.Now()
		if f != nil {
			return f, nil
		}
		resp, _, _ = strings.Cut(resp, "\x00")
		if resp == "*" {
			return &authFail{res: resAborted, text: abortedMsg}, nil
		}
		if !isBase64(resp) {
			return &authFail{res: resAuthFailedReason, text: badBase64Msg}, nil
		}
	}
	return nil, nil
}

// banIO notes when each SASL response arrived, for the hold of a ban refusal.
type banIO struct {
	saslIO
	s *Session
}

func (b banIO) response() (string, *authFail, error) {
	resp, f, err := b.saslIO.response()
	b.s.banFrom = time.Now()
	return resp, f, err
}

// banAfter is the ban check once auth or the auth cache answered a login. A ban that
// covers the login refuses any answer but a temporary failure, and hold is when the
// refusal's auth_failure_delay starts: auth's answer, unless auth answered a FAIL that
// already took that long. A zero hold sends the refusal at once. banAfter counts a
// failed login no ban refused, and marks an accepted one known good.
func (s *Session) banAfter(user string, f *authFail) (string, *authFail, time.Time) {
	wait := s.banWait
	s.banWait = bans.Wait{}
	if !s.d.Bans.On() || s.authAnswer == "" || f != nil && f.res == resTempFail {
		return user, f, time.Time{}
	}
	a := s.banAddr()
	name := user
	if f != nil {
		name = f.user
	}
	if kind := s.d.Bans.Admit(s.ln.Proto, name, a, wait, f == nil); kind != "" {
		hold := s.authAt
		if f == nil {
			s.dropAuthReq()
			s.cachePut = nil
		} else if s.authAt.Sub(s.banFrom) >= s.cfg.AuthFailureDelay[s.ln.Proto] {
			hold = time.Time{}
		}
		return "", s.banFail(kind, name), hold
	}
	switch {
	case f == nil:
		s.d.Bans.MarkGood(user, a)
	case f.cred:
		s.d.Bans.Failed(f.user, a)
	}
	return user, f, time.Time{}
}

// banHold holds a ban refusal until auth_failure_delay after from, as auth holds its
// FAIL. It returns errClientGone when the session ends first.
func (s *Session) banHold(ctx context.Context, from time.Time) error {
	wait := time.Until(from.Add(s.cfg.AuthFailureDelay[s.ln.Proto]))
	if wait <= 0 {
		return nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
	case <-s.byeCh:
	}
	return errClientGone
}

// credentialFail reports whether auth's FAIL reply refused a wrong credential: it has no
// nologin and no failure code login-common knows, such as temp_fail or user_disabled.
func credentialFail(rep authclient.Reply) bool {
	if rep.Has("nologin") {
		return false
	}
	code, _ := rep.Get("code")
	return !knownFailCodes[code]
}

// driveBy counts a connection that ended with no login auth answered and no ban
// refused: one that failed its TLS handshake, or that got the greeting and then timed
// out, broke the protocol, gave up on a login or closed. A connection the proxy ended,
// one that never got the greeting while auth was down, and a load balancer's check
// with a PROXY header of the LOCAL command don't count.
func (s *Session) driveBy(greeted bool) {
	if s.banClosed || s.loginAnswered || s.haproxyLocal || s.bye.Load() || !s.tlsFailed && !greeted {
		return
	}
	reason := s.closedReason(greeted)
	if reason == "auth_failed" {
		reason = "no_auth"
	}
	s.d.Bans.DriveBy(s.ln.Proto, reason, s.banAddr())
}
