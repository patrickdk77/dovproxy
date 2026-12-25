package replicate

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"dovproxy/internal/config"
)

// callTimeout bounds every doveadm call but the sync. Tests shorten it.
var callTimeout = 30 * time.Second

// Doveadm calls the local Dovecot's doveadm HTTP API.
type Doveadm struct {
	URL  string
	HTTP *http.Client
	// SecretFile holds APIKey, or Password when APIKey is empty. It is read again
	// after an HTTP 401.
	SecretFile string

	mu sync.Mutex
	// Exactly one of APIKey and Password is set.
	APIKey   string
	Password string
}

// ExitError is a doveadm command that ran and failed. The API returns it in the
// body with HTTP 200.
type ExitError struct {
	Command string
	Type    string
	Code    int
}

const (
	typeExitCode  = "exitCode"
	keyUser       = "user"
	keyScriptName = "scriptname"
)

func (e *ExitError) Error() string {
	if e.Type == typeExitCode {
		return fmt.Sprintf("doveadm %s: exit code %d", e.Command, e.Code)
	}
	return fmt.Sprintf("doveadm %s: %s", e.Command, e.Type)
}

// UnreachableError is a doveadm call that got no command result: the API did not
// answer, refused the credentials, or sent something that is not a result.
// Status is the HTTP status when there was one.
type UnreachableError struct {
	Err    error
	Status int
}

func (e *UnreachableError) Error() string { return "doveadm API: " + e.Err.Error() }
func (e *UnreachableError) Unwrap() error { return e.Err }

// Exit codes from doveadm: 2 is DOVEADM_EX_CHANGED, 68 DOVEADM_EX_NOTFOUND, the
// others as sysexits.h names them.
const (
	exitChanged  = 2
	exitNoUser   = 67
	exitNotFound = 68
	exitTempFail = 75
)

func exitCode(err error) int {
	var e *ExitError
	if errors.As(err, &e) && e.Type == typeExitCode {
		return e.Code
	}
	return -1
}

func (d *Doveadm) auth(req *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.APIKey != "" {
		req.Header.Set("Authorization", "X-Dovecot-API "+base64.StdEncoding.EncodeToString([]byte(d.APIKey)))
	} else {
		req.SetBasicAuth("doveadm", d.Password)
	}
}

// reloadSecret reads SecretFile again and reports whether the secret changed.
func (d *Doveadm) reloadSecret() bool {
	if d.SecretFile == "" {
		return false
	}
	s, err := config.ReadSecret(d.SecretFile)
	if err != nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	p := &d.Password
	if d.APIKey != "" {
		p = &d.APIKey
	}
	if *p == s {
		return false
	}
	*p = s
	return true
}

func unauthorized(err error) bool {
	var ue *UnreachableError
	return errors.As(err, &ue) && ue.Status == http.StatusUnauthorized
}

// Run runs one command and returns its result, within callTimeout.
func (d *Doveadm) Run(ctx context.Context, cmd string, params map[string]any) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	return d.run(ctx, cmd, params)
}

// run runs one command with no time limit of its own. A command refused with
// HTTP 401 runs once more if the secret file changed.
func (d *Doveadm) run(ctx context.Context, cmd string, params map[string]any) (json.RawMessage, error) {
	if u, ok := params[keyUser].(string); ok && refusedName(u) {
		return nil, &refusedNameError{user: u}
	}
	out, err := d.post(ctx, cmd, params)
	if unauthorized(err) && d.reloadSecret() {
		out, err = d.post(ctx, cmd, params)
	}
	return out, err
}

func (d *Doveadm) post(ctx context.Context, cmd string, params map[string]any) (json.RawMessage, error) {
	body, err := json.Marshal([]any{[]any{cmd, params, "c"}})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.URL, bytes.NewReader(body))
	if err != nil {
		return nil, &UnreachableError{Err: err}
	}
	req.Header.Set("Content-Type", "application/json")
	d.auth(req)
	resp, err := d.HTTP.Do(req)
	if err != nil {
		return nil, &UnreachableError{Err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, &UnreachableError{Err: err}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &UnreachableError{Err: fmt.Errorf("%s: HTTP %d: %s", cmd, resp.StatusCode, strings.TrimSpace(string(data[:min(len(data), 200)]))), Status: resp.StatusCode}
	}
	var out [][]json.RawMessage
	if err := json.Unmarshal(data, &out); err != nil || len(out) != 1 || len(out[0]) < 2 {
		return nil, &UnreachableError{Err: fmt.Errorf("%s: unexpected reply %q", cmd, data[:min(len(data), 200)])}
	}
	var kind string
	if err := json.Unmarshal(out[0][0], &kind); err != nil {
		return nil, &UnreachableError{Err: fmt.Errorf("%s: unexpected reply %q", cmd, data[:min(len(data), 200)])}
	}
	switch kind {
	case "doveadmResponse":
		return out[0][1], nil
	case "error":
		var e struct {
			Type     string `json:"type"`
			ExitCode int    `json:"exitCode"`
		}
		if err := json.Unmarshal(out[0][1], &e); err != nil {
			return nil, &UnreachableError{Err: fmt.Errorf("%s: unexpected error reply %q", cmd, data[:min(len(data), 200)])}
		}
		return nil, &ExitError{Command: cmd, Type: e.Type, Code: e.ExitCode}
	}
	return nil, &UnreachableError{Err: fmt.Errorf("%s: unexpected reply type %q", cmd, kind)}
}

// Ping checks that the API answers and takes the credentials: a GET of the API
// URL lists the commands.
func (d *Doveadm) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err := d.get(ctx)
	if unauthorized(err) && d.reloadSecret() {
		err = d.get(ctx)
	}
	return err
}

func (d *Doveadm) get(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.URL, nil)
	if err != nil {
		return &UnreachableError{Err: err}
	}
	d.auth(req)
	resp, err := d.HTTP.Do(req)
	if err != nil {
		return &UnreachableError{Err: err}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &UnreachableError{Err: fmt.Errorf("GET: HTTP %d", resp.StatusCode), Status: resp.StatusCode}
	}
	return nil
}

// syncLockTimeout is the lockTimeout the sync passes: dsync then locks the user
// for the whole sync, in the home on the side with the smaller host name, so a
// second sync of the user waits for the first, and its mailbox lock wait stays at
// dsync's default of 30 s (DSYNC_MAILBOX_DEFAULT_LOCK_TIMEOUT_SECS). A wait that
// runs out ends in exit 75. With equal host names each side locks in its own
// home and nothing waits (dsync_brain_lock).
const syncLockTimeout = 30

// Sync runs a full two-way sync of user with the doveadm listener at dest,
// tcp:host:port or tcps:host:port. It has no time limit, so it also outlasts the
// lock wait.
func (d *Doveadm) Sync(ctx context.Context, user, dest string) error {
	_, err := d.run(ctx, "sync", map[string]any{keyUser: user, "fullSync": true, "lockTimeout": syncLockTimeout, "destination": []string{dest}})
	return err
}

func (d *Doveadm) Users(ctx context.Context) ([]string, error) {
	raw, err := d.Run(ctx, "user", map[string]any{"userMask": []string{"*"}})
	if err != nil {
		return nil, err
	}
	var r struct {
		UserList []string `json:"userList"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("doveadm user: %w", err)
	}
	return r.UserList, nil
}

// userFields runs user for one named user and returns its userdb fields, which
// the API answers under the user's name.
func (d *Doveadm) userFields(ctx context.Context, user string) (map[string]string, error) {
	if refusedName(user) {
		return nil, &refusedNameError{user: user}
	}
	raw, err := d.Run(ctx, "user", map[string]any{"userMask": []string{user}})
	if err != nil {
		return nil, err
	}
	var r map[string]map[string]string
	if err := json.Unmarshal(raw, &r); err != nil || len(r) != 1 {
		return nil, fmt.Errorf("doveadm user: unexpected reply %q", raw[:min(len(raw), 200)])
	}
	for _, f := range r {
		return f, nil
	}
	return nil, nil
}

func (d *Doveadm) StatsReopen(ctx context.Context) error {
	_, err := d.Run(ctx, "statsReopen", map[string]any{})
	return err
}
