package server

import (
	"dovproxy/internal/config"
	"dovproxy/internal/userdb"
)

// loginUserdb is the client for the USER lookups of a login, or nil without a userdb
// socket. It waits as long as Dovecot's own lookups, the client's default.
func loginUserdb(cfg *config.Config) *userdb.Client {
	if cfg.Dovecot.Auth.UserdbSocket == "" {
		return nil
	}
	return &userdb.Client{Path: cfg.Dovecot.Auth.UserdbSocket}
}

// loginMaster is the client for the master REQUEST after each login, or nil without a
// master socket. It waits as long as Dovecot's post-login process, the client's
// default.
func loginMaster(cfg *config.Config) *userdb.Client {
	if cfg.Dovecot.Auth.MasterSocket == "" {
		return nil
	}
	return &userdb.Client{Path: cfg.Dovecot.Auth.MasterSocket}
}
