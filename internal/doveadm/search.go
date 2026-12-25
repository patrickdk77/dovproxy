package doveadm

import (
	"strconv"
	"strings"
)

// A port of the doveadm server's search query build, doveadm_mail_build_search_args:
// the command line parser of src/lib-storage/mail-search-parser-cmdline.c,
// mail_search_build in mail-search-build.c, the human register of
// mail-search-register-human.c with the IMAP keys of mail-search-register-imap.c it
// takes over, and the MIMEPART keys of mail-search-mime-build.c and
// mail-search-mime-register.c. It keeps only what the checks of the inits need: the
// error a query fails with, and the types of its nodes.

// The search node types the inits look at; every other key is sOther.
const (
	sOther = iota
	sSub
	sOr
	sMailbox
	sMailboxGUID
	sMailboxGlob
	sInthread
	sMimeSub
	sMimeParent
	sMimeChild
	sMimeOr
)

type searchNode struct {
	typ  int
	subs []*searchNode
}

// searchBuild is a mail_search_build_context with its command line parser.
type searchBuild struct {
	args      []string
	level     int
	curKey    *string
	parserErr string
	err       string
	parent    *searchNode
}

const searchListKey = "("

// parseKey is mail_search_parse_key over cmdline_search_parse_key: 1 with the next
// key, 0 at the end of the query or of a list, -1 for an error.
func (b *searchBuild) parseKey() (string, int) {
	if len(b.args) == 0 {
		if b.level != 0 {
			b.parserErr = "Missing ')'"
			return "", -1
		}
		return "", 0
	}
	key := b.args[0]
	switch key {
	case "(":
		b.level++
		b.args = b.args[1:]
		b.curKey = &key
		return searchListKey, 1
	case ")":
		if b.level == 0 {
			b.parserErr = "Unexpected ')'"
			return "", -1
		}
		b.level--
		b.args = b.args[1:]
		return searchListKey, 0
	}
	b.args = b.args[1:]
	b.curKey = &key
	return key, 1
}

// parseString is mail_search_parse_string.
func (b *searchBuild) parseString() (string, bool) {
	if len(b.args) == 0 {
		b.parserErr = "Missing parameter for search key"
		if b.curKey != nil {
			b.parserErr += " (for search key: " + asciiUpper(*b.curKey) + ")"
		}
		return "", false
	}
	v := b.args[0]
	b.args = b.args[1:]
	return v, true
}

// skipNext is mail_search_parse_skip_next.
func (b *searchBuild) skipNext(s string) bool {
	if len(b.args) == 0 || !asciiEqualFold(b.args[0], s) {
		return false
	}
	b.args = b.args[1:]
	return true
}

// utf8Value is mail_search_build_get_utf8 for the query's charset, UTF-8.
func (b *searchBuild) utf8Value(s string) bool {
	if !utf8Valid(s) {
		b.err = "Invalid search key"
		return false
	}
	return true
}

func (b *searchBuild) fail(msg string) *searchNode {
	b.err = msg
	return nil
}

// str is mail_search_build_str.
func (b *searchBuild) str(typ int) (*searchNode, string) {
	v, ok := b.parseString()
	if !ok {
		return nil, ""
	}
	return &searchNode{typ: typ}, v
}

func (b *searchBuild) keyInt(parent *searchNode) (*searchNode, int) {
	old := b.parent
	b.parent = parent
	key, ret := b.parseKey()
	if ret <= 0 {
		return nil, ret
	}
	if key == searchListKey {
		n, ok := b.list()
		if !ok {
			return nil, -1
		}
		if len(n.subs) == 0 {
			b.err = "No search parameters inside list"
			return nil, -1
		}
		b.parent = old
		return n, 1
	}
	key = asciiUpper(key)
	var n *searchNode
	if f, ok := humanRegister[key]; ok {
		n = f(b)
	} else {
		n = b.fallback(key)
	}
	b.parent = old
	if n == nil {
		return nil, -1
	}
	return n, 1
}

// key is mail_search_build_key.
func (b *searchBuild) key(parent *searchNode) (*searchNode, bool) {
	n, ret := b.keyInt(parent)
	if ret == 0 {
		b.err = "Missing argument"
	}
	return n, ret > 0
}

// list is mail_search_build_list: the keys up to the end of a list, all ANDed or all
// ORed.
func (b *searchBuild) list() (*searchNode, bool) {
	n := &searchNode{typ: sSub}
	cur := sSub
	for {
		sub, ret := b.keyInt(n)
		if ret < 0 {
			return nil, false
		}
		if ret == 0 {
			break
		}
		switch cur {
		case n.typ:
		case sSub:
			cur = n.typ
		default:
			b.err = "Use parenthesis when mixing ANDs and ORs"
			return nil, false
		}
		n.subs = append(n.subs, sub)
		n.typ = sSub
	}
	n.typ = cur
	return n, true
}

// buildSearch is doveadm_mail_build_search_args: the query's top nodes, as the
// mail_search_args the inits check hold them, or the error the doveadm server fails
// with.
func buildSearch(args []string) ([]*searchNode, error) {
	b := &searchBuild{args: args}
	root, ok := b.list()
	if !ok {
		if b.err != "" {
			return nil, usageError(b.err)
		}
		return nil, usageError(b.parserErr)
	}
	if root.typ == sSub {
		return root.subs, nil
	}
	return []*searchNode{root}, nil
}

// fallback is imap_search_fallback: a message set, or an unknown key.
func (b *searchBuild) fallback(key string) *searchNode {
	if at(key, 0) == '*' || isDigit(at(key, 0)) {
		if !seqSetParse(key) {
			return b.fail("Invalid messageset")
		}
		return &searchNode{}
	}
	return b.fail("Unknown argument " + key)
}

type searchKeyFunc func(*searchBuild) *searchNode

func searchPlain(*searchBuild) *searchNode { return &searchNode{} }

func searchString(b *searchBuild) *searchNode {
	n, _ := b.str(sOther)
	return n
}

// searchHumanDate is arg_new_human_date.
func searchHumanDate(b *searchBuild) *searchNode {
	v, ok := b.parseString()
	if !ok {
		return nil
	}
	if t, ok := humanTimestamp(v); !ok || t == -1 {
		return b.fail("Invalid search date parameter: " + v)
	}
	return &searchNode{}
}

// searchHumanSize is arg_new_human_size.
func searchHumanSize(b *searchBuild) *searchNode {
	v, ok := b.parseString()
	if !ok {
		return nil
	}
	if _, err := parseSize(v); err != "" {
		return b.fail(err)
	}
	return &searchNode{}
}

// searchSet is imap_search_uid, and with searchres false imap_search_x_real_uid.
func searchSet(errText string, searchres bool) searchKeyFunc {
	return func(b *searchBuild) *searchNode {
		n, v := b.str(sOther)
		if n != nil && (!searchres || v != "$") && !seqSetParse(v) {
			return b.fail(errText)
		}
		return n
	}
}

func searchKeyword(b *searchBuild) *searchNode {
	n, v := b.str(sOther)
	if n != nil && !isAtom(v) {
		return b.fail("Invalid characters in keyword")
	}
	return n
}

// searchHeader is arg_new_header for the address and subject keys.
func searchHeader(b *searchBuild) *searchNode {
	v, ok := b.parseString()
	if !ok || !b.utf8Value(v) {
		return nil
	}
	return &searchNode{}
}

var humanRegister map[string]searchKeyFunc

func init() {
	humanRegister = map[string]searchKeyFunc{
		"OR": func(b *searchBuild) *searchNode {
			b.parent.typ = sOr
			n, _ := b.key(b.parent)
			return n
		},
		"SAVEDATESUPPORTED": searchPlain,
		"LARGER":            searchHumanSize,
		"SMALLER":           searchHumanSize,
		"GUID":              searchString,
		"MAILBOX": func(b *searchBuild) *searchNode {
			n, v := b.str(sMailbox)
			if n == nil {
				return nil
			}
			if strings.ContainsAny(v, "*%") {
				n.typ = sMailboxGlob
			}
			if !utf8Valid(v) {
				return b.fail("Mailbox name not valid UTF-8: " + v)
			}
			return n
		},
		"MAILBOX-GUID": func(b *searchBuild) *searchNode {
			n, _ := b.str(sMailboxGUID)
			return n
		},
		"OLDESTONLY": searchPlain,

		"NOT": func(b *searchBuild) *searchNode {
			n, _ := b.key(b.parent)
			return n
		},
		"ALL": searchPlain,
		"UID": searchSet("Invalid UID messageset", true),
		"NEW": func(*searchBuild) *searchNode {
			return &searchNode{typ: sSub, subs: []*searchNode{{}, {}}}
		},
		"KEYWORD":   searchKeyword,
		"UNKEYWORD": searchKeyword,
		"BCC":       searchHeader,
		"CC":        searchHeader,
		"FROM":      searchHeader,
		"TO":        searchHeader,
		"SUBJECT":   searchHeader,
		"HEADER": func(b *searchBuild) *searchNode {
			v, ok := b.parseString()
			if !ok || !b.utf8Value(v) {
				return nil
			}
			return searchHeader(b)
		},
		"BODY":    searchBodyText,
		"TEXT":    searchBodyText,
		"OLDER":   searchInterval,
		"YOUNGER": searchInterval,
		"MODSEQ":  searchModseq,
		"$":       searchPlain,
		"FUZZY": func(b *searchBuild) *searchNode {
			n, _ := b.key(b.parent)
			return n
		},
		"MIMEPART": func(b *searchBuild) *searchNode {
			m := &mimeBuild{b: b}
			if _, ok := m.key(nil); !ok {
				return nil
			}
			return &searchNode{}
		},
		"INTHREAD": func(b *searchBuild) *searchNode {
			v, ok := b.parseString()
			if !ok {
				return nil
			}
			if !threadType(v) {
				return b.fail("Unknown thread algorithm")
			}
			n := &searchNode{typ: sInthread}
			sub, ok := b.key(n)
			if !ok {
				return nil
			}
			n.subs = []*searchNode{sub}
			return n
		},
		"X-GUID": searchString,
		"X-MAILBOX": func(b *searchBuild) *searchNode {
			n, v := b.str(sMailboxGlob)
			if n != nil && !mutf7Valid(v) {
				return b.fail("X-MAILBOX name not mUTF-7")
			}
			return n
		},
		"X-REAL-UID": searchSet("Invalid X-REAL-UID messageset", false),
	}
	for _, k := range []string{"BEFORE", "ON", "SINCE", "SENTBEFORE", "SENTON", "SENTSINCE",
		"SAVEDBEFORE", "SAVEDON", "SAVEDSINCE", "X-SAVEDBEFORE", "X-SAVEDON", "X-SAVEDSINCE"} {
		humanRegister[k] = searchHumanDate
	}
	for _, k := range []string{"ANSWERED", "UNANSWERED", "DELETED", "UNDELETED", "DRAFT", "UNDRAFT",
		"FLAGGED", "UNFLAGGED", "SEEN", "UNSEEN", "RECENT", "OLD"} {
		humanRegister[k] = searchPlain
	}
}

// searchBodyText is arg_new_body.
func searchBodyText(b *searchBuild) *searchNode {
	n, v := b.str(sOther)
	if n == nil || !b.utf8Value(v) {
		return nil
	}
	return n
}

// searchInterval is arg_new_interval.
func searchInterval(b *searchBuild) *searchNode {
	v, ok := b.parseString()
	if !ok {
		return nil
	}
	if n, err := strconv.ParseUint(v, 10, 32); err != nil || n == 0 {
		return b.fail("Invalid search interval parameter")
	}
	return &searchNode{}
}

// searchModseq is imap_search_modseq: [<name> <type>] <modseq>.
func searchModseq(b *searchBuild) *searchNode {
	v, ok := b.parseString()
	if !ok {
		return nil
	}
	if name, ext := strings.CutPrefix(asciiLower(v), "/flags/"); ext {
		if strings.HasPrefix(name, `\`) {
			if ok, recent := systemFlag(name); !ok || recent {
				return b.fail("Invalid MODSEQ system flag")
			}
		} else if !isAtom(name) {
			return b.fail("Invalid characters in MODSEQ keyword")
		}
		typ, ok := b.parseString()
		if !ok {
			return nil
		}
		if !asciiEqualFold(typ, "all") && !asciiEqualFold(typ, "priv") && !asciiEqualFold(typ, "shared") {
			return b.fail("Invalid MODSEQ type")
		}
		if v, ok = b.parseString(); !ok {
			return nil
		}
	}
	if _, err := strconv.ParseUint(v, 10, 64); err != nil {
		return b.fail("Invalid MODSEQ value")
	}
	return &searchNode{}
}

// mimeBuild is a mail_search_mime_build_context.
type mimeBuild struct {
	b      *searchBuild
	parent *searchNode
}

func (m *mimeBuild) keyInt(parent *searchNode) (*searchNode, int) {
	old := m.parent
	m.parent = parent
	key, ret := m.b.parseKey()
	if ret <= 0 {
		return nil, ret
	}
	if key == searchListKey {
		n, ok := m.list()
		if !ok {
			return nil, -1
		}
		if len(n.subs) == 0 {
			m.b.err = "No MIMEPART keys inside list"
			return nil, -1
		}
		m.parent = old
		return n, 1
	}
	key = asciiUpper(key)
	var n *searchNode
	if f, ok := mimeRegister[key]; ok {
		n = f(m)
	} else {
		m.b.err = "Unknown MIMEPART key " + key
	}
	m.parent = old
	if n == nil {
		return nil, -1
	}
	return n, 1
}

func (m *mimeBuild) key(parent *searchNode) (*searchNode, bool) {
	n, ret := m.keyInt(parent)
	if ret == 0 {
		m.b.err = "Missing MIMEPART key"
	}
	return n, ret > 0
}

func (m *mimeBuild) list() (*searchNode, bool) {
	n := &searchNode{typ: sMimeSub}
	cur := sMimeSub
	for {
		sub, ret := m.keyInt(n)
		if ret < 0 {
			return nil, false
		}
		if ret == 0 {
			break
		}
		switch cur {
		case n.typ:
		case sMimeSub:
			cur = n.typ
		default:
			m.b.err = "Use parenthesis when mixing ANDs and ORs"
			return nil, false
		}
		n.subs = append(n.subs, sub)
		n.typ = sMimeSub
	}
	n.typ = cur
	return n, true
}

type mimeKeyFunc func(*mimeBuild) *searchNode

func (m *mimeBuild) fail(msg string) *searchNode {
	m.b.err = msg
	return nil
}

func mimeString(m *mimeBuild) *searchNode {
	if _, ok := m.b.parseString(); !ok {
		return nil
	}
	return &searchNode{}
}

func mimeDate(m *mimeBuild) *searchNode {
	v, ok := m.b.parseString()
	if !ok {
		return nil
	}
	if _, ok := imapParseDate(v); !ok {
		return m.fail("Invalid search date parameter")
	}
	return &searchNode{}
}

// mimeField is arg_new_field: <field-name> <string>.
func mimeField(m *mimeBuild) *searchNode {
	for range 2 {
		v, ok := m.b.parseString()
		if !ok || !m.b.utf8Value(v) {
			return nil
		}
	}
	return &searchNode{}
}

func mimeBody(m *mimeBuild) *searchNode {
	v, ok := m.b.parseString()
	if !ok || !m.b.utf8Value(v) {
		return nil
	}
	return &searchNode{}
}

// mimeRelation is mail_search_mime_parent and mail_search_mime_child.
func mimeRelation(typ int) mimeKeyFunc {
	return func(m *mimeBuild) *searchNode {
		n := &searchNode{typ: typ}
		if _, ok := m.key(n); !ok {
			return nil
		}
		return n
	}
}

// mimeKeyed is a key that reads a word of its own with parseKey, as SIZE, DEPTH and
// FILENAME do.
func (m *mimeBuild) word() (string, bool) {
	k, ret := m.b.parseKey()
	return asciiUpper(k), ret > 0
}

var mimeRegister map[string]mimeKeyFunc

func init() {
	mimeRegister = map[string]mimeKeyFunc{
		"NOT": func(m *mimeBuild) *searchNode {
			n, _ := m.key(m.parent)
			return n
		},
		"OR": func(m *mimeBuild) *searchNode {
			n := &searchNode{typ: sMimeOr}
			for {
				sub, ok := m.key(n)
				if !ok {
					return nil
				}
				n.subs = append(n.subs, sub)
				if !m.b.skipNext("OR") {
					break
				}
			}
			sub, ok := m.key(n)
			if !ok {
				return nil
			}
			n.subs = append(n.subs, sub)
			return n
		},
		"SENTBEFORE": mimeDate,
		"SENTON":     mimeDate,
		"SENTSINCE":  mimeDate,
		"SIZE": func(m *mimeBuild) *searchNode {
			k, ok := m.word()
			if !ok {
				return m.fail("Invalid MIMEPART SIZE key type")
			}
			v := k
			if k == "LARGER" || k == "SMALLER" {
				if v, ok = m.b.parseString(); !ok {
					return m.fail("Invalid MIMEPART SIZE value")
				}
			}
			if _, err := strconv.ParseUint(v, 10, 64); err != nil {
				return m.fail("Invalid MIMEPART SIZE value")
			}
			return &searchNode{}
		},
		"DISPOSITION": func(m *mimeBuild) *searchNode {
			k, ok := m.word()
			switch {
			case !ok:
			case k == "TYPE":
				if _, ok := m.b.parseString(); !ok {
					return m.fail("Invalid MIMEPART DISPOSITION TYPE value")
				}
				return &searchNode{}
			case k == "PARAM":
				return mimeField(m)
			}
			return m.fail("Invalid MIMEPART DISPOSITION key type")
		},
		"PARAM":  mimeField,
		"HEADER": mimeField,
		"BODY":   mimeBody,
		"TEXT":   mimeBody,
		"DEPTH": func(m *mimeBuild) *searchNode {
			k, ok := m.word()
			if !ok {
				return m.fail("Invalid MIMEPART DEPTH key")
			}
			v := k
			if k == "MIN" || k == "MAX" {
				if v, ok = m.b.parseString(); !ok {
					return m.fail("Invalid MIMEPART DEPTH value")
				}
			}
			if _, err := strconv.ParseUint(v, 10, 32); err != nil {
				return m.fail("Invalid MIMEPART DEPTH level")
			}
			return &searchNode{}
		},
		"INDEX": func(m *mimeBuild) *searchNode {
			v, ok := m.b.parseString()
			if !ok {
				return m.fail("Invalid MIMEPART INDEX value")
			}
			if _, err := strconv.ParseUint(v, 10, 32); err != nil {
				return m.fail("Invalid MIMEPART INDEX number")
			}
			return &searchNode{}
		},
		"PARENT": mimeRelation(sMimeParent),
		"CHILD":  mimeRelation(sMimeChild),
		"EXISTS": func(m *mimeBuild) *searchNode {
			if m.parent == nil || (m.parent.typ != sMimeParent && m.parent.typ != sMimeChild) {
				return m.fail("EXISTS key can only be used with PARENT or CHILD")
			}
			return m.parent
		},
		"FILENAME": func(m *mimeBuild) *searchNode {
			k, ok := m.word()
			if !ok || (k != "IS" && k != "CONTAINS" && k != "BEGINS" && k != "ENDS") {
				return m.fail("Invalid MIMEPART FILENAME match type")
			}
			v, ok := m.b.parseString()
			if !ok {
				return m.fail("Invalid MIMEPART FILENAME string value")
			}
			if !utf8Valid(v) {
				return m.fail("Invalid MIMEPART FILENAME stromg value")
			}
			return &searchNode{}
		},
	}
	for _, k := range []string{"DESCRIPTION", "ENCODING", "ID", "LANGUAGE", "LOCATION", "MD5", "TYPE",
		"SUBTYPE", "BCC", "CC", "FROM", "IN-REPLY-TO", "MESSAGE-ID", "REPLY-TO", "SENDER", "SUBJECT", "TO"} {
		mimeRegister[k] = mimeString
	}
}

// expungeMailboxOK is expunge_search_args_is_mailbox_ok.
func expungeMailboxOK(args []*searchNode) bool {
	haveOr := false
	for _, a := range args {
		switch a.typ {
		case sMailbox, sMailboxGUID, sMailboxGlob:
			return true
		case sOr:
			haveOr = true
		case sSub, sInthread:
			if expungeMailboxOK(a.subs) {
				return true
			}
		}
	}
	if !haveOr {
		return false
	}
	for _, a := range args {
		if a.typ == sOr && !expungeMailboxOrOK(a.subs) {
			return false
		}
	}
	return true
}

// expungeMailboxOrOK is expunge_search_args_is_mailbox_or_ok.
func expungeMailboxOrOK(args []*searchNode) bool {
	for _, a := range args {
		switch a.typ {
		case sOr:
			if !expungeMailboxOrOK(a.subs) {
				return false
			}
		case sSub, sInthread:
			if !expungeMailboxOK(a.subs) {
				return false
			}
		case sMailbox, sMailboxGUID, sMailboxGlob:
		default:
			return false
		}
	}
	return true
}

// expungeMsgsetOK is expunge_search_args_is_msgset_ok.
func expungeMsgsetOK(args []*searchNode) bool {
	for _, a := range args {
		switch a.typ {
		case sMailbox, sMailboxGUID, sMailboxGlob:
		case sOr:
			if expungeMsgsetOrOK(a.subs) {
				return true
			}
		case sSub:
			if expungeMsgsetOK(a.subs) {
				return true
			}
		default:
			return true
		}
	}
	return false
}

// expungeMsgsetOrOK is expunge_search_args_is_msgset_or_ok.
func expungeMsgsetOrOK(args []*searchNode) bool {
	for _, a := range args {
		switch a.typ {
		case sMailbox, sMailboxGUID, sMailboxGlob:
			return false
		case sOr:
			if !expungeMsgsetOrOK(a.subs) {
				return false
			}
		case sSub:
			if !expungeMsgsetOK(a.subs) {
				return false
			}
		}
	}
	return true
}

// expungeCheck is expunge_search_args_check for the command cmd.
func expungeCheck(args []*searchNode, cmd string) error {
	if !expungeMailboxOK(args) {
		return usageError(cmd + ": To avoid accidents, search query must contain MAILBOX in all search branches")
	}
	if !expungeMsgsetOK(args) {
		return usageError(cmd + `: To avoid accidents, each branch in search query must contain something else besides MAILBOX (e.g. just add "all" if you want everything)`)
	}
	return nil
}
