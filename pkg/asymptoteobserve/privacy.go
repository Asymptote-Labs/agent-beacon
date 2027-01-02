package asymptoteobserve

import (
	"encoding/json"
	"maps"
	"math"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// redactedValue replaces a secret. Rules that match a labeled value keep the label (`token=`,
// `Authorization: Bearer `, a URL's `scheme://user:`) and replace only the value, so the text still
// says what was there.
const redactedValue = "[REDACTED]"

// The redaction tables below are named redact*, not secret*: static analysis treats a variable
// named for a secret as sensitive data, and these hold patterns, not credentials.

// redactLabel ends in a credential marker. Short _PASS names must look like environment
// variables; _PWD is limited to known password namespaces because it also means working directory.
const redactPasswordNamespaces = `DB|DATABASE|MYSQL|MARIADB|PG|POSTGRES|POSTGRESQL|REDIS|SMTP`

// Consume dot/hyphen qualifiers so the fast gate can match from the first label boundary.
const redactPasswordEnv = `(?:[A-Za-z0-9_.-]*?[.-])?(?:(?-i:[A-Z][A-Z0-9_]*_PASS)|(?i:(?:` + redactPasswordNamespaces + `)_PASS|(?:` + redactPasswordNamespaces + `)_PWD))`

// Orca's remote-pairing code (`ORCA_PAIRING_CODE`, `ORCA_REMOTE_PAIRING`) carries a device token
// for a paired Orca runtime; a bare `pairing:` in prose is no label.
const redactLabel = `(?:[A-Za-z0-9_.-]*?(?:api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|client[_-]?secret|` +
	`token|secret|password|passwd|passphrase|authorization|credentials?|remote[_-]?pairing|pairing[_-]?code)|` + redactPasswordEnv + `)`

var redactPasswordEnvName = regexp.MustCompile(`(?i)^(?:` + redactPasswordNamespaces + `)_?PWD$`)

// redactAssignOp is the operator between a label and its value: `=`, `:`, Go's `:=`, and make's
// `::=`, `:::=`, `?=` and `+=`. The longer ones are tried first: read as `:` and a value,
// `password := "x"` gave up the value `=` and left the quoted secret after it. make's `!=` is not
// one: what follows it is a shell command to run, not a value.
const redactAssignOp = `(?::::=|::=|:=|\?=|\+=|[:=])`

// redactQuotedAssignOp is redactAssignOp and the `=>` of Ruby, PHP and Perl hashes
// (`'password' => 'x'`), which counts only before a value in single or double quotes: before a bare
// one it is far more often a JavaScript arrow function (`tokens.map(token => token.id)`), and
// before a backtick one returning a template literal.
const redactQuotedAssignOp = `(?::::=|::=|:=|=>|\?=|\+=|[:=])`

// redactAssignOps are redactQuotedAssignOp's operators longer than one byte, longest first, as
// skipLabelSeparator reads them.
var redactAssignOps = []string{":::=", "::=", ":=", "=>", "?=", "+="}

// redactLabelClose is the closing quote a label may end with (escaped too, for JSON quoted inside a
// string) before its separator.
const redactLabelClose = `(?:\\?["'` + "`" + `])?`

// redactSeparator runs from the end of a label to an unquoted value: an optional closing quote and
// the operator. redactQuotedSeparator runs to a quoted one, and also takes `=>`.
const redactSeparator = redactLabelClose + `\s*` + redactAssignOp + `\s*`
const redactQuotedSeparator = redactLabelClose + `\s*` + redactQuotedAssignOp + `\s*`

// redactOpenQuote opens a quoted value, escaped or not.
const redactOpenQuote = `\\?["'` + "`" + `]`

// redactInQuotes is a value quoted with q, up to its own closing quote: spaces, commas, brackets,
// the other quote characters and escaped characters, an escaped q among them, are part of it
// (`"it's-mine"`, `"ab\"cd"`).
func redactInQuotes(q string) string {
	return `(?:[^` + q + `\\\n]|\\[^\n])+`
}

// redactInEscapedQuotes is a value whose opening quote was itself escaped (`\"`), which means it
// sits inside a JSON string: there the escaped q is its closing quote, and any other escaped
// character is part of it, a quote escaped twice (`\\\"`, the value's own quote) among them.
func redactInEscapedQuotes(q string) string {
	return `(?:[^` + q + `\\\n]|\\\\\\` + q + `|\\[^` + q + `\n])+`
}

// quotedValues pairs each way a value can be opened with the body it runs to: an escaped and a
// plain opening for each quote character. Go has no backreferences, so each pair is its own rule.
var quotedValues = [][2]string{
	{`\\"`, redactInEscapedQuotes(`"`)}, {`"`, redactInQuotes(`"`)},
	{`\\'`, redactInEscapedQuotes(`'`)}, {`'`, redactInQuotes(`'`)},
	{"\\\\`", redactInEscapedQuotes("`")}, {"`", redactInQuotes("`")},
}

// quotedKind says what comes before a quoted value: a secret-named label or a secret-named flag.
type quotedKind int

const (
	quotedAssignment quotedKind = iota
	quotedFlag
)

// quotedRules builds one rule per quotedValues entry for the given kind of prefix.
//
// It takes the kind rather than the prefix pattern itself: static analysis reads a call whose
// argument is a constant naming a credential (the pattern spells out "password") as returning that
// credential, and these rules hold patterns, not secrets.
func quotedRules(kind quotedKind, keep func(string) bool) []redactionRule {
	prefix, words, separator, within, start := `\b`+redactLabel+redactQuotedSeparator, redactLabelWords, skipQuotedSeparator, redactLabelNeedles, startLabel
	if kind == quotedFlag {
		prefix, words, separator, within, start = redactFlag, redactFlagWords, skipFlagSeparator, redactFlagNeedles, startFlag
	}
	rules := make([]redactionRule, 0, len(quotedValues))
	for _, quoted := range quotedValues {
		prefix, separator := prefix, separator
		if kind == quotedAssignment && strings.HasSuffix(quoted[0], "`") {
			// `=>` before a backtick is an arrow function returning a template literal.
			prefix, separator = `\b`+redactLabel+redactSeparator, skipSeparator
		}
		// The pattern opens the value with this one quote right after the separator, so text
		// where no label is followed by it cannot match.
		open := strings.ReplaceAll(quoted[0], `\\`, `\`)
		needles := newRedactNeedles(true, words...)
		needles.within = within
		needles.followedBy = func(rest string) bool {
			rest, ok := separator(rest)
			return ok && strings.HasPrefix(rest, open)
		}
		rules = append(rules, redactionRule{
			expr: `(?i)(` + prefix + quoted[0] + `)(?P<value>` + quoted[1] + `)`, replacement: "${1}" + redactedValue,
			keep: keep, value: quotedValueKind(quoted[0]), needles: needles, start: start, runsOn: awsPairRunsOn,
		})
	}
	return rules
}

// quotedValueKind is the kind of a value opened with open, a quotedValues entry: in double quotes,
// escaped or not, the shell still runs a command substitution; a single quote may close the
// quoted text a label stands in, which leaves the value outside it (valueSingleQuoted); a value
// in escaped single quotes is text, and a backtick-quoted value is as often a secret in prose as a
// command.
func quotedValueKind(open string) valueKind {
	switch {
	case strings.HasSuffix(open, `"`):
		return valueDoubleQuoted
	case open == `'`:
		return valueSingleQuoted
	}
	return valueOther
}

// redactValueStops are the bytes an unquoted labeled value stops at: a quote, a comma and
// whitespace (regexp's \s). redactUnquoted is built from them, and urlRunsOn reads a label's value
// with them, so the two read the same value.
const redactValueStops = redactQuotes + "," + regexpSpace

// redactEscapedNonQuote is a backslash and the byte it escapes, unless that byte is a quote. An
// unquoted value takes it, since a generated password is full of backslashes, but stops before a
// backslash that escapes a quote: that is the closing quote of a value inside a JSON-encoded
// string, such as a command held in a tool's arguments (`"curl -d \"token=x\""`), and a value that
// took the backslash left a bare quote that ended the string early. redactUnquotedEnd reads values
// the same way.
const redactEscapedNonQuote = `\\[^` + redactQuotes + `]`

// redactUnquoted is an unquoted value, up to one of redactValueStops or an escaped quote. Brackets,
// braces, backslashes, `#`, `&` and `?` are part of it: a generated password is full of them. It
// never starts with a quote, escaped or not, so it leaves a value the quoted rule already replaced
// alone.
const redactUnquoted = `(?:[^` + redactValueStops + `\\]|` + redactEscapedNonQuote + `)+`

// redactOpBytes are the bytes redactQuotedAssignOp's operators are made of.
const redactOpBytes = `:=>?+`

// redactUnquotedAfterOp is redactUnquoted after a label's operator, where it is not made of
// operator bytes alone: that is the rest of an operator, `:=` read as `:` with the value `=`,
// `::=` as `:` with `:=`, or an arrow function's `=>` read as `=` with the value `>` and the code
// after it. A value that only starts with them is a value: `DB_PASSWORD==Xk9q2r` sets `=Xk9q2r`.
const redactUnquotedAfterOp = `[` + redactOpBytes + `]*(?:[^` + redactValueStops + `\\` + redactOpBytes + `]|` + redactEscapedNonQuote + `)` +
	`(?:[^` + redactValueStops + `\\]|` + redactEscapedNonQuote + `)*`

// redactParamStops are the bytes a URL query parameter's value stops at: redactValueStops, and
// the `&` that opens the next parameter and the `#` that opens the fragment.
const redactParamStops = redactValueStops + "&#"

// redactParamValue is redactUnquoted for the value of a URL query parameter, a label opened by
// `?` or `&`: `?api_key=x&user=alice` keeps `&user=alice`. Only there do `&` and `#` end a value;
// after any other label they are a password's own characters (`DB_PASSWORD=#Xy9&z`).
const redactParamValue = `(?:[^` + redactParamStops + `\\]|` + redactEscapedNonQuote + `)+`

// redactUnquotedEnd is where an unquoted value starting at t[i] ends, read as redactUnquoted reads
// it with stops: at a stop, or at a backslash that escapes a quote or ends the text. A backslash
// takes the byte after it, whatever it is.
func redactUnquotedEnd(t string, i int, stops string) int {
	for i < len(t) {
		if t[i] == '\\' {
			if i+1 == len(t) || strings.IndexByte(redactQuotes, t[i+1]) >= 0 {
				break
			}
			i += 2
			continue
		}
		if strings.IndexByte(stops, t[i]) >= 0 {
			break
		}
		i++
	}
	return i
}

// redactBare is a bare value after a quoted label: a JSON number or literal, which ends at the
// structure around it.
const redactBare = `[^"'` + "`" + `\\\s,{}\[\]][^"'` + "`" + `\\\s,{}\[\]]*`

// redactBareAfterOp is redactBare after a quoted label's operator, where it is not made of operator
// bytes alone: the rest of a `:=`, or the `>` of a hash's `=>` before a quoted value, which the
// quoted rules redact (`'password' => 'x'`).
const redactBareAfterOp = `[` + redactOpBytes + `]*[^"'` + "`" + `\\\s,{}\[\]` + redactOpBytes + `][^"'` + "`" + `\\\s,{}\[\]]*`

// redactFlagName is a command-line flag named for a secret: `--password`, `--token`, `-api-key`,
// `--client_secret`, `--private-key`. The prefix class carries `_` as well as `-`, matching
// redactLabel's `[A-Za-z0-9_.-]*?`: snake_case flags (`--client_secret`, `--api_key`,
// `--access_key`) are the default naming style for argparse/click-style CLIs and otherwise passed
// through unredacted. `secret[_-]?key` and `private[_-]?key` join the alternation for the same
// reason redactLabel already has them (`--private-key`, `--secret-key`): openssl, ssh-keygen
// wrappers and KMS/cloud CLIs commonly take a key material flag by that name.
// Orca's `--pairing-code` takes the same credential as its ORCA_PAIRING_CODE.
const redactFlagName = `--?[a-z0-9_-]*(?:password|passwd|passphrase|token|secret|api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|pairing[_-]?code)`

// redactFlag is a redactFlagName and its separator: `--password `, `--token=`, `-api-key `.
const redactFlag = `(?:^|\s)` + redactFlagName + `(?:=|\s+)`

// redactionRule is one redaction. ${1} and ${3}, when the pattern has them, are kept around the
// value.
type redactionRule struct {
	// expr is the pattern. It is compiled the first time text gets past the needles: a hook is a
	// process per event, and most events never need most rules, so compiling all of them up front
	// cost every hook run a few milliseconds before it had read its input.
	expr        string
	replacement string
	// keep, when set, leaves a match alone if its value (the group named value) passes.
	keep func(value string) bool
	// value is how the value is written, which says whether it can be a command substitution
	// that is kept (keeps).
	value valueKind
	// needles are literals the pattern cannot match without: when the text holds none of them,
	// the rule is skipped without running the pattern.
	needles *redactNeedles
	// wholeLine marks a rule scoped to a command line: its pattern opens with the command word and
	// the lazy run of the line (`\bcurl\b[^\n]*?`), so a match takes the first flag after the
	// command, and the rest of the line is searched for the flag again (restOfLine).
	wholeLine bool
	// start says where, around an occurrence of one of its needles, a match can begin, and offset
	// how many bytes before the needle a startNeedle match does. See redact_engine.go.
	start  redactStart
	offset int
	// shape marks a credential recognized by its own shape: a public type prefix, ${1}, and the
	// secret after it. Such a rule also redacts a secret written right after its match
	// (redact_adjacent.go).
	shape redactShapeKind
	// runsOn, when set, returns the replacement of a match whose replaced text runs on past the
	// match's end, and where that text ends; an end below 0 means the match is replaced as usual.
	// It is a plain function of the rule, not a closure, so building the rules allocates nothing
	// for it.
	runsOn func(rule *redactionRule, t string, match []int) (replacement string, end int)
}

// pattern is the rule's compiled pattern.
func (rule redactionRule) pattern() *regexp.Regexp {
	return compiledPattern(rule.expr)
}

// redactNeedles is a set of literals a pattern cannot match without. folded needles are lower
// case and found whatever the case of the text's ASCII letters, for a case-insensitive pattern.
// followedBy, when set, must also hold for the text right after the needle, and precededBy for the
// text before it; both read the text as it is, so they must not depend on the case of its letters.
// within, when set, is a broader set the text must also hold.
type redactNeedles struct {
	id         int // its index in redactEngine.setMasks and the gate's sets
	folded     bool
	needles    []string
	followedBy func(rest string) bool
	precededBy func(before string) bool
	within     *redactNeedles
}

var redactNeedleSets int

func newRedactNeedles(folded bool, needles ...string) *redactNeedles {
	if len(needles) == 0 {
		panic("asymptoteobserve: a redaction rule needs at least one needle")
	}
	if redactNeedleSets >= idSetCap {
		panic("asymptoteobserve: more redaction needle sets than an idSet holds; lengthen idSet")
	}
	set := &redactNeedles{id: redactNeedleSets, folded: folded, needles: needles}
	redactNeedleSets++
	return set
}

// rule is a case-sensitive rule that cannot match text holding none of needles. A match begins
// where its needle does.
func rule(expr, replacement string, keep func(string) bool, needles ...string) redactionRule {
	return redactionRule{expr: expr, replacement: replacement, keep: keep, needles: newRedactNeedles(false, needles...)}
}

// foldedRule is a case-insensitive rule that cannot match text whose lower-cased form holds none
// of needles, which must be lower case. A match begins where its needle does.
func foldedRule(expr, replacement string, keep func(string) bool, needles ...string) redactionRule {
	return redactionRule{expr: expr, replacement: replacement, keep: keep, needles: newRedactNeedles(true, needles...)}
}

// curlRule is a foldedRule scoped to a curl command line. A flag curl accepts more than once (two
// -b cookie strings, two -u credentials) is redacted at every occurrence on the line.
func curlRule(expr, replacement string) redactionRule {
	r := foldedRule(expr, replacement, nil, "curl")
	r.wholeLine = true
	return r
}

// Start at a command position, not at a word used as an argument. The leading quote can
// open a command stored in a JSON string. Simple sudo/env wrappers and executable paths
// are allowed here, but not a search through arbitrary arguments for a command name.
const redactCommandStart = `(?:^[ \t]*["']?|[;|&($]|:[ \t]*"|\\(?:r\\)?n)[ \t]*` +
	`(?:(?:sudo|env)[ \t]+)*(?:[A-Za-z_][A-Za-z0-9_]*=[^ \t\r\n;|&]+[ \t]+)*(?:[A-Za-z0-9_./~-]*/)?`

// redactCommandAfter is the gap after a command's name and the arguments before its flag.
const redactCommandAfter = redactCommandGap + `(?:` + redactCommandRun + `*?` + redactCommandGap + `)?`

// redactCommandFamilyFlags are the password flags of commands named by a family prefix: MySQL
// uses an attached -p value, and the OpenLDAP tools take -w attached or not (-W prompts).
const redactCommandFamilyFlags = `(?:mysql[a-z]*|mariadb(?:-[a-z]+)?)` + redactCommandAfter + `-p` +
	`|ldap(?:search|add|modify|delete|whoami|compare|modrdn|passwd|exop|vc)` + redactCommandAfter + `-w[ \t]*`

// sshpass reads only its own options. Redis and container-registry login read the separate
// value forms of their password flags.
const redactCommandPasswordFlags = `sshpass(?:` + redactCommandGap + `+(?:-[fdP]` + redactCommandGap + `*[^\s-]` + redactCommandArg + `*|-[^\sfdPp]` + redactCommandArg + `*))*` + redactCommandGap + `+-p[ \t]*` +
	`|redis-cli` + redactCommandAfter + `(?:-a|--pass)[ \t]+` +
	`|(?:docker|podman|nerdctl)` + redactCommandGap + `+login` + redactCommandAfter + `-p(?:[ \t]+|=)?` +
	`|(?:zip|unzip)` + redactCommandAfter + `-P[ \t]+` +
	`|sqlcmd` + redactCommandAfter + `-P[ \t]*`

// redactCommandPromptFlags prompt for the password when given alone, so a word that starts with a
// dash after one is the next option (`mongosh -p --authenticationDatabase admin`), or rar's `-p-`,
// which asks for none: it is not a password. rar's -hp also encrypts the archive's headers.
const redactCommandPromptFlags = `(?:7z[arz]?|7zz|rar|unrar)` + redactCommandAfter + `-h?p` +
	`|(?:mongosh|mongo)` + redactCommandAfter + `-p[ \t]+`

// redactSMBUserFlag is smbclient's user flag, whose value is user%password.
const redactSMBUserFlag = `smbclient` + redactCommandAfter + `(?:-U[ \t]*|--user(?:[ \t]+|=))`

// The ldappasswd flags are its old (-a) and new (-s) passwords, each a pass of its own
// (redactCommandPasswordPasses).
const (
	redactLDAPPasswdOldFlag = `ldappasswd` + redactCommandAfter + `-a[ \t]*`
	redactLDAPPasswdNewFlag = `ldappasswd` + redactCommandAfter + `-s[ \t]*`
)

// Follow raw shell line continuations, but don't run across a line break in JSON
// text. A paired escaped backslash is still a single token, not a line break.
const redactCommandGap = `(?:[ \t]|\\\r?\n)`
const redactCommandEscape = `\\[^nr\r\n"']`
const redactCommandArg = `(?:[^\s;|&"'\\]|` + redactCommandEscape + `)`
const redactCommandRun = `(?:[^\r\n;|&"'\\]|` + redactCommandEscape + `|"(?:[^"\\\r\n]|\\[^\r\n])*"|'[^'\r\n]*'|\\"|\\\r?\n)`

// redactCommandValue is an unquoted password, and redactCommandPromptValue one after a flag that
// prompts when alone (redactCommandPromptFlags).
const (
	redactCommandValue       = `(?:[^\s"'\\]|` + redactCommandEscape + `)+`
	redactCommandPromptValue = `(?:[^\s"'\\-]|` + redactCommandEscape + `)` + `(?:[^\s"'\\]|` + redactCommandEscape + `)*`
)

// The command password needles gate the command password rules, each set holding its pass's
// command names. A name must stand as a command word, not inside another word (`library`,
// `gzip`, `mongodb`), so ordinary prose does not reach the rules.
var (
	redactCommandFamilyNeedles   = commandNeedles(true, "mysql", "mariadb", "ldap")
	redactCommandPasswordNeedles = commandNeedles(false, "sshpass", "redis-cli", "docker", "podman", "nerdctl",
		"zip", "unzip", "7z", "7za", "7zr", "7zz", "rar", "unrar", "mongo", "mongosh", "sqlcmd", "smbclient")
	redactLDAPPasswdNeedles = commandNeedles(false, "ldappasswd")
)

// commandNeedles is a set of command names, each found only where redactCommandStart can put a
// command: at the start of the text or after a blank, a path's `/`, a quote, `;|&($` or an
// escaped line break, and followed by the gap before its arguments. A name of a family is a
// prefix, which the rest of a member's name (mysqldump, mariadb-dump, ldapsearch) may follow.
func commandNeedles(family bool, names ...string) *redactNeedles {
	set := newRedactNeedles(false, names...)
	set.precededBy = func(before string) bool {
		if before == "" {
			return true
		}
		switch before[len(before)-1] {
		case ' ', '\t', '\n', '\r', '/', '"', '\'', ';', '|', '&', '(', '$':
			return true
		case 'n':
			return strings.HasSuffix(before, `\n`)
		}
		return false
	}
	set.followedBy = func(rest string) bool {
		if family {
			rest = strings.TrimLeft(rest, "abcdefghijklmnopqrstuvwxyz-")
		}
		return strings.HasPrefix(rest, " ") || strings.HasPrefix(rest, "\t") ||
			strings.HasPrefix(rest, "\\\n") || strings.HasPrefix(rest, "\\\r\n")
	}
	return set
}

// redactCommandPasswordPasses are the flags the command password rules redact, a pass of rules
// each. A pass takes one flag of a command, the first it holds, so ldappasswd's -a and -s, which
// follow its -w, have passes of their own. The family commands have their own pass for their
// own needles.
var redactCommandPasswordPasses = []struct {
	flags, prompt, user string
	needles             *redactNeedles
}{
	{redactCommandFamilyFlags, "", "", redactCommandFamilyNeedles},
	{redactCommandPasswordFlags, redactCommandPromptFlags, redactSMBUserFlag, redactCommandPasswordNeedles},
	{redactLDAPPasswdOldFlag, "", "", redactLDAPPasswdNeedles},
	{redactLDAPPasswdNewFlag, "", "", redactLDAPPasswdNeedles},
}

// redactCommandCredentialFlagRules are the rules for the command password flags' values, a pass
// at a time: one unquoted, one unquoted after a flag that prompts when alone, and one for each way
// quotedValues opens a quoted one, each of the kind its quote makes it. smbclient's password
// follows the user and `%`, the user unquoted or in the value's quotes.
//
// It is written as struct literals for the reason lazyPattern gives.
func redactCommandCredentialFlagRules() []redactionRule {
	var rules []redactionRule
	for _, pass := range redactCommandPasswordPasses {
		flags := pass.flags
		if pass.user != "" {
			flags += `|` + pass.user + `[^\s%;|&"']*%`
		}
		rules = append(rules, redactionRule{
			expr:        `(?m)(` + redactCommandStart + `(?:` + flags + `))(?P<value>` + redactCommandValue + `)`,
			replacement: "${1}" + redactedValue, value: valueUnquoted, needles: pass.needles, start: startLine,
		})
		if pass.prompt != "" {
			rules = append(rules, redactionRule{
				expr:        `(?m)(` + redactCommandStart + `(?:` + pass.prompt + `))(?P<value>` + redactCommandPromptValue + `)`,
				replacement: "${1}" + redactedValue, value: valueUnquoted, needles: pass.needles, start: startLine,
			})
			flags += `|` + pass.prompt
		}
		for _, quoted := range quotedValues {
			opened := `(?:` + flags + `)` + quoted[0]
			if pass.user != "" {
				opened += `|` + pass.user + quoted[0] + untilPercent(quoted[1]) + `%`
			}
			rules = append(rules, redactionRule{
				expr:        `(?m)(` + redactCommandStart + `(?:` + opened + `))(?P<value>` + quoted[1] + `)`,
				replacement: "${1}" + redactedValue, value: quotedValueKind(quoted[0]), needles: pass.needles, start: startLine,
			})
		}
	}
	return rules
}

// untilPercent is a quotedValues body that stops before a `%`, and may be empty: the user of
// smbclient's quoted user%password.
func untilPercent(body string) string {
	if !strings.HasPrefix(body, "(?:[^") || !strings.HasSuffix(body, "+") {
		panic("asymptoteobserve: a quoted body opens with a negated class and repeats: " + body)
	}
	return "(?:[^%" + strings.TrimSuffix(strings.TrimPrefix(body, "(?:[^"), "+") + "*"
}

// shapeRule is a rule for a credential recognized by its own shape (redactionRule.shape).
func shapeRule(expr, replacement string, needles ...string) redactionRule {
	r := rule(expr, replacement, nil, needles...)
	r.shape = shapeToken
	return r
}

// lazyPattern compiles expr the first time it is called.
//
// The rules whose pattern names a credential (redactLabel, redactFlag) are written as struct
// literals rather than through rule or foldedRule: static analysis reads a call whose argument is
// a constant spelling out "password" as returning that password, and would then treat every string
// redaction returns, and every hash of one, as a credential.
func lazyPattern(expr string) func() *regexp.Regexp {
	return sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(expr) })
}

// redactLabelWords are the words every redactLabel match ends in, lower-cased: each marker in its
// alternation ends in one of them (api_key in "key", client_secret in "secret").
var redactLabelWords = []string{"key", "secret", "token", "password", "passwd", "passphrase", "pass", "pwd", "authorization", "credential", "credentials",
	"pairing", "pairing_code", "pairing-code", "pairingcode"}

// redactLabelNeedles gate the rules that take a label and redactSeparator. A word that is not
// followed by a separator (`input_tokens`, `keyboard`) cannot start a match. The rules share the
// one set, so the gate searches for it once per text rather than once per rule.
var redactLabelNeedles = func() *redactNeedles {
	set := newRedactNeedles(true, redactLabelWords...)
	set.followedBy = func(rest string) bool {
		_, ok := skipSeparator(rest)
		return ok
	}
	return set
}()

// redactQuotedLabelNeedles gate the rule whose label is closed by a quote before its separator.
var redactQuotedLabelNeedles = func() *redactNeedles {
	set := newRedactNeedles(true, redactLabelWords...)
	set.within = redactLabelNeedles
	set.followedBy = func(rest string) bool {
		rest = strings.TrimPrefix(rest, `\`)
		if rest == "" || !strings.ContainsRune(redactQuotes, rune(rest[0])) {
			return false
		}
		_, ok := skipSeparator(rest)
		return ok
	}
	return set
}()

// redactFlagWords are the words every redactFlag match ends in, lower-cased.
var redactFlagWords = []string{"password", "passwd", "passphrase", "token", "secret", "key", "pairing_code", "pairing-code", "pairingcode"}

// redactFlagNeedles gate the flag rules: a flag's name is followed by `=` or whitespace, and is the
// end of a word that starts with a dash at the start of the text or after whitespace.
var redactFlagNeedles = func() *redactNeedles {
	set := newRedactNeedles(true, redactFlagWords...)
	set.followedBy = func(rest string) bool {
		_, ok := skipFlagSeparator(rest)
		return ok
	}
	set.precededBy = startsFlag
	return set
}()

// redactListedFlagNeedles gate the rule for a flag and its value written as two quoted items of a
// list: the flag's name is opened by a quote and a dash, and closed by a quote, a comma and the
// quote opening the value.
var redactListedFlagNeedles = func() *redactNeedles {
	set := newRedactNeedles(true, redactFlagWords...)
	set.followedBy = func(rest string) bool {
		if rest == "" || (rest[0] != '"' && rest[0] != '\'') {
			return false
		}
		rest = strings.TrimLeft(rest[1:], regexpSpace)
		if !strings.HasPrefix(rest, ",") {
			return false
		}
		rest = strings.TrimLeft(rest[1:], regexpSpace)
		return rest != "" && (rest[0] == '"' || rest[0] == '\'')
	}
	set.precededBy = func(before string) bool {
		start, ok := flagStart(before)
		return ok && start > 0 && (before[start-1] == '"' || before[start-1] == '\'')
	}
	return set
}()

// startsFlag reports whether the text before a flag word ends in what redactFlag puts ahead of it:
// `(?:^|\s)--?[a-z0-9_-]*`.
func startsFlag(before string) bool {
	start, ok := flagStart(before)
	return ok && (start == 0 || strings.ContainsRune(regexpSpace, rune(before[start-1])))
}

// flagStart finds the dash that opens the flag the text before a flag word ends in: the start of
// the run of letters, digits, underscores and dashes at its end. A pattern's `--?[a-z0-9_-]*` can
// only begin where that maximal run does, because what it requires before the dash (whitespace, a
// quote) is not part of the run. The patterns are case-insensitive, so the run takes capitals too:
// the needle scan reads the text as it is, not lower-cased.
func flagStart(before string) (int, bool) {
	start := len(before)
	for start > 0 {
		c := before[start-1]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			break
		}
		start--
	}
	if redactWork != nil {
		redactWork(len(before) - start)
	}
	if start == len(before) || before[start] != '-' {
		return 0, false
	}
	return start, true
}

// redactQuotes are the quote characters redactSeparator and quotedValues know.
const redactQuotes = "\"'`"

// skipSeparator consumes what redactSeparator matches, a closing quote, whitespace, redactAssignOp
// and whitespace, from the start of rest. Taking all the whitespace is what the pattern does too:
// nothing that may follow it can start with whitespace.
func skipSeparator(rest string) (string, bool) {
	return skipLabelSeparator(rest, false)
}

// skipQuotedSeparator consumes what redactQuotedSeparator matches, which also takes `=>`.
func skipQuotedSeparator(rest string) (string, bool) {
	return skipLabelSeparator(rest, true)
}

func skipLabelSeparator(rest string, arrow bool) (string, bool) {
	if strings.HasPrefix(rest, `\`) {
		if len(rest) < 2 || !strings.ContainsRune(redactQuotes, rune(rest[1])) {
			return "", false
		}
		rest = rest[2:]
	} else if rest != "" && strings.ContainsRune(redactQuotes, rune(rest[0])) {
		rest = rest[1:]
	}
	rest = strings.TrimLeft(rest, regexpSpace)
	op := ""
	for _, candidate := range redactAssignOps {
		if strings.HasPrefix(rest, candidate) && (arrow || candidate != "=>") {
			op = candidate
			break
		}
	}
	if op == "" && rest != "" && (rest[0] == ':' || rest[0] == '=') {
		op = rest[:1]
	}
	if op == "" {
		return "", false
	}
	return strings.TrimLeft(rest[len(op):], regexpSpace), true
}

// skipFlagSeparator consumes the separator ending redactFlag, `(?:=|\s+)`, from the start of rest.
func skipFlagSeparator(rest string) (string, bool) {
	if strings.HasPrefix(rest, "=") {
		return rest[1:], true
	}
	if trimmed := strings.TrimLeft(rest, regexpSpace); len(trimmed) < len(rest) {
		return trimmed, true
	}
	return "", false
}

// regexpSpace is \s in Go's regexp syntax: ASCII whitespace, never Unicode.
const regexpSpace = " \t\n\f\r"

// redactAuthorizationLabel is an Authorization header's name and separator, as the header rules
// read it: `Authorization: `, `AUTHORIZATION=`, `"authorization": "`, `Proxy-Authorization: `.
const redactAuthorizationLabel = `authorization["']?\s*[:=]\s*["']?`

// redactListedAuthSchemes are the Authorization schemes the header rule names, and whose name it
// keeps: detection rules match on what kind of credential a line held. isAuthSchemeName reads the
// same list.
const redactListedAuthSchemes = `bearer|basic|token|digest`

// redactAuthParam is one auth-param of an Authorization header (RFC 9110 §11.2): a name, `=`, and
// a token or a quoted string.
const redactAuthParam = `[a-z0-9_.-]+[ \t]*=[ \t]*(?:"(?:[^"\\\n]|\\.)*"|\\"(?:[^"\\\n]|\\[^"\n])*\\"|` + redactUnquoted + `)`

// redactAuthCredentials is what follows an Authorization header's scheme: a comma-separated list
// of auth-params, the way Digest, Hawk and AWS Signature V4 send theirs, or a single token (RFC
// 9110's token68, or whatever a vendor sends, up to a stop). The list is taken whole, so no
// parameter is left behind a marker that took only its name.
const redactAuthCredentials = `(?:` + redactAuthParam + `(?:[ \t]*,[ \t]*` + redactAuthParam + `)*|` + redactUnquoted + `)`

// isAuthScheme reports whether a labeled value is an Authorization scheme, alone or with its
// credential already redacted, rather than a credential. `Authorization: Bearer x` is redacted to
// `Authorization: Bearer [REDACTED]` by the header rule, and the assignment rules must not then
// take the scheme for the value and erase what kind of credential the line held.
func isAuthScheme(value string) bool {
	fields := strings.Fields(value)
	if len(fields) == 0 || len(fields) > 2 || (len(fields) == 2 && fields[1] != redactedValue) {
		return false
	}
	return isAuthSchemeName(fields[0])
}

// isAuthSchemeName reports whether word is one of redactListedAuthSchemes.
func isAuthSchemeName(word string) bool {
	for rest := redactListedAuthSchemes; rest != ""; {
		var name string
		name, rest, _ = strings.Cut(rest, "|")
		if strings.EqualFold(word, name) {
			return true
		}
	}
	return false
}

// keepAuthorizationValue reports whether the rule for an Authorization value with any scheme should
// leave a match alone, for the rules after it to read as they did before it existed:
//   - The value opens with a scheme the header rule names. That rule has already replaced the
//     credential after it and kept the scheme.
//   - The second word is not a credential but the next item on the line: a flag named for a secret
//     (`--token`, `--password=`) or a secret label and its separator (`password:`, `PASSWORD=`,
//     `"api_key":`), whose own rule then redacts what it introduces; a short option (`-u`), whose
//     value a command's own rule reads, as curl's; or a `#` comment. Taken as the credential,
//     these would be replaced and the secret after them would stay. Any other word goes: a
//     credential can start with `-` (base64url), and a long flag that names no secret is safe to
//     replace.
//
// A command substitution in the credential's place is not judged here but as any unquoted value
// is (the rule's credential group, keeps).
//
// A list of auth-params, which holds a comma, is never kept: the rule takes it whole, values
// included, so no label in it has a value left to lose.
func keepAuthorizationValue(value string) bool {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return false
	}
	if isAuthSchemeName(fields[0]) {
		return true
	}
	if len(fields) < 2 || strings.Contains(value, ",") {
		return false
	}
	second := fields[1]
	if second[0] == '#' || len(second) == 2 && second[0] == '-' && second[1] != '-' {
		return true
	}
	if flag, _, _ := strings.Cut(second, "="); IsSecretFlag(flag) {
		return true
	}
	if i := strings.IndexAny(second, ":="); i > 0 {
		return labelEndsAt(second[:i+1])
	}
	return false
}

// authorizationCredentialCopy returns where the credential after scheme starts and ends: the first
// word of an Authorization header's value, which ends at t[end], for its bare copies elsewhere in
// the text to be removed as an assigned value's are; or -1, -1. The capture of assigned values
// reads a label's value only up to the blank after the scheme, so without this a copy of the
// credential (`… ; echo <key>`) stayed. A match the header rules would not make is not taken: a
// first word that is no scheme-shaped word, such as a marker an earlier pass left, or a match the
// any-scheme rule keeps. Nor is a list of auth-params, whose labeled values the capture already
// takes, nor a word of letters alone, which is more likely the next word of prose than a
// credential.
func authorizationCredentialCopy(t, scheme string, end int) (int, int) {
	if !isAuthSchemeWord(scheme) {
		return -1, -1
	}
	from := end
	for from < len(t) && (t[from] == ' ' || t[from] == '\t') {
		from++
	}
	if from == end {
		return -1, -1
	}
	to := redactUnquotedEnd(t, from, redactValueStops)
	credential := t[from:to]
	if strings.Contains(strings.TrimRight(credential, "="), "=") || onlyASCIILetters(credential) {
		return -1, -1
	}
	if !isAuthSchemeName(scheme) && keepAuthorizationValue(scheme+" "+credential) {
		return -1, -1
	}
	return from, to
}

// isAuthSchemeWord reports whether word has the shape the any-scheme rule reads as a scheme,
// `[a-z][a-z0-9_.-]*` in any case.
func isAuthSchemeWord(word string) bool {
	for i := range len(word) {
		c := asciiLower(word[i])
		if (c < 'a' || c > 'z') && (i == 0 || (c < '0' || c > '9') && c != '_' && c != '.' && c != '-') {
			return false
		}
	}
	return word != ""
}

func onlyASCIILetters(s string) bool {
	for i := range len(s) {
		if c := asciiLower(s[i]); c < 'a' || c > 'z' {
			return false
		}
	}
	return true
}

// isRedactedJWTPrefix keeps the `eyJ` the header rule left in `Bearer eyJ[REDACTED]`, which the
// bearer rule would otherwise take for a token of its own.
func isRedactedJWTPrefix(value string) bool {
	return value == "eyJ"
}

// isRedactedValue keeps a value an earlier pass already replaced, so redaction stays idempotent.
func isRedactedValue(value string) bool {
	return value == redactedValue
}

// isLiteralOrAuthScheme is isAuthScheme, plus the JSON literals that carry no secret.
func isLiteralOrAuthScheme(value string) bool {
	switch value {
	case "null", "true", "false":
		return true
	}
	return isAuthScheme(value)
}

// isSubstitutionOpening reports whether a word is where a command substitution opens with the
// name of the command it runs, or with the file it reads: `$(cat`, `$(gh`,
// `$(/usr/bin/security`, `$(pwgen)`, `$(<~/.netrc)`. The secret is what the command prints when
// the line runs, and is not in the text. Replacing the opening took the command's name and
// nothing else: `TOKEN=$(cat ~/.aws/credentials)` was logged as
// `TOKEN=[REDACTED] ~/.aws/credentials)`, which hid no secret, no longer parsed as a command
// line, and no longer said which command read the file. isWholeSubstitution reads a
// substitution's opening with it. Only a plain name or path is kept: with any other character in
// it (`$((`, `$(a;b`, `$(a=b`) the value is replaced as before.
func isSubstitutionOpening(value string) bool {
	word, ok := strings.CutPrefix(value, "$(")
	if !ok {
		return false
	}
	word = strings.TrimRight(strings.TrimPrefix(word, "<"), ")")
	for i := 0; i < len(word); i++ {
		c := word[i]
		if !(c|0x20 >= 'a' && c|0x20 <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("_./~+-", c) >= 0) {
			return false
		}
	}
	return word != ""
}

// isWholeSubstitution reports whether an unquoted value, read to the parenthesis that closes its
// substitution, is one command substitution and nothing else, opening as isSubstitutionOpening
// says: `$(gh auth token)`, `$(cat ~/.config/gh/token)`. The parenthesis `$(` opens must be the
// one that ends the value, so text beside the substitution (`$(a)hunter2$(b)`) is not; a
// parenthesis inside single quotes is not counted.
func isWholeSubstitution(value string) bool {
	if !strings.HasPrefix(value, "$(") || !strings.HasSuffix(value, ")") {
		return false
	}
	opening := value
	if i := strings.IndexAny(value, regexpSpace); i >= 0 {
		opening = value[:i]
	}
	if !isSubstitutionOpening(opening) {
		return false
	}
	depth, quoted := 0, false
	for i := 0; i < len(value); i++ {
		switch c := value[i]; {
		case c == '\\':
			i++
		case c == '\'':
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth == 0 && i != len(value)-1 {
				return false
			}
		}
	}
	return depth == 0 && !quoted
}

// valueKind is how a rule's value is written, which says whether it can be a command substitution
// the shell runs. Where it is, the text holds the command and not the secret, and the value is
// kept (valueKind.substitution): each rule that reads a value states its kind where it is built, so
// a new one cannot leave the command out by omission. Literal text that goes on with the value
// after the substitution is part of the secret, however it is quoted, and the value is then
// replaced up to where that text ends (valueTail, reopenedTail).
type valueKind uint8

const (
	// valueOther is a value no substitution is kept in: one in escaped single quotes or
	// backticks, a token of a fixed shape, or a rule that reads no value a command could stand in.
	valueOther valueKind = iota
	// valueUnquoted is a value that ends at a blank or another stop of its rule. One that opens a
	// command substitution is read to the parenthesis that closes it, past the blanks inside, and
	// kept where that is one substitution with a plain command name and the value ends there; with
	// text after it, the replaced text runs on over that text (unquotedSubstitution).
	valueUnquoted
	// valueDoubleQuoted is a value that runs to its closing quote, escaped or not, or to the end of
	// its line: never kept, a substitution or not, as on main, since what its words hold cannot be
	// told from its text. Where it is one substitution and literal text goes on with its shell
	// word after the closing quote (`TOKEN="$(cat f)"hunter2`), the replaced text runs on over it.
	valueDoubleQuoted
	// valueSingleQuoted is a value after a single quote, up to the next one. In single quotes a
	// substitution is text the shell does not run, and the value is replaced. The quote may close
	// the quoted text the label stands in (closesSingleQuote), as in
	// `curl -d '{"token":'$(cat f)'}'`, where the shell runs the substitution: it is replaced too,
	// as on main, and where the reopened quoted text after it goes on with the value
	// (`'hunter2"}'`), the replaced text runs on over that literal text (reopenedTail).
	valueSingleQuoted
)

// valueRun is how far the replaced text of a value runs past a command substitution that literal
// text follows (valueKind.substitution). from is where the text after the substitution starts:
// the replacement keeps the quotes between there and to (quotesOf), so the quoting of the rest of
// the line reads as it did. word is where the literal text ends, the end of a copy of the value
// as the line writes it (`$(cat x)hunter2` of `$(cat x)hunter2;`), or -1 where no literal text
// follows. to is where the replaced text ends, or -1 where the value is replaced as its rule reads
// it.
type valueRun struct{ from, word, to int }

var noValueRun = valueRun{-1, -1, -1}

// substitution reads the value in group g of match, a match of re in t, written as kind says:
// whether it is a command substitution that stays, which only an unquoted one can, and how far its
// replaced text runs where it is not (valueRun).
func (kind valueKind) substitution(t string, re *regexp.Regexp, match []int, g int) (bool, valueRun) {
	start, end := match[2*g], match[2*g+1]
	switch kind {
	case valueUnquoted:
		return unquotedSubstitution(t, re, match, g)
	case valueDoubleQuoted:
		if !isWholeSubstitution(t[start:end]) || end < len(t) && (t[end] == '\'' || t[end] == '`') {
			return false, noValueRun
		}
		return false, quotedRun(match, end, valueTail(t, end))
	case valueSingleQuoted:
		if start == 0 || end == len(t) || t[end] != '\'' || !isWholeSubstitution(t[start:end]) || !closesSingleQuote(t, start-1) {
			return false, noValueRun
		}
		return false, quotedRun(match, end, reopenedTail(t, end))
	}
	return false, noValueRun
}

// quotedRun is how far the replaced text of a quoted value that is one whole substitution runs,
// where the value ends at t[end] and the literal text after it ends at word (-1 where none
// follows): as the rule reads the value where no text follows, and otherwise on to word where the
// value ends its match.
func quotedRun(match []int, end, word int) valueRun {
	switch {
	case word < 0:
		return noValueRun
	case end != match[1]:
		return valueRun{end, word, -1}
	}
	return valueRun{end, word, word}
}

// lineQuote returns the quote whose quoted text t[i] stands in, as the line is read from its start
// as the shell reads quotes: a single quote opens text that is all literal up to the next one, a
// double quote text where a backslash escapes, and a backslash outside single quotes escapes the
// byte after it; 0 outside quotes. escaped reports whether t[i] stands in text an escaped double
// quote (`\"`) opened, the quotes of a command held in a JSON-encoded string. A line that starts
// more than redactSubstitutionSpan bytes back is not read, so the cost stays linear in the text,
// and ok is false.
func lineQuote(t string, i int) (quote byte, escaped, ok bool) {
	lo := max(0, i-redactSubstitutionSpan)
	redactWorked(i - lo)
	nl := strings.LastIndexByte(t[lo:i], '\n')
	if nl < 0 && lo > 0 {
		return 0, false, false
	}
	for j := lo + nl + 1; j < i; j++ {
		switch c := t[j]; {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '\\':
			if j++; j < i && t[j] == '"' {
				escaped = !escaped
			}
		case c == '"':
			quote ^= '"'
		case c == '\'' && quote == 0:
			quote = '\''
		}
	}
	return quote, escaped, true
}

// closesSingleQuote reports whether the single quote at t[i] closes single-quoted text of its line
// rather than opening it (lineQuote). Where the line is not read, it is taken to close, so that
// the reopened text after the substitution is replaced with it: a redaction that cannot tell
// errs towards replacing more.
func closesSingleQuote(t string, i int) bool {
	quote, _, ok := lineQuote(t, i)
	return quote == '\'' || !ok
}

// redactTailStops end the literal text after a substitution (valueTail): what ends its shell word
// apart from the quotes, which valueTail reads, and the `,`, `}` and `]` that end a value in JSON
// (`{"token": "$(cat f)"}`).
const redactTailStops = regexpSpace + "`;&|<>()" + ",}]"

// valueTail returns where the literal text that goes on with a value's shell word at t[i], right
// after a command substitution or the quote that closes it, ends: after its last byte that is not
// a quote; or -1 where no literal text does. The word goes on over bytes up to one of
// redactTailStops. A quote that closes the quoted text the value stands in (lineQuote) is not
// literal text, and the word goes on after it (`-H "Authorization: Bearer $(cat x)"hunter2`); one
// that opens more quoted text takes that text into the word up to its closing quote
// (`TOKEN=$(cat f)'hunter2'`), and a quote of the other kind inside the quoted text is one of its
// bytes. An escaped double quote is read the same way, as the quote of a command held in a
// JSON-encoded string (`\"$(cat f)\"hunter2`), whose unescaped quote ends the text. Where the line
// is too long to read its quotes, every quote is taken to open quoted text, which the word takes
// in: a redaction that cannot tell errs towards replacing more. It reads at most
// redactSubstitutionSpan bytes, so the cost stays linear in the text.
func valueTail(t string, i int) int {
	from, stop := i, min(len(t), i+redactSubstitutionSpan)
	var outer, inner byte
	known, escapedOuter, escapedInner, word := false, false, false, -1
read:
	for ; i < stop && t[i] != '\n'; i++ {
		escapedQuote := t[i] == '\\' && i+1 < stop && t[i+1] == '"'
		switch c := t[i]; {
		case inner != 0:
			if c == inner {
				inner = 0
				continue
			}
			if c == '\\' && inner == '"' && i+1 < stop && t[i+1] != '\n' {
				i++
			}
			word = i + 1
		case escapedInner:
			if escapedQuote {
				escapedInner = false
				i++
				continue
			}
			if c == '"' {
				break read
			}
			if c == '\\' && i+1 < stop && t[i+1] != '\n' {
				i++
			}
			word = i + 1
		case c == '\'' || c == '"' || escapedQuote:
			if !known {
				quote, escaped, ok := lineQuote(t, i)
				if !ok {
					quote, escaped = 0, false
				}
				outer, escapedOuter, known = quote, escaped, true
			}
			switch {
			case escapedQuote:
				i++
				escapedInner = !escapedOuter
				escapedOuter = false
			case c == outer:
				outer = 0
			case outer == 0:
				inner = c
			}
		case c == '\\':
			if i+1 == stop || strings.IndexByte(redactQuotes+"\n", t[i+1]) >= 0 {
				break read
			}
			i++
			word = i + 1
		case strings.IndexByte(redactTailStops, c) >= 0:
			break read
		default:
			word = i + 1
		}
	}
	redactWorked(i - from)
	return word
}

// redactReopenedStops end the literal text in the single-quoted text a substitution's closing
// quote reopens (reopenedTail): the quote that closes it, the end of its line, and the `"`, `,`,
// `}` and `]` that end a value in JSON. Blanks and the shell's stops are literal bytes in single
// quotes, and part of the text.
const redactReopenedStops = "'\"\n,}]"

// reopenedTail returns where the literal text ends that goes on with a value in the single-quoted
// text the quote at t[i] reopens after a substitution: `hunter2` of `'{"token":'$(cat f)'hunter2"}'`,
// and `p&ss w0rd` of `'{"password":'$(cat f)'p&ss w0rd"}'`. Blanks before it are part of it; the
// text stops at one of redactReopenedStops, or at a backslash that escapes a quote. It returns -1
// where the reopened text goes on with no literal text first (`'}'`, `' ,'`). It reads at most
// redactSubstitutionSpan bytes.
func reopenedTail(t string, i int) int {
	stop := min(len(t), i+redactSubstitutionSpan)
	j := i + 1
	for j < stop && (t[j] == ' ' || t[j] == '\t') {
		j++
	}
	k := j
	for k < stop && strings.IndexByte(redactReopenedStops, t[k]) < 0 {
		if t[k] == '\\' && (k+1 == len(t) || strings.IndexByte(redactQuotes, t[k+1]) >= 0) {
			break
		}
		k++
	}
	redactWorked(k - i)
	if k == j {
		return -1
	}
	return k
}

// quotesOf returns the quotes s holds, in order, each with the backslashes that escape it: the
// replacement of a value whose replaced text runs on over quoted text keeps them (valueRun), so
// the quoting of the rest of the line, and of a JSON-encoded string it is in, reads as it did.
func quotesOf(s string) string {
	var quotes []byte
	for i := range len(s) {
		if strings.IndexByte(redactQuotes, s[i]) >= 0 {
			j := i
			for j > 0 && s[j-1] == '\\' {
				j--
			}
			quotes = append(quotes, s[j:i+1]...)
		}
	}
	return string(quotes)
}

// unquotedSubstitution reads the unquoted value in group g of match, a match of re in t, where it
// opens a command substitution: whether the value is kept, and, where it is not, how far its
// replaced text runs (valueRun). The value stops at the first blank, which may be inside the
// substitution, so the substitution is read to the parenthesis that closes it (substitutionEnd):
//   - One substitution that no literal text follows (valueTail) is kept when it opens with a
//     plain command name (isWholeSubstitution) and the value ends there: where its shell word
//     does (endsShellWord), or where the rule reads no more of a value (valueReadEnd: `,` after
//     a label's, `}` after a bare JSON value, `@` after a URL's password). Text the rule does not
//     read is not the value's, unless a quote opens it, which the rule never reads past.
//     `TOKEN=$(cat $(ls ~/.tok*)); ./run` stays as written; one with no plain command name
//     (`$((`, `$(A=b cmd)`) is replaced as before, the value alone. An unquoted value always ended
//     at the first blank, so only `$(cat` was replaced and the words after it were logged:
//     keeping them adds the command's name and no secret.
//   - With literal text after it, the replaced text runs on over the rest of the substitution and
//     that text, quoted or not: `TOKEN=$(cat x)hunter2` was logged as `TOKEN=[REDACTED] x)hunter2`,
//     and is now `TOKEN=[REDACTED]`; `TOKEN=$(cat x)'hunter2'` is `TOKEN=[REDACTED]”`. Unquoted
//     text runs on as far as the rule reads a value after it (`;` of `$(cat x)hunter2;`), so what
//     is replaced is what the rule replaces on the next pass and redaction stays idempotent; the
//     rule's value stops at a quote the replacement keeps. A match that goes on past its value (a
//     URL's `@`) does not run on.
//   - One that does not close on its line within redactSubstitutionSpan bytes is kept when it
//     opens with a plain command name (isSubstitutionOpening), as it was before.
func unquotedSubstitution(t string, re *regexp.Regexp, match []int, g int) (bool, valueRun) {
	start, end := match[2*g], match[2*g+1]
	if !strings.HasPrefix(t[start:end], "$(") {
		return false, noValueRun
	}
	after := substitutionEnd(t, start)
	if after < 0 {
		return isSubstitutionOpening(t[start:end]), noValueRun
	}
	read := valueReadEnd(t, re, g, after)
	run := valueRun{from: after, word: -1, to: -1}
	if read > after || after < len(t) && strings.IndexByte(`'"\`, t[after]) >= 0 {
		run.word = valueTail(t, after)
	}
	to := read
	switch {
	case run.word < 0:
		if endsShellWord(t, after) || read == after || closesParameterExpansion(t, start, after) {
			return isWholeSubstitution(t[start:after]), noValueRun
		}
	case strings.ContainsAny(t[after:run.word], redactQuotes):
		to = run.word
	default:
		to = max(run.word, read)
	}
	if to > end && end == match[1] {
		run.to = to
	}
	return false, run
}

// redactSubstitutionSpan is the most bytes substitutionEnd reads, so the cost stays linear in the
// text however many substitutions open on one line. One longer than that is judged by its opening,
// as one that does not close is.
const redactSubstitutionSpan = 1024

// substitutionEnd returns the end of the command substitution that opens at t[start] with `$(`:
// the byte after the parenthesis that closes it, or -1 where none does on its line within
// redactSubstitutionSpan bytes. Parentheses are counted as isWholeSubstitution counts them: not
// inside single quotes, and not escaped, so `$(cat $(ls ~/.tok*))` ends at its last byte.
func substitutionEnd(t string, start int) int {
	stop := min(len(t), start+redactSubstitutionSpan)
	depth, quoted := 0, false
	i := start + 1
	for ; i < stop && t[i] != '\n'; i++ {
		switch c := t[i]; {
		case c == '\\':
			i++
		case c == '\'':
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth == 0 {
				redactWorked(i + 1 - start)
				return i + 1
			}
		}
	}
	redactWorked(i - start)
	return -1
}

// redactShellWordStops end the shell word a substitution is part of: a blank, a quote, which
// closes the quoted text the word sits in or opens more of it, and the operators that end a word.
const redactShellWordStops = regexpSpace + redactQuotes + ";&|<>()"

// endsShellWord reports whether the shell word a substitution is part of ends at t[i]: at the end
// of the text, at one of redactShellWordStops, or at a backslash escaping a quote, which closes a
// value inside a JSON-encoded string. Anything else is text beside the substitution, part of the
// same value: `$(cat x)hunter2`.
func endsShellWord(t string, i int) bool {
	if i == len(t) {
		return true
	}
	if t[i] == '\\' {
		return i+1 < len(t) && strings.IndexByte(redactQuotes, t[i+1]) >= 0
	}
	return strings.IndexByte(redactShellWordStops, t[i]) >= 0
}

// closesParameterExpansion reports whether the value at t[start] is the word of a shell parameter
// expansion that assigns a default, `${NAME:=word}` or `${NAME=word}`, and t[after] is the `}`
// closing it. There the brace ends the word as a blank would after `NAME=word`, so
// `${GH_TOKEN:=$(gh auth token)}` keeps its one substitution as `GH_TOKEN=$(gh auth token)` does,
// and the log still says which command handed the credential over.
func closesParameterExpansion(t string, start, after int) bool {
	if after >= len(t) || t[after] != '}' || start == 0 || t[start-1] != '=' {
		return false
	}
	i := start - 1
	if i > 0 && t[i-1] == ':' {
		i--
	}
	j := i
	for j > 0 && (t[j-1] == '_' || 'A' <= t[j-1] && t[j-1] <= 'Z' || 'a' <= t[j-1] && t[j-1] <= 'z' || '0' <= t[j-1] && t[j-1] <= '9') {
		j--
	}
	return j < i && j >= 2 && t[j-2:j] == "${"
}

// valueReadEnd returns where the value that group g of re reads from t[i] ends: the rule's own
// reading of a value, from the place after a substitution, so what a replaced substitution runs on
// over is what the rule replaces on the next pass, and redaction stays idempotent.
func valueReadEnd(t string, re *regexp.Regexp, g, i int) int {
	m := valuePattern(re.String(), g).FindStringIndex(t[i:])
	if m == nil {
		return i
	}
	redactWorked(m[1])
	return i + m[1]
}

// valuePatterns holds, by expression and group, the patterns valuePattern built.
var valuePatterns sync.Map

type valuePatternKey struct {
	expr  string
	group int
}

// valuePattern is group g of expr alone, anchored where it is run.
func valuePattern(expr string, g int) *regexp.Regexp {
	key := valuePatternKey{expr, g}
	if re, ok := valuePatterns.Load(key); ok {
		return re.(*regexp.Regexp)
	}
	parsed, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		panic(err)
	}
	group := captureGroup(parsed, g)
	if group == nil {
		panic("asymptoteobserve: no group " + strconv.Itoa(g) + " in " + expr)
	}
	re, _ := valuePatterns.LoadOrStore(key, regexp.MustCompile(`^(?:`+group.String()+`)`))
	return re.(*regexp.Regexp)
}

// captureGroup returns what capture group g of re holds, or nil.
func captureGroup(re *syntax.Regexp, g int) *syntax.Regexp {
	if re.Op == syntax.OpCapture && re.Cap == g {
		return re.Sub[0]
	}
	for _, sub := range re.Sub {
		if found := captureGroup(sub, g); found != nil {
			return found
		}
	}
	return nil
}

// keeps reports whether a match of the rule stays: its value, the group named value, is a
// command substitution its kind keeps (in the group substitutionGroup names), or passes the
// rule's own keep. A match whose value took no part is not kept.
func (rule *redactionRule) keeps(t string, re *regexp.Regexp, match []int) bool {
	if rule.value == valueOther && rule.keep == nil {
		return false
	}
	g := valueGroup(re, match)
	if match[2*g] < 0 {
		return false
	}
	if keep, _ := rule.value.substitution(t, re, match, substitutionGroup(re, match, g)); keep {
		return true
	}
	return rule.keep != nil && rule.keep(t[match[2*g]:match[2*g+1]])
}

// substitutionGroup returns the group of match a command substitution is judged in: the group
// named credential where the pattern has one and it took part, the part of a longer value where a
// credential stands (an Authorization header's value is a scheme and a credential, and a
// substitution stands in the credential's place, not the scheme's); otherwise g, the value.
func substitutionGroup(re *regexp.Regexp, match []int, g int) int {
	if i := re.SubexpIndex("credential"); i > 0 && match[2*i] >= 0 {
		return i
	}
	return g
}

var redactionRules = concatRules([]redactionRule{
	// A private key block. The header must be followed by key material, so source code, a diff or
	// grep output that only names the header keeps the text after it. Without an END line (the
	// block was cut) the rest of the text goes. Each line of the block may carry a prefix
	// (redactKeyLinePrefix): a diff deleting a key file, `cat -n` or `grep -n` output and a quoted
	// key are blocks too.
	rule(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----(?:\s|\\[rnt]|(?:Proc-Type|DEK-Info|Comment|Version):[^\n\\]*|`+redactKeyLinePrefix+`)*`+
		`[A-Za-z0-9+/=]{16,}[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----|$)`, redactedValue, nil, "-----BEGIN "),
	// An Authorization header's credential after its scheme: Bearer, Basic, Token, Digest. A JWT
	// keeps its public `eyJ` prefix, as the shape rules below keep theirs, so `Bearer eyJ[REDACTED]`
	// still says a token was there where `Bearer [REDACTED]` may only have been the word "token" or
	// a `$VARIABLE`. Digest's parameters go together (redactAuthCredentials).
	foldedRule(`(?i)(`+redactAuthorizationLabel+`(?:`+redactListedAuthSchemes+`)[ \t]+(?-i:eyJ)?)(`+redactAuthCredentials+`)()`, "${1}"+redactedValue, nil, "authorization").withValue(valueUnquoted),
	foldedRule(`(?i)(\bbearer[ \t]+(?-i:eyJ)?)(?P<value>[a-z0-9._~+/=-]+)`, "${1}"+redactedValue, isRedactedJWTPrefix, "bearer"),
	// An Authorization header with any other scheme: `ApiKey` (Elasticsearch), `SSWS` (Okta), `Bot`
	// (Discord), `Splunk`, `Negotiate`, Hawk and AWS Signature V4's parameter lists, and whatever a
	// vendor names its own. The label rules below read the scheme word as the value and stop at the
	// blank after it, which replaced the scheme and left the credential in the text. The scheme and
	// the credential go together here, as they already do when the value is quoted whole
	// (`"Authorization": "ApiKey x"`). The first word is not kept the way a listed scheme is: a
	// credential sent with no scheme is also one word, and kept as if it were a scheme it would stay
	// whenever something follows it on the line. A second word that is a secret flag or a secret
	// label is left to the rules for those (keepAuthorizationValue). A command substitution in the
	// credential's place is judged as an unquoted value is: kept, the first word then going to the
	// label rule as it did before this rule existed, since it may be a credential sent with no
	// scheme; with text beside it, the replaced text runs on over that text too
	// (`Authorization: ApiKey $(cat x)hunter2` is logged as `Authorization: [REDACTED]`).
	foldedRule(`(?i)(`+redactAuthorizationLabel+`)(?P<value>[a-z][a-z0-9_.-]*[ \t]+(?P<credential>`+redactAuthCredentials+`))`, "${1}"+redactedValue, keepAuthorizationValue, "authorization").withValue(valueUnquoted),
	// A labeled assignment in prose, shell, env files, YAML, TOML or JSON: `token=x`,
	// `export GITHUB_TOKEN="x"`, `{"api_key": "x"}`. The closing quote of a quoted label is allowed
	// between the label and the separator. A quoted value runs to its closing quote; the unquoted
	// rule never starts at a quote, so it leaves a value the quoted rule already replaced alone.
}, quotedRules(quotedAssignment, isAuthScheme), []redactionRule{
	// A quoted label with a bare value is JSON (or a YAML or Python mapping) holding a number, a
	// literal or a structure. The replacement is quoted the way the label is, so the text still
	// parses where something decodes it again (string-encoded tool arguments do); null, true, false
	// and nested objects or arrays are left for their own fields' rules.
	{
		expr:        `(?i)(\b` + redactLabel + `(?P<q>` + redactOpenQuote + `)\s*` + redactAssignOp + `\s*)(?P<value>` + redactBareAfterOp + `)`,
		replacement: "${1}${q}" + redactedValue + "${q}", keep: isLiteralOrAuthScheme, value: valueUnquoted, needles: redactQuotedLabelNeedles,
		start: startLabel, runsOn: awsPairRunsOn,
	},
	// An unquoted value. A label opened by `?` or `&` is a URL query parameter, whose value ends
	// at the `&` of the next one or the `#` of the fragment: `?api_key=x&user=alice` keeps
	// `&user=alice`. The two are alternatives of one rule so that the parameter, which starts a
	// byte earlier, is the match: a rule for the label alone, run after it, would read the
	// redacted parameter as a value running on over `&user=alice`.
	{
		expr: `(?i)(?:([?&]` + redactLabel + `=)(?P<value>` + redactParamValue + `)|` +
			`(\b` + redactLabel + `\s*` + redactAssignOp + `\s*)(?P<value>` + redactUnquotedAfterOp + `))`,
		replacement: "${1}${3}" + redactedValue, keep: isAuthScheme, value: valueUnquoted, needles: redactLabelNeedles, start: startParam,
		runsOn: awsPairRunsOn,
	},
	// A command-line flag: `--password x`, `--token=x`, `--api-key x`, and quoted, the way agents
	// usually write arguments: `--password "x y"`, `--token='x'`. An unquoted value does not start
	// with `=` or `:`, which is an assignment's separator after a word that only looks like a flag:
	// a diff's removed line `-SECRET_KEY = 'x'`.
}, quotedRules(quotedFlag, nil), []redactionRule{
	{expr: `(?i)(` + redactFlag + `)([^\s"'=:-][^\s"']*)`, replacement: "${1}" + redactedValue, value: valueUnquoted, needles: redactFlagNeedles, start: startFlag, runsOn: awsPairRunsOn},
	// A flag and its value as two quoted items of an argument list, the way an MCP server's args
	// are written in JSON, TOML and YAML: `"args": ["--api-key", "x"]`.
	{
		expr:        `(?i)(["']` + redactFlagName + `["']\s*,\s*["'])(?P<value>(?:[^"'\n\\]|\\[^\n])+)`,
		replacement: "${1}" + redactedValue, keep: isRedactedValue, value: valueDoubleQuoted, needles: redactListedFlagNeedles,
		start: startListedFlag, runsOn: awsPairRunsOn,
	},
	// curl's basic-auth credentials: `-u user:pass`, `-uuser:pass`, `--user user:pass` and
	// `--proxy-user user:pass`. The user name and the colon stay, and so does a password that is a
	// command substitution (`-u "ci:$(gh auth token)"`), which the rule reads up to its first blank,
	// as an unquoted value. A bare `-u user` (curl prompts for the password) has nothing to redact,
	// and the rule is limited to curl lines so `docker run -u 1000:1000` is left alone.
	curlRule(`(?i)(\bcurl\b[^\n]*?\s(?:-[a-z]*u\s*|(?:--user|--proxy-user)(?:=|\s+))["']?[^:\s"']*:)([^\s"']+)`, "${1}"+redactedValue).withValue(valueUnquoted),
	// curl's cookie flag with a cookie string: `-b 'sid=x; csrf=y'`, `--cookie sid=x`. Only a value
	// holding `=` is cookies; anything else names a cookie file, which stays. The quotes stay.
	curlRule(`(?i)(\bcurl\b[^\n]*?\s(?:-[a-z]*b\s*|--cookie(?:=|\s+)))(?:(')[^'\n]*=[^'\n]*(')|(")[^"\n]*=[^"\n]*(")|[^\s"'=]+=[^\s"']*)`, "${1}${2}${4}"+redactedValue+"${3}${5}"),
	// A Cookie or Set-Cookie header: the whole value is a session credential, as the field-name rule
	// in SanitizeMap already treats a structured `cookie` field, unless it is one command
	// substitution (`-H "Cookie: $(cat ~/.cookie)"`). Only where a header or key can start (a line,
	// a quote, curl's -H), so prose that says "cookie:" keeps its sentence.
	foldedRule(`(?im)((?:^\s*|["']\s*|(?:-H|--header)(?:=|\s+)["']?)(?:set-)?cookie["']?\s*:\s*["']?)([^\n"'\\]+)`, "${1}"+redactedValue, isRedactedValue, "cookie").from(startLine).withValue(valueDoubleQuoted),
}, redactCommandCredentialFlagRules(), []redactionRule{
	// The key or shared access signature of an Azure Storage, Service Bus or Event Hubs connection
	// string: `DefaultEndpointsProtocol=https;AccountName=x;AccountKey=…;EndpointSuffix=…`. The
	// value runs to the `;` of the next setting. `AccountName` and `SharedAccessKeyName` stay.
	{
		expr:        `(?i)(\b[A-Za-z0-9_.-]*?(?:AccountKey|SharedAccessKey)=)(?P<value>[^;\s"'\\]+)`,
		replacement: "${1}" + redactedValue, value: valueUnquoted, needles: newRedactNeedles(true, "accountkey=", "sharedaccesskey="),
		start: startLabel,
	},
	// A SAS value may start with the scheme followed by a blank. Keep the whole query
	// together, stopping at the next setting or the surrounding string's boundary.
	{
		expr:        `(?i)(\b[A-Za-z0-9_.-]*?SharedAccessSignature=)(?P<value>(?:SharedAccessSignature[ \t]+)?(?:[^;\s"'\\]|\\u0026)+)`,
		replacement: "${1}" + redactedValue, value: valueUnquoted,
		needles: newRedactNeedles(true, "sharedaccesssignature="), start: startLabel,
	},
	// Azure API Management / Azure AI subscription-key header or assignment.
	{
		expr:        `(?i)(\bOcp-Apim-Subscription-Key(?:\\?["'])?\s*[:=]\s*(?:\\?["'])?)(?P<value>[^\s"'\\,;]+)`,
		replacement: "${1}" + redactedValue, value: valueUnquoted,
		needles: newRedactNeedles(true, "ocp-apim-subscription-key"), start: startLabel,
	},
	// CLI config-set commands that accept secret values as a separate positional argument
	// (aws configure set, npm config set, yarn config set).
	{
		expr: `(?im)(` + redactCommandStart +
			`(?:aws[ \t]+configure[ \t]+set(?:[ \t]+--profile[ \t]+[^\s;|&"']+)?[ \t]+(?:aws_secret_access_key|aws_session_token)` +
			`|npm[ \t]+config[ \t]+set[ \t]+[^\s;|&"']*:_(?:authToken|auth|password)` +
			`|npm[ \t]+config[ \t]+set[ \t]+_(?:authToken|auth|password)` +
			`|yarn[ \t]+config[ \t]+set[ \t]+(?:npmAuthToken|npmAuthIdent))[ \t]+)(?:(")(?P<value>[^"\n]+)(")|(')(?P<value>[^'\n]+)(')|(?P<value>[^\s"'\\;|&#]+))`,
		replacement: "${1}${2}${5}" + redactedValue + "${4}${7}",
		value:       valueUnquoted,
		needles:     commandNeedles(false, "aws", "npm", "yarn"),
		start:       startLine,
	},
	// A Slack incoming webhook or workflow trigger URL: the path after `/services/`, `/workflows/`
	// or `/triggers/` is the credential that posts to the channel, so all of it goes.
	foldedRule(`(?i)(hooks\.slack\.com/(?:services|workflows|triggers)/)([A-Za-z0-9_/-]+)`, "${1}"+redactedValue, nil, "hooks.slack.com/").withValue(valueOther),
	// An Orca remote-pairing link, `orca://pair?code=…`: the code carries a device token for a
	// paired Orca runtime. Orca also reads it from another parameter's place or the fragment
	// (`?x=1&code=…`, `#…`), so all of the query and fragment go.
	foldedRule(`(?i)(orca://pair/?[?#](?:code=)?)(`+redactUnquoted+`)`, "${1}"+redactedValue, nil, "orca://pair").withValue(valueUnquoted),
	// The password in a URL's userinfo: `postgres://user:pw@host`, `https://x-access-token:t@github.com`,
	// and with no user name, the way Redis URLs carry a password: `redis://:pw@host`. The word the
	// scheme ends can hold an `_`, which no scheme does: of `lsv2_sk_mysql://user:pw@host` the scheme
	// is `mysql`, and the match starts with the word.
	foldedRule(`(?i)(\b[a-z0-9_+.-]*?[a-z][a-z0-9+.-]*://[^/\s:@"'<>]*:)([^@/\s"'<>]+)(@)`, "${1}"+redactedValue+"${3}", nil, "://").from(startScheme).runningOn(urlRunningOn).withValue(valueUnquoted),
	// Credentials recognizable by their own shape, wherever they appear. The type prefix is public
	// and stays (`ghp_[REDACTED]`, `AKIA[REDACTED]`), the way secret scanners report a finding: the
	// line still says a GitHub token or an AWS key was there, which is what detection rules match on
	// in the log, and none of the credential is left. A secret written right after one of these is
	// redacted with it, keeping its own prefix: `ghp_[REDACTED]ghp_[REDACTED]` (redact_adjacent.go).
	shapeRule(`\b(sk-)[A-Za-z0-9_-]{20,}`, "${1}"+redactedValue, "sk-"), // Anthropic sk-ant-, OpenAI sk-proj- and sk-
	// An AWS secret access key has no shape of its own, but where it follows its key id within a few
	// separators (a credentials CSV, `aws configure` output, a table, a JSON array) it is the 40
	// characters after them. The key id is replaced with it, as the key id rule below would: where
	// this rule redacts a secret right after another one, the key id rule has already run.
	shapeRule(redactAWSPair, "${1}"+redactedValue+"${2}"+redactedValue+"${3}", "AKIA", "ASIA"),
	shapeRule(`\b(AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b`, "${1}"+redactedValue, "AKIA", "ASIA", "ABIA", "ACCA"),  // AWS access key id
	shapeRule(`\b(gh[pousr]_)[A-Za-z0-9]{30,}`, "${1}"+redactedValue, "ghp_", "gho_", "ghu_", "ghs_", "ghr_"), // GitHub tokens
	shapeRule(`\b(github_pat_)[A-Za-z0-9_]{22,}`, "${1}"+redactedValue, "github_pat_"),                        // GitHub fine-grained tokens
	// GitLab: personal/project/group access, OAuth application secret, deploy, runner authentication
	// and registration, CI job, pipeline trigger, feed, incoming mail, agent, SCIM and feature-flag
	// client tokens, each prefix GitLab's own (doc/security/tokens).
	shapeRule(`\b(gl(?:pat|oas|dt|rtr?|cbt|ptt|ft|imt|agent|soat|ffct)-)[A-Za-z0-9_-]{20,}`, "${1}"+redactedValue,
		"glpat-", "gloas-", "gldt-", "glrt-", "glrtr-", "glcbt-", "glptt-", "glft-", "glimt-", "glagent-", "glsoat-", "glffct-"),
	shapeRule(`\b(xox[abeposr]-|xapp-)[A-Za-z0-9-]{10,}`, "${1}"+redactedValue, "xox", "xapp-"),                 // Slack, with xoxe- refresh and xapp- app-level tokens
	shapeRule(`\b([rs]k_(?:live|test)_)[A-Za-z0-9]{16,}`, "${1}"+redactedValue, "k_live_", "k_test_").before(1), // Stripe
	shapeRule(`\b(whsec_)[A-Za-z0-9]{32,}`, "${1}"+redactedValue, "whsec_"),                                     // Stripe webhook signing secret: Stripe's alphanumeric shape only, not other services' base64 whsec_ (Svix)
	shapeRule(`\b(AIza)[0-9A-Za-z_-]{35}`, "${1}"+redactedValue, "AIza"),                                        // Google API key
	shapeRule(`\b(ya29\.)(?:c\.)?[0-9A-Za-z_-]{20,}`, "${1}"+redactedValue, "ya29."),                            // Google OAuth access token
	shapeRule(`\b(npm_)[A-Za-z0-9]{36}`, "${1}"+redactedValue, "npm_"),                                          // npm
	shapeRule(`\b(hf_)[A-Za-z0-9]{30,}`, "${1}"+redactedValue, "hf_"),                                           // Hugging Face
	// Model providers and developer platforms whose keys agents handle all day. Each length and
	// alphabet is gitleaks' rule of the same name, or trufflehog's detector where gitleaks has none.
	// Where prefixes differ in a letter or two, the rules share one needle (shp, lsv2_, _v1_): the
	// engine tracks at most idSetCap distinct needles, and each new one spends a slot.
	shapeRule(`\b(hv[sbr]\.)[A-Za-z0-9_-]{24,}`, "${1}"+redactedValue, "hvs.", "hvb.", "hvr."),            // HashiCorp Vault
	shapeRule(`\b(gsk_)[A-Za-z0-9]{52}\b`, "${1}"+redactedValue, "gsk_"),                                  // Groq
	shapeRule(`\b(pplx-)[A-Za-z0-9]{48}\b`, "${1}"+redactedValue, "pplx-"),                                // Perplexity
	shapeRule(`\b(r8_)[A-Za-z0-9_-]{37}`, "${1}"+redactedValue, "r8_"),                                    // Replicate
	shapeRule(`\b(xai-)[A-Za-z0-9_]{80}\b`, "${1}"+redactedValue, "xai-"),                                 // xAI
	shapeRule(`\b(lsv2_(?:pt|sk)_)[0-9a-f]{32}_[0-9a-f]{10}\b`, "${1}"+redactedValue, "lsv2_"),            // LangSmith
	shapeRule(`\b(pcsk_)[A-Za-z0-9]{5,6}_[A-Za-z0-9]{63}\b`, "${1}"+redactedValue, "pcsk_"),               // Pinecone
	shapeRule(`\b(do[por]_v1_)[0-9a-f]{64}\b`, "${1}"+redactedValue, "_v1_").before(3),                    // DigitalOcean
	shapeRule(`\b(dapi)[0-9a-f]{32}(?:-\d)?\b`, "${1}"+redactedValue, "dapi"),                             // Databricks
	shapeRule(`\b(pypi-)AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}`, "${1}"+redactedValue, "pypi-AgEIcHlwaS5vcmc"), // PyPI upload token
	shapeRule(`\b(shp(?:at|ca|pa|ss)_)[a-fA-F0-9]{32}\b`, "${1}"+redactedValue, "shp"),                    // Shopify
	shapeRule(`\b(lin_api_)[A-Za-z0-9]{40}\b`, "${1}"+redactedValue, "lin_api_"),                          // Linear
	shapeRule(`\b(dp\.pt\.)[A-Za-z0-9]{43}\b`, "${1}"+redactedValue, "dp.pt."),                            // Doppler
	shapeRule(`\b(SG\.)[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`, "${1}"+redactedValue, "SG."),                // SendGrid
	shapeRule(`\b(PMAK-)[a-fA-F0-9]{24}-[a-fA-F0-9]{34}\b`, "${1}"+redactedValue, "PMAK-"),                // Postman
	shapeRule(`\b(dckr_(?:pat|oat)_)[A-Za-z0-9_-]{27,}`, "${1}"+redactedValue, "dckr_"),                   // Docker Hub personal and organization access tokens
	shapeRule(`\b(sbp_(?:oauth_|v0_)?)[a-f0-9]{40}\b`, "${1}"+redactedValue, "sbp_"),                      // Supabase personal access token
	shapeRule(`\b(sb_secret_)[A-Za-z0-9_-]{22}_[A-Za-z0-9_-]{8,}`, "${1}"+redactedValue, "sb_secret_"),    // Supabase secret API key, as Supabase documents it; not the publishable key, which is public
	shapeRule(`\b(nfp_)[A-Za-z0-9_]{36}\b`, "${1}"+redactedValue, "nfp_"),                                 // Netlify personal access token
	// Beacon's own keys and tokens: API keys, device and enforcement keys, MCP tokens and their refresh
	// tokens, and the CLI sign-in's access token, authorization code, client and exchange values.
	shapeRule(`\b(bcn_(?:api|device|mcprt|mcp|enfdev|cli|code|client|exchange)_)[A-Za-z0-9_-]{8,}`, "${1}"+redactedValue, "bcn_"),
	shapeRule(`\b(eyJ)[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`, "${1}"+redactedValue, "eyJ").segmented(), // JWT
})

func concatRules(groups ...[]redactionRule) []redactionRule {
	var all []redactionRule
	for _, group := range groups {
		all = append(all, group...)
	}
	return all
}

// from returns the rule with its matches beginning where start says rather than at a needle.
func (rule redactionRule) from(start redactStart) redactionRule {
	rule.start = start
	return rule
}

// before returns the rule with its matches beginning offset bytes before a needle.
func (rule redactionRule) before(offset int) redactionRule {
	rule.offset = offset
	return rule
}

// segmented marks a shape rule whose secret is a JWT: three dot-separated segments, the first two
// opening with `eyJ`, each of any length. redact_adjacent.go reads them itself to tell where one
// ends without reading on to the end of the text each time it asks.
func (rule redactionRule) segmented() redactionRule {
	rule.shape = shapeJWT
	return rule
}

// runningOn returns the rule with the text its matches replace running on where runsOn says.
func (rule redactionRule) runningOn(runsOn func(rule *redactionRule, t string, match []int) (string, int)) redactionRule {
	rule.runsOn = runsOn
	return rule
}

// withValue returns the rule with its value written as kind says.
func (rule redactionRule) withValue(kind valueKind) redactionRule {
	rule.value = kind
	return rule
}

// apply replaces every match of the rule in the gate's text, except one it keeps (keeps).
func (rule redactionRule) apply(text *redactGate, slot *redactSlot) string {
	value := text.value
	var out []byte
	last, slashed := 0, false
	for match, use := range rule.matches(text, slot) {
		if match[0] < last {
			continue // inside a match that ran on (redactionRule.runsOn)
		}
		if use.rule.keeps(value, use.pattern, match) {
			text.hidden = text.hidden || keptLabel(value, match[2*valueGroup(use.pattern, match)+1])
			// A kept flag of a whole-line rule is still the first of its line: the flags
			// after it are redacted as they are after a replaced one.
			if use.rule.wholeLine {
				if more, end := use.rule.restOfLine(nil, value, match[0], match[1]); more != nil {
					out = append(append(out, value[last:match[1]]...), more...)
					last = end
				}
			}
			continue
		}
		out = append(out, value[last:match[0]]...)
		replacement, end := use.rule.replacing(value, use.pattern, match)
		out = use.pattern.ExpandString(out, replacement, value, match)
		last = end
		if use.rule.wholeLine {
			out, last = use.rule.restOfLine(out, value, match[0], last)
		}
		// An AWS secret may hold a `/`, where the URL rule, which runs before the shape rules,
		// stopped a password; once the secret is replaced, the password can run on to its `@`.
		slashed = slashed || slashedAWSSecret(use.rule.expr, value, match)
	}
	if slashed && strings.Contains(value, "://") {
		text.hidden = true
	}
	if out == nil {
		return value
	}
	return string(append(out, value[last:]...))
}

// restOfLine redacts the flag of a wholeLine rule again and again on the rest of the command line
// a match starting at start took the first flag of, from last, where that match's replacement
// ended: one search over the line, however many flags it holds. A flag must start on the line, or
// at the newline ending it, as the rule's lazy run requires; its value can reach the next lines
// (commandLineEnd). The rule itself cannot find the next flag: its match opens with the command
// word, which lies before the end of the last match. A flag the rule keeps stays (keeps). It
// returns out as it was where it replaced nothing.
func (rule *redactionRule) restOfLine(out []byte, t string, start, last int) ([]byte, int) {
	nl := len(t)
	if i := strings.IndexByte(t[start:], '\n'); i >= 0 {
		nl = start + i
	}
	if last > nl {
		return out, last
	}
	end := commandLineEnd(t, last)
	redactWorked(end - last)
	re := rule.flagPattern()
	from := last
	for _, m := range re.FindAllStringSubmatchIndex(t[from:end], -1) {
		for i := range m {
			if m[i] >= 0 {
				m[i] += from
			}
		}
		if m[0] > nl {
			break
		}
		if m[0] < last {
			continue // inside a match that ran on (replacing)
		}
		if rule.keeps(t, re, m) {
			continue
		}
		out = append(out, t[last:m[0]]...)
		replacement, replaced := rule.replacing(t, re, m)
		out = re.ExpandString(out, replacement, t, m)
		last = replaced
	}
	return out, last
}

// flagPattern is a wholeLine rule's pattern without the command word and the lazy run after it:
// the flag and its value, in the same groups.
func (rule *redactionRule) flagPattern() *regexp.Regexp {
	const run = `\bcurl\b[^\n]*?`
	if !strings.Contains(rule.expr, "("+run) {
		panic("asymptoteobserve: a whole-line rule opens with `curl` and the lazy run of its line: " + rule.expr)
	}
	return compiledPattern(strings.Replace(rule.expr, run, "", 1))
}

// replacing returns the replacement of match in t, and where the text it replaces ends: the
// match's end, unless literal text goes on with a command substitution in the value past it
// (valueRun), where the replacement keeps the quotes it runs on over, or the rule's match runs on
// (runsOn).
func (rule *redactionRule) replacing(t string, re *regexp.Regexp, match []int) (string, int) {
	if rule.value != valueOther {
		if g := substitutionGroup(re, match, valueGroup(re, match)); match[2*g] >= 0 {
			if _, run := rule.value.substitution(t, re, match, g); run.to >= 0 {
				return rule.replacement + quotesOf(t[run.from:run.to]), run.to
			}
		}
	}
	if rule.runsOn != nil {
		if replacement, end := rule.runsOn(rule, t, match); end >= 0 {
			return replacement, end
		}
	}
	return rule.replacement, match[1]
}

// urlRunningOn is the URL rule's runsOn: where urlRunsOn says, the text up to there is replaced
// with what the rule keeps before the password, ${1}, and a marker.
func urlRunningOn(_ *redactionRule, t string, m []int) (string, int) {
	return "${1}" + redactedValue, urlRunsOn(t, m)
}

// valueGroup returns the index of the group named value that took part in match, which a rule's
// keep reads: a pattern with alternatives names one in each. A pattern that names none has its
// value in the second group.
func valueGroup(re *regexp.Regexp, match []int) int {
	index := 2
	for i, name := range re.SubexpNames() {
		if name == "value" {
			if index = i; match[2*i] >= 0 {
				return i
			}
		}
	}
	return index
}

// urlRunsOn returns where the password of a URL match runs on to when the URL's user name is a
// secret-named label (`https://x-access-token:…@`), which the label rules redact too, or -1. The
// two stop at different bytes, a label's value at redactValueStops and a URL's password at an `@`,
// a slash, a quote or whitespace, and once one has replaced its part, the other's runs on over the
// marker; so each pass of the rules took one more piece of what follows, starting with the `@`.
// The value runs on as far as the two take it in turn. That is where every later pass would leave
// it because the label's value is read here with the stops redactUnquoted is built from: a label
// in a user name is never a query parameter, whose separator is `=`, not the user name's `:`.
//
// The shape rules run after this one, and one of them changes where either run stops: an AWS key
// id followed by its secret (awsPairAt), a secret recognized only after its key id, which holds
// `/` and `+`. A label's value that ends in the key id would leave the secret with no key id
// before it, so it takes the separators and the secret too (awsPairTailEnd); the password
// reads the pair as the markers and separators the shape rule leaves of it.
func urlRunsOn(t string, m []int) int {
	if !labelEndsAt(t[:m[3]]) {
		return -1
	}
	end := m[1]
	for {
		from := end
		// The label's value: the marker the URL rule wrote and what follows it. A key id it ends
		// in, before any separators it takes (`:`, `|`), takes its secret with it.
		for run := end; ; {
			end = redactUnquotedEnd(t, end, redactValueStops)
			tailEnd := awsPairTailEnd(t, run, end)
			if tailEnd < 0 {
				break
			}
			end, run = tailEnd, tailEnd
		}
		// The URL's password: that value and what follows it up to an `@`.
		at := end
		for at < len(t) && t[at] != '@' && t[at] != '/' && !strings.ContainsRune("\"'<>", rune(t[at])) && !isRegexpSpace(t[at]) {
			if sep, secretEnd := awsPairAt(t, at); secretEnd >= 0 {
				// The key id and the secret become markers; the separators between them stay.
				if stop := strings.IndexAny(t[sep:secretEnd], "\"'"+regexpSpace); stop >= 0 {
					at = sep + stop
					break
				}
				at = secretEnd
				continue
			}
			at++
		}
		redactWorked(at - from)
		if at == len(t) || t[at] != '@' {
			return end
		}
		end = at + 1
	}
}

// awsPairRunsOn is the runsOn of a rule for a labeled value or a flag's value: where the value
// ends in an AWS access key id that its secret follows within a few separators, the replaced text
// runs on to the secret's end. The value stops at a comma, a blank or a quote between them
// (`token=AKIA…,<secret>`), and once it is replaced the rule for a key id and its secret finds no
// key id before the secret. The match is replaced with the rule's replacement, the separators after
// the value stay and the secret gets a marker of its own, as that rule writes a pair, so the value
// reads the same to the next pass: `token=[REDACTED],[REDACTED]`. The separators are blanks,
// commas and quotes, which an expansion template reads as they are.
func awsPairRunsOn(rule *redactionRule, t string, match []int) (string, int) {
	end := awsPairTailEnd(t, match[0], match[1])
	if end < 0 {
		return "", -1
	}
	return rule.replacement + t[match[1]:end-awsPairKeyLen] + redactedValue, end
}

// awsPairTailEnd returns where the secret ends that follows an AWS access key id the run
// t[run:end] ends in, before any separators `:` and `|` it takes, or -1. The key id may be glued to
// what comes before it in the run (`@hostAKIA…`), where the rules for key ids would not take it for
// one: it is redacted as part of the run, and so is the secret.
//
// Forty bytes that a secret-named label with its separator starts in are no secret
// (`<34 bytes>secret: x`, `<40 bytes>--db-password=x`): running on over them would hide the
// label's own match, which starts inside what the run replaces, from its rule. A label is spelled
// in bytes the secret holds too, and may go on past it (labelRunEnd), so the label is looked for
// where that run ends.
func awsPairTailEnd(t string, run, end int) int {
	k := end
	for k > run && end-k < 8 && (t[k-1] == ':' || t[k-1] == '|') {
		k--
	}
	if k-run < awsKeyIDLen {
		return -1
	}
	id := t[k-awsKeyIDLen : k]
	if !strings.HasPrefix(id, "AKIA") && !strings.HasPrefix(id, "ASIA") {
		return -1
	}
	for i := 4; i < awsKeyIDLen; i++ {
		if c := id[i]; (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return -1
		}
	}
	stop := min(len(t), k+awsPairTailSpan)
	redactWorked(stop - k)
	m := redactAWSPairTail().FindStringSubmatchIndex(t[k:stop])
	if m == nil {
		return -1
	}
	tail := k + m[3]
	label := labelRunEnd(t, tail)
	redactWorked(label - tail)
	if keptLabel(t, label) {
		return -1
	}
	return tail
}

// labelRunEnd returns the end of the run from i of the bytes a label is spelled with, as the
// case-insensitive label rules read them: letters, digits, `_`, `.` and `-`, and ſ and K, which
// fold into s and k.
func labelRunEnd(t string, i int) int {
	for i < len(t) {
		switch {
		case labelClass[t[i]]:
			i++
		case strings.HasPrefix(t[i:], "\u017f"):
			i += len("\u017f")
		case strings.HasPrefix(t[i:], "\u212a"):
			i += len("\u212a")
		default:
			return i
		}
	}
	return i
}

// redactAWSPairTail is redactAWSPair after its key id: the separators, the secret (${1}) and
// what ends it. The key id ends in a word byte and the separators hold none, so redactAWSPair's \b
// holds where it starts.
var redactAWSPairTail = lazyPattern(`^[\s,:|"']{1,8}([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+=]|$)`)

// awsPairTailSpan is the most redactAWSPairTail reads: eight separators, the secret and the byte
// after it. Its `$` is the end of the text only where the slice is.
const awsPairTailSpan = 8 + 40 + 1

// redactAWSPair is an AWS access key id followed by its secret access key within a few separators:
// ${1} the key id's type prefix, ${2} the separators, ${3} what ends the secret.
const redactAWSPair = `(\b(?:AKIA|ASIA))[A-Z0-9]{16}(\b[\s,:|"']{1,8})[A-Za-z0-9/+]{40}([^A-Za-z0-9/+=]|$)`

// awsKeyIDLen is the length of an AWS access key id, and awsPairKeyLen of its secret access key.
const (
	awsKeyIDLen   = 20
	awsPairKeyLen = 40
)

var redactAWSPairAt = lazyPattern(`^` + redactAWSPair)

// awsPairAt returns, where an AWS key id that the shape rule for a key id and its secret matches
// starts at s in t, where the separators after the key id start and where the secret ends;
// otherwise -1, -1.
func awsPairAt(t string, s int) (sep, secretEnd int) {
	if s > 0 && isWordByte(t[s-1]) || !strings.HasPrefix(t[s:], "AKIA") && !strings.HasPrefix(t[s:], "ASIA") {
		return -1, -1
	}
	pair := redactAWSPairAt().FindStringSubmatchIndex(t[s:])
	if pair == nil {
		redactWorked(min(len(t)-s, 80))
		return -1, -1
	}
	redactWorked(pair[1])
	return s + pair[4], s + pair[6]
}

// labelEndsAt reports whether s ends with a secret-named label and its separator, as the label
// rules read them: one of redactLabel's markers, an optional closing quote, and an operator of
// redactAssignOp with whitespace around. `deploykey:` is no label; `api_key:` is.
func labelEndsAt(s string) bool {
	i := len(s)
	for i > 0 && isRegexpSpace(s[i-1]) {
		i--
	}
	if i == 0 || s[i-1] != ':' && s[i-1] != '=' {
		return false
	}
	if i--; s[i] == '=' && i > 0 {
		switch s[i-1] {
		case '?', '+':
			i--
		case ':':
			// `:=`, `::=`, `:::=`
			for n := 0; n < 3 && i > 0 && s[i-1] == ':'; n++ {
				i--
			}
		}
	}
	for ; i > 0 && isRegexpSpace(s[i-1]); i-- {
	}
	if i > 0 && strings.IndexByte(redactQuotes, s[i-1]) >= 0 {
		if i--; i > 0 && s[i-1] == '\\' {
			i--
		}
	}
	return redactLabelEnd().MatchString(s[max(0, i-32):i])
}

// redactLabelEnd matches text that ends in one of redactLabel's markers.
var redactLabelEnd = lazyPattern(`(?i)(?:` + strings.TrimPrefix(redactLabel, `[A-Za-z0-9_.-]*?`) + `)$`)

// redactAssignedRule captures the value of a labeled assignment, so a bare copy of it elsewhere in
// the same text is removed too: a URL query parameter's (${1}), as the label rule reads it, then
// one quoted with ", ' or a backtick, or an unquoted one (the last group).
var redactAssignedRule = sync.OnceValue(func() redactionRule {
	return redactionRule{
		expr: `(?i)(?:[?&]` + redactLabel + `=(` + redactParamValue + `)|` +
			`\b` + redactLabel + redactSeparator + `(?:` + quotedAlternatives() + `|(` + redactUnquotedAfterOp + `)))`,
		needles: redactLabelNeedles, start: startParam,
	}
})

// quotedAlternatives is every quotedValues entry as one capturing alternative.
func quotedAlternatives() string {
	parts := make([]string, 0, len(quotedValues))
	for _, quoted := range quotedValues {
		parts = append(parts, quoted[0]+`(`+quoted[1]+`)`)
	}
	return strings.Join(parts, "|")
}

// redactKeyLinePrefix is what may come before each line of a private key block besides
// whitespace: a diff's `-` or `+`, a quote's `>`, and a line number with the `:` of `grep -n`, the
// `-` of its context lines (`-A`, `-B`, `-C`) or the tab of `cat -n`, escaped too in JSON-encoded
// output. Only a removed diff line used to stop
// the block: `+` is a base64 character, so an added one read as key material. A file name before
// the number (`grep -n` over several files) is not a prefix, so a match that only names the
// header keeps the text after it.
const redactKeyLinePrefix = `[-+>]|[0-9]{1,7}(?::|-|\t|\\t)`

// redactWindow is how far past a string's limit redaction reads before the string is cut, so a
// secret that straddles the cut is recognized whole rather than left as a recognizable prefix. It
// covers a 4096-bit RSA private key block.
const redactWindow = 4096

type PrivacyOptions struct {
	RedactSecrets bool
	StringLimit   int
}

func RedactString(value string) string {
	return redactString(value, true)
}

// redactString is RedactString; gated false runs every rule's whole pattern over the whole text
// whatever the text holds, which the tests use to prove the gate and the needle-anchored matching
// (redact_engine.go) never change a result.
//
// The gate is what keeps redaction affordable on the hook path, where it runs over every string of
// every event before the agent may continue. Go's regexp engine has no DFA, so the case-insensitive
// label rules cost microseconds on a short string and tens of milliseconds on a tool output of a
// few kilobytes. Almost no text holds a needle of most rules, and one pass over the text finds
// every needle of every rule at once.
//
// One pass is enough except where a match hides another that only a later rule uncovers. A rule
// does not look inside a match whose value it keeps, nor the capture of assigned values inside a
// value it takes, and that value can itself be a label with its separator (keptLabel): of
// `token:seCret":token":0` the rule for a quoted label with a bare value keeps `seCret":token`
// (`token` names an auth scheme) and never sees `token":0`; the rule for unquoted labels then
// replaces `seCret`, the label that hid it, and only the next pass redacted `0`. Copies of
// assigned values, replaced after every rule has run, can be where a match starts or ends
// (copyHidesMatch); the URL rule stops a password at a `/` in an AWS secret, which the shape
// rules replace after it; and a password after a replaced scheme is replaced only once every rule
// has run (redactUserinfoAfterMarkers). Such text is redacted again until it stops changing, as
// every later call would redact it. A pass can only uncover what the one before hid; texts the
// tests and fuzzing have tried took at most three passes that change them, and redactMaxPasses
// keeps the cost linear whatever the text.
func redactString(value string, gated bool) string {
	for pass := 1; ; pass++ {
		out, hidden := redactPass(value, gated)
		if !hidden || out == value || pass == redactMaxPasses {
			return out
		}
		value = out
	}
}

// redactMaxPasses bounds the passes redactString makes over text where a match hid another.
const redactMaxPasses = 8

// redactPass is one pass of every rule over value, and whether a match may have hidden another
// (keptLabel, copyHidesMatch).
func redactPass(value string, gated bool) (string, bool) {
	engine := redactEngineFor()
	text := redactGate{value: value, enabled: gated, engine: engine}
	if text.holdsNothing() {
		// Most text: no rule's needle, so no set holds and no rule can match.
		return value, false
	}
	// Remember assignment values before replacing their labeled occurrence so
	// repeated bare copies in the same retained prompt/output are also removed.
	// This is common in model reasoning that quotes `token=value` and later
	// refers to `value` by itself.
	var assigned map[string]struct{}
	var kept bool
	if text.holds(redactLabelNeedles) {
		assigned, kept = captureAssigned(&text, engine, assigned)
		if len(assigned) > 0 {
			text.copies = &copyIndex{values: assigned}
		}
	}
	original := text.value
	for i, rule := range redactionRules {
		if !text.holds(rule.needles) {
			continue
		}
		text.set(rule.apply(&text, &engine.rules[i]))
	}
	// A value the label rules keep part of can be captured whole and then changed by a later rule:
	// of `"secret": null}…x-access-token:ghs_…`, the rule for quoted labels keeps `null`, the
	// capture runs on to the end, and the rule for `x-access-token:` replaces the token inside it,
	// so no copy of what was captured is left to remove. What the value became is captured too, so
	// a second pass over the result finds nothing this one did not.
	if kept && text.value != original {
		assigned, _ = captureAssigned(&text, engine, assigned)
	}
	// Each copy is searched for and removed; none of it survives into the result. A secret right
	// after a replaced copy, or right after a replaced key, starts a word only now.
	replaced, glued := replaceAssigned(text.value, assigned)
	hidden := text.hidden || replaced != text.value && copyHidesMatch(assigned, glued)
	out, slashed := engine.redactAfterMarkers(replaced)
	hidden = hidden || slashed && strings.Contains(out, "://")
	if after := redactUserinfoAfterMarkers(out); after != out {
		return after, true
	}
	return out, hidden
}

// redactUserinfoAfterMarkers replaces the password of a URL whose scheme a rule replaced: the
// Bearer rule's token stops at a `:`, so of `Bearer postgres://user:pw@host` it takes the scheme,
// and the URL rule, which needs a scheme before `://`, finds none in what is left. A copy of an
// assigned value or a token can be replaced right before `://` too. It runs once every rule has
// run and copies are replaced, on what a pass would return, so it only ever adds a replacement:
// `Bearer [REDACTED]://user:[REDACTED]@host`. The user name and password are read as the URL rule
// reads them.
func redactUserinfoAfterMarkers(t string) string {
	const scheme = redactedValue + "://"
	var out []byte
	last := 0
	for from := 0; ; {
		i := strings.Index(t[from:], scheme)
		if i < 0 {
			break
		}
		user := from + i + len(scheme)
		from = user
		colon := user
		for colon < len(t) && strings.IndexByte(redactUserinfoNameStops, t[colon]) < 0 {
			colon++
		}
		if colon == len(t) || t[colon] != ':' {
			redactWorked(colon - user)
			continue
		}
		at := colon + 1
		for at < len(t) && strings.IndexByte(redactUserinfoValueStops, t[at]) < 0 {
			at++
		}
		redactWorked(at - user)
		if at == colon+1 || at == len(t) || t[at] != '@' {
			continue
		}
		out = append(append(append(out, t[last:colon+1]...), redactedValue...), '@')
		last, from = at+1, at+1
	}
	if out == nil {
		return t
	}
	return string(append(out, t[last:]...))
}

// redactUserinfoNameStops and redactUserinfoValueStops end a URL's user name and password as the URL rule reads
// them: `[^/\s:@"'<>]*:` and `[^@/\s"'<>]+@`.
const (
	redactUserinfoNameStops  = `/:@"'<>` + regexpSpace
	redactUserinfoValueStops = `@/"'<>` + regexpSpace
)

// copyHidesMatch reports whether replacing copies of assigned values, which happens after every
// rule has run, may have made a match where the rules found none: where a copy that starts with a
// byte no word starts with was, which some rules' values cannot start with and their marker can;
// where a copy held a byte a rule's value stops at (`/`, `@`, a quote, a comma, a blank), which
// its marker does not; or where a word byte comes right before one (glued), which ends a word, or
// a redacted secret, only now. Of `-pAsswd --token -token:"--token ` the flag finds no value in
// `--token`, which starts with a dash, until the copy of the value `--token ` is replaced; of
// `AKIAIOSFODNN7EXAMPLEAuthorization: Authorization: ` the key id rule finds no end before the
// copy of `Authorization:` that the label holds. The next pass redacts them.
func copyHidesMatch(assigned map[string]struct{}, glued bool) bool {
	if glued {
		return true
	}
	for s := range assigned {
		if !isWordByte(s[0]) || strings.IndexFunc(s, stopsAValue) >= 0 {
			return true
		}
	}
	return false
}

// stopsAValue reports whether some rule's value may stop at r: any byte but a word byte, `.` and
// `-`.
func stopsAValue(r rune) bool {
	return r >= utf8.RuneSelf || !isWordByte(byte(r)) && r != '.' && r != '-'
}

// markersAfterWords counts the markers in t that a word byte comes right before.
func markersAfterWords(t string) int {
	n := 0
	for from := 0; ; {
		i := strings.Index(t[from:], redactedValue)
		if i < 0 {
			return n
		}
		if p := from + i; p > 0 && isWordByte(t[p-1]) {
			n++
		}
		from += i + len(redactedValue)
	}
}

// keptLabel reports whether a value that ends at end in t, one a rule keeps or the capture takes,
// is itself a secret-named label followed by its separator, as `token` is in `"secret":token":0`.
func keptLabel(t string, end int) bool {
	rest, ok := skipSeparator(t[end:])
	return ok && labelEndsAt(t[:len(t)-len(rest)])
}

// captureAssigned adds the value of every labeled assignment in the gate's text to assigned. kept
// reports whether one, of any length, was unquoted after a quoted label: the one way a value is
// captured that the label rules may keep part of (redactBare stops where the capture runs on), so
// that a later rule can change it, or make it long enough to remove.
func captureAssigned(text *redactGate, engine *redactEngine, assigned map[string]struct{}) (_ map[string]struct{}, kept bool) {
	value := text.value
	// A substitution the rules keep is a command and not a value: its copies elsewhere in the
	// text are other commands, and stay. Whether it is one is decided as the rule for the way
	// the value is written decides it (valueKind); one it replaces is captured as far as the
	// replaced text runs on, and, where literal text after it ends its shell word before that
	// (`$(cat x)hunter2;`), as far as that text too, the way a copy of it is written (valueRun).
	add := func(kind valueKind, re *regexp.Regexp, match []int, g int) {
		keep, run := kind.substitution(value, re, match, g)
		if keep {
			return
		}
		start, end := match[2*g], match[2*g+1]
		if run.to >= 0 {
			end = run.to
		}
		for _, s := range [2]string{value[start:end], value[start:max(start, run.word)]} {
			if len(s) >= redactCopyMin && s != redactedValue && !isAuthScheme(s) {
				if assigned == nil {
					assigned = map[string]struct{}{}
				}
				assigned[s] = struct{}{}
			}
		}
	}
	for match, use := range redactAssignedRule().matches(text, &engine.assigned) {
		// The value is in one group: each way of writing it is an alternative.
		g := 2
		for g+1 < len(match) && match[g] < 0 {
			g += 2
		}
		if g+1 >= len(match) {
			continue
		}
		unquoted := g+2 == len(match)
		// The URL parameter (the first group) and the unquoted value (the last) are unquoted; the
		// others are quotedValues in order.
		kind := valueUnquoted
		if i := g/2 - 2; i >= 0 && i < len(quotedValues) {
			kind = quotedValueKind(quotedValues[i][0])
		}
		quotedLabel := unquoted && strings.ContainsAny(value[match[0]:match[g]], redactQuotes)
		kept = kept || quotedLabel
		// A value that is itself a label hides the assignment it begins from the capture, as a kept
		// one does from the label rules.
		text.hidden = text.hidden || keptLabel(value, match[g+1])
		if quotedLabel {
			// After a quoted label the rule reads a bare value, which stops at the structure
			// around it, where the capture runs on: a substitution is judged as that rule judges it.
			add(kind, compiledPattern(redactBareCopy), []int{match[g], match[g+1], match[g], match[g+1]}, 1)
		} else {
			add(kind, use.pattern, match, g/2)
		}
		if unquoted && containsFold(value[match[0]:match[g]], "authorization") {
			// The credential is read as an unquoted labeled value is.
			if from, to := authorizationCredentialCopy(value, value[match[g]:match[g+1]], match[g+1]); from >= 0 {
				add(valueUnquoted, compiledPattern(redactCredentialCopy), []int{from, to, from, to}, 1)
			}
		}
	}
	return assigned, kept
}

// redactCredentialCopy reads the credential after an Authorization scheme as authorizationCredentialCopy
// does, an unquoted labeled value, in its first group; redactBareCopy a bare value after a quoted
// label, as its rule does.
const (
	redactCredentialCopy = `(` + redactUnquoted + `)`
	redactBareCopy       = `(` + redactBare + `)`
)

// replaceAssigned replaces every copy of each assigned value with redactedValue in one pass.
// Replacing them one strings.ReplaceAll at a time scanned the text once per assignment, and both
// grow with the text, so the cost was quadratic: Beacon Cloud redacts uploaded shared traces with
// this function, where that let a small gzip body hold a core for minutes. The values are a set,
// longest first, so where two start at the same byte the longer is removed whole.
//
// It also reports whether a word byte comes right before a copy it replaced (copyHidesMatch). The
// copies are first replaced with a NUL, where the text holds none, so their places can be read;
// where it holds one, the markers that follow a word byte are counted before and after instead.
func replaceAssigned(value string, assigned map[string]struct{}) (string, bool) {
	if len(assigned) == 0 {
		return value, false
	}
	values := slices.SortedFunc(maps.Keys(assigned), func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	place := "\x00"
	if strings.IndexByte(value, 0) >= 0 {
		place = redactedValue
	}
	replaced, work := replaceLiterals(value, values, place)
	redactWorked(work)
	if place == redactedValue {
		return replaced, markersAfterWords(replaced) > markersAfterWords(value)
	}
	glued := false
	for i := strings.IndexByte(replaced, 0); i >= 0 && !glued; {
		glued = i > 0 && isWordByte(replaced[i-1])
		j := strings.IndexByte(replaced[i+1:], 0)
		if j < 0 {
			break
		}
		i += 1 + j
	}
	return strings.ReplaceAll(replaced, place, redactedValue), glued
}

// redactCopyMin is the least length of an assigned value whose copies are removed.
const redactCopyMin = 8

// IsSecretKeyName reports whether a structured field's name has a word naming a credential, for
// callers that judge a field by its name alone. IsSecretField judges a value held under it.
func IsSecretKeyName(key string) bool {
	secret, _ := secretKeyName(key)
	return secret
}

// IsSecretField reports whether a value is a credential by the name of the field holding it, the
// rule SanitizeMap applies, for callers that walk structured values of their own. A value that
// only names an auth scheme (`token_type: bearer`) is none, and nor is a number under a name whose
// only credential word is "tokens", which is how a count of model tokens is named
// (`max_tokens: 4096`, `input_tokens: "1200"`), where `GITHUB_TOKENS: abc` is a credential.
func IsSecretField(key string, value interface{}) bool {
	if text, ok := value.(string); ok {
		return isSecretText(key, text)
	}
	secret, onlyTokens := secretKeyName(key)
	return secret && !(onlyTokens && isNumber(value))
}

// isSecretText is IsSecretField for a string value, which the sanitizers hold as a string: making
// it an interface{} to ask would allocate it again.
func isSecretText(key, text string) bool {
	secret, onlyTokens := secretKeyName(key)
	return secret && !(onlyTokens && isNumberText(text)) && !isAuthScheme(text)
}

// isNumber reports whether a value is a number, or a string that only spells one.
func isNumber(value interface{}) bool {
	switch typed := value.(type) {
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64, json.Number:
		return true
	case string:
		return isNumberText(typed)
	}
	return false
}

// isNumberText reports whether a string only spells a number.
func isNumberText(text string) bool {
	digits, point := 0, false
	for i := range len(text) {
		switch c := text[i]; {
		case c >= '0' && c <= '9':
			digits++
		case c == '.' && !point:
			point = true
		case c == '-' && i == 0:
		default:
			return false
		}
	}
	return digits > 0
}

// IsSecretFlag reports whether an argument is a flag named for a secret written on its own, so the
// next argument is its value: `--api-key`, `--token`, `-password`. SanitizeSlice redacts that next
// argument, for callers that walk argument lists of their own.
func IsSecretFlag(arg string) bool {
	return strings.HasPrefix(arg, "-") && redactSecretFlagPattern().MatchString(arg)
}

var redactSecretFlagPattern = lazyPattern(`(?i)^` + redactFlagName + `$`)

// secretKeyName reports whether a structured field's name says its value is a credential, and
// whether the only word that says so is "tokens". The name is split into words at punctuation and
// at camelCase, and a word naming a credential marks it wherever it stands: `GITHUB_TOKEN`,
// `apiKey`, `X-Api-Key`, `X_AUTH`, `SECRET_KEY_BASE`, `DB_PASS`, `client_secret`, `Cookie`. A
// name that runs one into the words before it (`PGPASSWORD`, `githubtoken`) is marked by how it
// ends. `author`, `keyboard` and `PWD` are not secrets.
func secretKeyName(key string) (secret, onlyTokens bool) {
	if len(key) >= 5 && strings.EqualFold(key[len(key)-3:], "pwd") && redactPasswordEnvName.MatchString(key) {
		return true, false
	}
	// The lower-cased name is built in a buffer on the stack: this runs for every field of every
	// map SanitizeMap sees, and a heap-allocated builder was most of its cost on short names.
	var buf [64]byte
	name := buf[:0]
	start := 0
	// tokenPending is a "token" word not yet judged: followed by "count" or "usage" it names a
	// count (Codex and Gemini log `input_token_count`, `total_token_count`), like "tokens", and a
	// number under it is no secret; followed by anything else, or nothing, it names a credential.
	tokenPending := false
	// endWord reports whether the word that ends here names a credential other than a token count,
	// and starts the next one.
	endWord := func() bool {
		word := name[start:]
		start = len(name)
		if tokenPending {
			tokenPending = false
			if containsWord(tokenCountWords, word) {
				onlyTokens = true
				return false
			}
			return true
		}
		if string(word) == "tokens" {
			onlyTokens = true
			return false
		}
		if string(word) == "token" {
			tokenPending = true
			return false
		}
		return containsWord(redactKeyWords, word)
	}
	for i := range len(key) {
		c := key[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			name = append(name, c)
		case c >= 'A' && c <= 'Z':
			// A capital starts a word after a lower-case letter or a digit (`apiKey`), and after
			// other capitals when a lower-case letter follows it (`APIKey`).
			if i > 0 && (isLowerOrDigit(key[i-1]) || isUpper(key[i-1]) && i+1 < len(key) && key[i+1] >= 'a' && key[i+1] <= 'z') && endWord() {
				return true, false
			}
			name = append(name, c+'a'-'A')
		default:
			if endWord() {
				return true, false
			}
		}
	}
	if endWord() || tokenPending {
		return true, false
	}
	for _, suffix := range redactKeySuffixes {
		if len(name) >= len(suffix) && string(name[len(name)-len(suffix):]) == suffix {
			return true, false
		}
	}
	return onlyTokens, onlyTokens
}

// containsWord reports whether word is one of words, without converting it to a string.
func containsWord(words []string, word []byte) bool {
	for _, w := range words {
		if string(word) == w {
			return true
		}
	}
	return false
}

func isLowerOrDigit(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }

func isUpper(c byte) bool { return c >= 'A' && c <= 'Z' }

// redactKeyWords are the words of a field name that make it a credential's, with "tokens", which
// secretKeyName reports apart. The ambiguous PWD suffix is checked separately.
var redactKeyWords = []string{
	"password", "passwords", "passwd", "pass", "passphrase", "secret", "secrets", "token", "key", "keys", "apikey",
	"accesskey", "secretkey", "privatekey", "auth", "authorization", "credential", "credentials", "cookie",
}

// tokenCountWords, after "token", make a field name a count rather than a credential.
var tokenCountWords = []string{"count", "counts", "usage"}

// redactKeySuffixes mark a field name that runs a credential's word into the words before it.
var redactKeySuffixes = []string{
	"password", "passwd", "passphrase", "secret", "token", "apikey", "accesskey", "secretkey",
	"privatekey", "authorization", "credential", "credentials", "cookie", "pairingcode", "remotepairing",
}

// TruncateUTF8 cuts value to at most limit bytes, backing up to the start of a character so a
// multi-byte character is never split into invalid UTF-8.
func TruncateUTF8(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(value) <= limit {
		return value
	}
	for limit > 0 && !utf8.RuneStart(value[limit]) {
		limit--
	}
	return value[:limit]
}

// TruncateString cuts value to at most limit bytes on a character boundary, marking the cut
// when limit leaves room for the marker (truncatedMark).
func TruncateString(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	if limit < 32 {
		return TruncateUTF8(value, limit)
	}
	return TruncateUTF8(value, limit-15) + truncatedMark
}

// truncatedMark ends a string TruncateString cut.
const truncatedMark = "...[truncated]"

// CleanString redacts before it truncates, so a cut can never leave part of a secret behind.
// Redaction reads only a window past the limit, which keeps a multi-megabyte command output as
// cheap as before.
func CleanString(value string, limit int, redactSecrets bool) string {
	if !redactSecrets {
		return TruncateString(value, limit)
	}
	return TruncateString(redactBeforeCut(value, limit), limit)
}

// Cleaned reports a value CleanString changed on its way to a line: it holds a redaction, or ends
// with the mark of a cut. What it held cannot be read back from it.
func Cleaned(value string) bool {
	return strings.Contains(value, redactedValue) || strings.HasSuffix(value, truncatedMark)
}

// redactBeforeCut redacts value as far as a cut at limit needs: the whole of it, or a window past
// the limit that still holds redactWindow bytes there once redacted. Everything up to the cut is
// then redacted text.
func redactBeforeCut(value string, limit int) string {
	// Compared without adding to limit, which may be as large as math.MaxInt: a whole string within
	// redactWindow of the limit, or shorter, is redacted whole.
	if limit <= 0 || len(value)-limit <= redactWindow {
		return RedactString(value)
	}
	// Redaction shortens what it matches, so a window that shrank pulls text from near its own cut
	// inside the limit, where an unrecognizable fragment of a secret would survive. Widen the window
	// until a full redactWindow of redacted text is left past the limit, or the whole string fits.
	// Here limit+redactWindow < len(value), and the window doubles only while twice it is still
	// shorter than value, so nothing overflows.
	for window := limit + redactWindow; ; window *= 2 {
		if redacted := RedactString(value[:window]); len(redacted) >= limit+redactWindow {
			return redacted
		}
		if len(value)-window <= window {
			return RedactString(value)
		}
	}
}

// SanitizeMap returns a sanitized copy of input: every string redacted (when opts.RedactSecrets is
// set) and cut to opts.StringLimit, a value under a field named for a credential redacted whole,
// at any depth.
//
// A value of a type JSON decoding does not produce ([]string, map[string]string, a struct, a
// pointer, a named string type, json.RawMessage) is first converted into what encoding/json
// writes for it, decoded back into an interface{}, then sanitized the same way (jsonValue); the
// parts of it JSON cannot represent (a NaN, a channel, a function, a cycle) become nil. Booleans
// and Go's number types are kept as they are, so an integer stays an integer. A []byte stays a
// []byte (an OTLP bytes attribute keeps its type) and is redacted and cut (cleanBytes). A
// CleanedValue is kept as CleanValue left it. The result always marshals.
func SanitizeMap(input map[string]interface{}, opts PrivacyOptions) map[string]interface{} {
	limit := opts.StringLimit
	if limit <= 0 {
		limit = contentField.limit()
	}
	out := make(map[string]interface{}, len(input))
	for key, value := range input {
		out[key] = sanitizeField(key, value, opts, limit)
	}
	return out
}

// sanitizeField is SanitizeMap's result for a value held under key.
func sanitizeField(key string, value interface{}, opts PrivacyOptions, limit int) interface{} {
	switch typed := value.(type) {
	case string:
		// A value whose field is named for a credential is one, whatever it looks like:
		// `{"password": "hunter2"}` has no shape a pattern could recognize.
		if opts.RedactSecrets && typed != "" && isSecretText(key, typed) {
			return redactedValue
		}
		return CleanString(typed, limit, opts.RedactSecrets)
	case map[string]interface{}:
		return SanitizeMap(typed, opts)
	case []interface{}:
		// A multi-valued header (`{"Cookie": ["sid=1"]}`, OTel's http.request.header.*) is as
		// much a credential as a single value.
		if opts.RedactSecrets && IsSecretKeyName(key) {
			return redactAllStrings(typed, opts)
		}
		return SanitizeSlice(typed, opts)
	case []byte:
		if opts.RedactSecrets && len(typed) > 0 && IsSecretField(key, string(typed)) {
			return []byte(redactedValue)
		}
		return cleanBytes(typed, limit, opts.RedactSecrets)
	case CleanedValue:
		// The field's name still redacts it.
		if opts.RedactSecrets && IsSecretKeyName(key) {
			return sanitizeField(key, typed.value, opts, limit)
		}
		return typed
	}
	if scalar, ok := jsonScalar(value); ok {
		return scalar
	}
	return sanitizeField(key, jsonValue(value), opts, limit)
}

// cleanBytes is a []byte sanitized as a string when it is valid UTF-8. Otherwise it is still
// redacted, since bytes that are not valid UTF-8 as a whole can hold readable text (Latin-1, a
// multi-byte character cut in two), and then cut to limit bytes. Redaction replaces only what its
// rules match and leaves every other byte exactly as it was.
func cleanBytes(value []byte, limit int, redactSecrets bool) []byte {
	if value == nil {
		return nil
	}
	if utf8.Valid(value) {
		return []byte(CleanString(string(value), limit, redactSecrets))
	}
	text := string(value)
	if redactSecrets {
		text = redactBeforeCut(text, limit)
	}
	return []byte(text[:min(len(text), max(limit, 0))])
}

// CleanedValue is a value CleanValue sanitized. SanitizeMap and SanitizeSlice keep it as it is,
// unless it is held under a field named for a credential, so its strings keep the limit CleanValue
// was given rather than the caller's. Only CleanValue makes one.
type CleanedValue struct {
	value interface{}
}

// CleanValue returns v sanitized for a producer that sets its own string limit: v is converted as
// SanitizeMap converts a value, and every string in it is redacted as RedactString redacts it and
// cut to limit as CleanString cuts it. Field names are not judged, so a list of environment
// variable names under `env_keys` keeps them; the producer must already have applied IsSecretField
// and IsSecretFlag to every key and argument list that comes from data rather than from its own
// types, as the endpoint inventory does for the MCP server definitions it captures. limit <= 0
// uses the content limit (DefaultStringLimit).
func CleanValue(v interface{}, limit int) CleanedValue {
	if limit <= 0 {
		limit = contentField.limit()
	}
	return CleanedValue{value: cleanAll(v, limit)}
}

func cleanAll(value interface{}, limit int) interface{} {
	switch typed := value.(type) {
	case string:
		return CleanString(typed, limit, true)
	case map[string]interface{}:
		out := make(map[string]interface{}, len(typed))
		for key, item := range typed {
			out[key] = cleanAll(item, limit)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(typed))
		for index, item := range typed {
			out[index] = cleanAll(item, limit)
		}
		return out
	case []byte:
		return cleanBytes(typed, limit, true)
	case CleanedValue:
		return cleanAll(typed.value, limit)
	}
	if scalar, ok := jsonScalar(value); ok {
		return scalar
	}
	return cleanAll(jsonValue(value), limit)
}

// MarshalJSON writes the sanitized value.
func (c CleanedValue) MarshalJSON() ([]byte, error) {
	return json.Marshal(c.value)
}

// jsonScalar returns a value that holds no text, and true: nil, a boolean, or a number of one of
// Go's number types, or a json.Number, kept as it is. A number JSON cannot write (a NaN, an
// infinity, a json.Number that does not spell one) is nil.
func jsonScalar(value interface{}) (interface{}, bool) {
	switch typed := value.(type) {
	case nil, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return value, true
	case float64:
		if math.IsNaN(typed) || math.IsInf(typed, 0) {
			return nil, true
		}
		return value, true
	case float32:
		if math.IsNaN(float64(typed)) || math.IsInf(float64(typed), 0) {
			return nil, true
		}
		return value, true
	case json.Number:
		// The encoder writes an empty json.Number as 0.
		if typed != "" && !isJSONNumber(string(typed)) {
			return nil, true
		}
		return value, true
	}
	return nil, false
}

// isJSONNumber reports whether s is a number as JSON spells it, which is what encoding/json
// requires of a json.Number it writes.
func isJSONNumber(s string) bool {
	if s != "" && s[0] == '-' {
		s = s[1:]
	}
	digits := func() bool {
		n := 0
		for n < len(s) && s[n] >= '0' && s[n] <= '9' {
			n++
		}
		s = s[n:]
		return n > 0
	}
	switch {
	case s == "":
		return false
	case s[0] == '0':
		s = s[1:]
	case !digits():
		return false
	}
	if s != "" && s[0] == '.' {
		s = s[1:]
		if !digits() {
			return false
		}
	}
	if s != "" && (s[0] == 'e' || s[0] == 'E') {
		s = s[1:]
		if s != "" && (s[0] == '+' || s[0] == '-') {
			s = s[1:]
		}
		if !digits() {
			return false
		}
	}
	return s == ""
}

// redactAllStrings replaces every non-empty string in a slice held under a secret-named field,
// at any depth of nested slices; maps inside it are sanitized by their own field names.
func redactAllStrings(input []interface{}, opts PrivacyOptions) []interface{} {
	out := make([]interface{}, len(input))
	for index, value := range input {
		out[index] = redactedItem(value, opts)
	}
	return out
}

// redactedItem is redactAllStrings' result for one item.
func redactedItem(value interface{}, opts PrivacyOptions) interface{} {
	switch typed := value.(type) {
	case string:
		if typed == "" {
			return typed
		}
		return redactedValue
	case []interface{}:
		return redactAllStrings(typed, opts)
	case map[string]interface{}:
		return SanitizeMap(typed, opts)
	case []byte:
		if len(typed) == 0 {
			return typed
		}
		return []byte(redactedValue)
	case CleanedValue:
		return redactedItem(typed.value, opts)
	}
	if scalar, ok := jsonScalar(value); ok {
		return scalar
	}
	return redactedItem(jsonValue(value), opts)
}

// SanitizeSlice returns a sanitized copy of input, each item sanitized as SanitizeMap sanitizes a
// value, and a string after a flag named for a secret (`["--api-key", "x"]`) redacted.
func SanitizeSlice(input []interface{}, opts PrivacyOptions) []interface{} {
	limit := opts.StringLimit
	if limit <= 0 {
		limit = contentField.limit()
	}
	out := make([]interface{}, len(input))
	for index, value := range input {
		out[index] = sanitizeItem(input, index, value, opts, limit)
	}
	return out
}

// sanitizeItem is SanitizeSlice's result for value, the item of input at index.
func sanitizeItem(input []interface{}, index int, value interface{}, opts PrivacyOptions, limit int) interface{} {
	switch typed := value.(type) {
	case string:
		// A flag named for a secret has its value in the next item: `["--api-key", "x"]`.
		if opts.RedactSecrets && typed != "" && index > 0 && followsSecretFlag(input[index-1]) {
			return redactedValue
		}
		return CleanString(typed, limit, opts.RedactSecrets)
	case map[string]interface{}:
		return SanitizeMap(typed, opts)
	case []interface{}:
		return SanitizeSlice(typed, opts)
	case []byte:
		if opts.RedactSecrets && len(typed) > 0 && index > 0 && followsSecretFlag(input[index-1]) {
			return []byte(redactedValue)
		}
		return cleanBytes(typed, limit, opts.RedactSecrets)
	case CleanedValue:
		if opts.RedactSecrets && index > 0 && followsSecretFlag(input[index-1]) {
			switch text := typed.value.(type) {
			case string:
				if text != "" {
					return redactedValue
				}
			case []byte:
				if len(text) > 0 {
					return []byte(redactedValue)
				}
			}
		}
		return typed
	}
	if scalar, ok := jsonScalar(value); ok {
		return scalar
	}
	return sanitizeItem(input, index, jsonValue(value), opts, limit)
}

// followsSecretFlag reports whether the item before a string is a flag named for a secret, read
// as JSON writes it, so a named string type holding `--api-key` is one.
func followsSecretFlag(previous interface{}) bool {
	switch typed := previous.(type) {
	case string:
		return IsSecretFlag(typed)
	case map[string]interface{}, []interface{}:
		return false
	case []byte:
		return IsSecretFlag(string(typed))
	case CleanedValue:
		return followsSecretFlag(typed.value)
	}
	if _, scalar := jsonScalar(previous); scalar {
		return false
	}
	return followsSecretFlag(jsonValue(previous))
}

// EventSanitizeOptions are the choices a writer makes about how SanitizeEventWith treats an event.
type EventSanitizeOptions struct {
	// RedactSecrets replaces credentials in every sanitized string. The collector exporter makes it
	// configurable (redact_secrets); every other writer redacts.
	RedactSecrets bool
	// GenAIOutputLimit, when positive, is the string limit for gen_ai.output.messages in place of
	// the content limit fieldLimits gives it. The exporter raises it for a browser chat answer,
	// which is what that event is about.
	GenAIOutputLimit int
	// Excerpts, when set, keeps in the content marker the excerpts of what the cut of prompt.text,
	// the tool result, the tool description and command.output removed that the active rules
	// would match on.
	Excerpts *Excerpter
}

// SanitizeEvent is SanitizeEventWith with secret redaction on and the default limits, which is what
// every writer but the collector exporter uses.
func SanitizeEvent(event Event, maxBytes int) Event {
	return SanitizeEventWith(event, maxBytes, EventSanitizeOptions{RedactSecrets: true})
}

// SanitizeEventWith caps and redacts an event's strings for the runtime log and sets field_truncated
// when the result would still not fit in maxBytes. Each string is cut at its field's class limit
// (fieldLimits, limits.go).
func SanitizeEventWith(event Event, maxBytes int, opts EventSanitizeOptions) Event {
	redact := opts.RedactSecrets
	cut := opts.Excerpts.Cut(&event)
	boundIdentifiers(&event)
	content, identifier := contentField.limit(), identifierField.limit()
	event.Message = CleanString(event.Message, content, redact)
	if event.Tool != nil {
		event.Tool.Command = CleanString(event.Tool.Command, content, redact)
		event.Tool.Path = toolPath(event.Tool.Path, redact)
		event.Tool.Argument = CleanString(event.Tool.Argument, content, redact)
	}
	if event.Command != nil {
		event.Command.Command = CleanString(event.Command.Command, content, redact)
		event.Command.Output = CleanString(event.Command.Output, content, redact)
	}
	if event.File != nil {
		event.File.Diff = CleanString(event.File.Diff, content, redact)
	}
	if event.Approval != nil {
		event.Approval.Reason = CleanString(event.Approval.Reason, content, redact)
	}
	if event.Policy != nil {
		event.Policy.Reason = CleanString(event.Policy.Reason, content, redact)
	}
	if event.Prompt != nil {
		event.Prompt.Text = CleanString(event.Prompt.Text, content, redact)
	}
	if event.Meeting != nil {
		event.Meeting = sanitizeMeeting(event.Meeting, redact)
	}
	// The run, vcs and top-level model, repository and branch strings come from the environment, a
	// runtime's attributes or the repository's own refs (a pull request names its branch), so they
	// are redacted as well as cut.
	event.Run = SanitizeRun(event.Run, redact)
	event.VCS = SanitizeVCS(event.VCS, redact)
	event.Model = CleanString(event.Model, identifier, redact)
	event.Repository = CleanString(event.Repository, identifier, redact)
	event.Branch = CleanString(event.Branch, identifier, redact)
	event.MCP = SanitizeMCP(event.MCP, redact)
	if event.Skill != nil {
		// A skill's name comes from a tool's arguments, which the model writes.
		event.Skill = &SkillInfo{Name: CleanString(event.Skill.Name, identifier, redact)}
	}
	sanitizeProtocolBlocks(&event, redact)
	if event.SystemContext != nil {
		event.SystemContext = sanitizeSystemContext(event.SystemContext, redact)
	}
	if event.GenAI != nil {
		outputLimit := content
		if opts.GenAIOutputLimit > 0 {
			outputLimit = opts.GenAIOutputLimit
		}
		event.GenAI = sanitizeGenAI(event.GenAI, redact, outputLimit)
	}
	if event.Raw != nil {
		event.Raw = SanitizeMap(event.Raw, PrivacyOptions{RedactSecrets: redact, StringLimit: content})
	}
	if event.Content != nil && len(event.Content.Excerpts) > 0 {
		content := *event.Content
		cleanExcerpts(&content, redact)
		event.Content = &content
	}
	opts.Excerpts.Excerpt(&event, cut, redact)
	// Marshaling the event only to measure it was a third of SanitizeEvent's cost. A bound on its
	// size decides most events without it; a marshal that fails leaves Truncated as it was.
	if n, ok := jsonSizeBound(&event, maxBytes); !ok || n > maxBytes {
		if data, err := json.Marshal(event); err == nil && len(data) > maxBytes {
			event.Truncated = true
		}
	}
	return event
}

// boundIdentifiers caps the identifiers SanitizeEventWith does not clean as text: who reported the
// event and through what, the session and prompt it belongs to, and the tool and file it names.
// They come from a client, a runtime or a model's reply, so they can be any length, and
// FitEventLine keeps the blocks holding them whole: one unbounded identifier would leave its event
// unwritable. They are cut to the identifier limit, as gen_ai's and mcp's identifiers are, and
// never redacted, since rules and readers match them exactly. A writer names the event's action
// before this (PrepareEventForWrite), from the identifiers whole.
func boundIdentifiers(event *Event) {
	limit := identifierField.limit()
	cut := func(s *string) { *s = TruncateString(*s, limit) }
	cut(&event.User.Name)
	cut(&event.User.UID)
	cut(&event.Harness.Name)
	cut(&event.Harness.Version)
	if event.Client != nil {
		cut(&event.Client.Address)
	}
	if event.Session != nil {
		cut(&event.Session.ID)
	}
	if event.Prompt != nil {
		cut(&event.Prompt.ID)
		cut(&event.Prompt.MessageID)
	}
	if event.Tool != nil {
		cut(&event.Tool.Name)
	}
	if event.File != nil {
		cut(&event.File.Path)
	}
}

// toolPath caps a tool's target. A URL (a fetch tool's) is redacted as a command line is, since
// its userinfo and query carry credentials (https://user:<token>@host/?access_token=…) that were
// written as they came, Metadata-only included. A file path is kept as written: rules match
// paths exactly, and a path is not where a credential's value goes.
func sanitizeProtocolBlocks(event *Event, redact bool) {
	clean := func(s string) string { return CleanString(s, identifierField.limit(), redact) }
	if event.Error != nil {
		event.Error.Type = clean(event.Error.Type)
	}
	if event.JSONRPC != nil {
		if event.JSONRPC.Request != nil {
			event.JSONRPC.Request.ID = clean(event.JSONRPC.Request.ID)
		}
		if event.JSONRPC.Protocol != nil {
			event.JSONRPC.Protocol.Version = clean(event.JSONRPC.Protocol.Version)
		}
	}
	if event.Network != nil {
		event.Network.Transport = clean(event.Network.Transport)
		if event.Network.Protocol != nil {
			event.Network.Protocol.Name = clean(event.Network.Protocol.Name)
			event.Network.Protocol.Version = clean(event.Network.Protocol.Version)
		}
	}
	if event.RPC != nil && event.RPC.Response != nil {
		event.RPC.Response.StatusCode = clean(event.RPC.Response.StatusCode)
	}
	if event.Server != nil {
		event.Server.Address = clean(event.Server.Address)
	}
	if event.Turn != nil {
		event.Turn.Status = clean(event.Turn.Status)
	}
}

func toolPath(p string, redact bool) string {
	// Only something with a scheme can be a URL; a file path is not parsed.
	if redact && strings.Contains(p, "://") && IngestedContentTarget(p) {
		return CleanString(p, identifierField.limit(), true)
	}
	return TruncateString(p, identifierField.limit())
}
