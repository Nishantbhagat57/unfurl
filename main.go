package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/weppos/publicsuffix-go/publicsuffix"
)

func main() {

	var unique bool
	flag.BoolVar(&unique, "u", false, "")
	flag.BoolVar(&unique, "unique", false, "")

	var verbose bool
	flag.BoolVar(&verbose, "v", false, "")
	flag.BoolVar(&verbose, "verbose", false, "")

	flag.Parse()

	mode := flag.Arg(0)
	fmtStr := flag.Arg(1)

	// the current input line exactly as it was read, minus the line
	// ending; only the format mode needs it (for %i)
	var input string

	procFn, ok := map[string]urlProc{
		"keys":     keys,
		"values":   values,
		"keypairs": keyPairs,
		"domains":  domains,
		"domain":   domains,
		"paths":    paths,
		"path":     paths,
		"apex":     apexes,
		"apexes":   apexes,
		"json":     jsonFormat,
		"format": func(u *url.URL, f string) []string {
			return formatInput(u, input, f)
		},
	}[mode]

	if !ok {
		fmt.Fprintf(os.Stderr, "unknown mode: %s\n", mode)
		flag.Usage()
		return
	}

	reader := bufio.NewReader(os.Stdin)
	seen := make(map[string]bool)

	for {
		line, err := reader.ReadString('\n')
		if err != nil && err != io.EOF {
			fmt.Fprintf(os.Stderr, "failed to read input: %s\n", err)
			break
		}
		// at EOF there can still be a last line that has no newline
		if line == "" {
			break
		}

		input = strings.TrimRight(line, "\r\n")

		u, err := parseURL(strings.TrimSpace(line))
		if err != nil {
			if verbose {
				fmt.Fprintf(os.Stderr, "parse failure: %s\n", err)
			}
			continue
		}

		// some urlProc functions return multiple things,
		// so it's just easier to always get a slice and
		// loop over it instead of having two kinds of
		// urlProc functions.
		for _, val := range procFn(u, fmtStr) {
			// you do see empty values sometimes
			if val == "" {
				continue
			}

			if seen[val] && unique {
				continue
			}

			fmt.Println(val)

			// no point using up memory if we're outputting dupes
			if unique {
				seen[val] = true
			}
		}
	}
}

// parseURL parses a string as a URL and returns a *url.URL
// or any error that occured. If the initially parsed URL
// has no scheme, http:// is prepended and the string is
// re-parsed
func parseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)

	// without "://", host:port and user:pass@host get read as a scheme
	// ("example.com:" or "user:") and lose their host, so give those
	// another go with http:// in front too
	if err == nil && u.Scheme == "" && u.Host != "" {
		// protocol-relative, e.g. //example.com/a
		u.Scheme = "http"
		return u, nil
	}
	if err != nil || u.Scheme == "" || (u.Host == "" && !strings.Contains(raw, "://")) {
		if withScheme, err2 := url.Parse("http://" + raw); err2 == nil && withScheme.Host != "" {
			return withScheme, nil
		}
	}
	if err != nil {
		return nil, err
	}

	if u.Scheme == "" {
		return url.Parse("http://" + raw)
	}

	return u, nil
}

// a urlProc is any function that accepts a URL and some
// kind of format string (which may not actually be used
// by some functions), and returns a slice of strings
// derived from that URL. It's not uncommon for a urlProc
// function to return a slice of length 1, but the return
// type remains a slice because *some* functions need to
// return multiple strings; e.g. the keys function.
type urlProc func(*url.URL, string) []string

type UrlStruct struct {
	Scheme   string `json:"scheme"`
	Opaque   string `json:"opaque"`    // encoded opaque data scheme:opaque[?query][#fragment]
	User     string `json:"user"`      // username and password information
	Host     string `json:"host"`      // host or host:port  [scheme:][//[userinfo@]host][/]path[?query][#fragment]
	Path     string `json:"path"`      // path (relative paths may omit leading slash)
	RawPath  string `json:"raw_path"`  // encoded path hint (see EscapedPath method)
	RawQuery string `json:"raw_query"` // encoded query values, without '?'
	Fragment string `json:"fragment"`  // fragment for references, without '#'

	Parameters    []KeyValue `json:"parameters"` //
	Url           string     `json:"url"`        //
	Domain        string     `json:"domain"`     // The domain (e.g. sub.example.com)\n"
	Subdomain     string     `json:"subdomain"`  // The subdomain (e.g. sub)\n"
	Root          string     `json:"root"`       // The root of domain (e.g. example)\n"
	TLD           string     `json:"tld"`        // The TLD (e.g. com)\n"
	Apex          string     `json:"apex"`       //apex domain test.google.co.uk google.co.uk
	Port          string     `json:"port"`       // The port (e.g. 8080)\n"
	PathExtension string     `json:"extension"`  // The path's file extension (e.g. jpg, html)\n"
}

type KeyValue struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

func jsonFormat(u *url.URL, _ string) []string {
	parameters := make([]KeyValue, 0)
	for key, vals := range u.Query() {
		for _, val := range vals {
			parameters = append(parameters, KeyValue{Key: key, Value: val})
		}
	}
	apex := apexes(u, "")[0]
	domain := ""
	extractDomains := format(u, "%d")
	if len(extractDomains) == 1 {
		domain = extractDomains[0]
	}
	subdomain := ""
	extractSubdomains := format(u, "%S")
	if len(extractSubdomains) == 1 {
		subdomain = extractSubdomains[0]
	}
	root := ""
	extractRoots := format(u, "%r")
	if len(extractRoots) == 1 {
		root = extractRoots[0]
	}

	tld := ""
	extractTLDs := format(u, "%t")
	if len(extractTLDs) == 1 {
		tld = extractTLDs[0]
	}

	port := ""
	extractPorts := format(u, "%P")
	if len(extractPorts) == 1 {
		port = extractPorts[0]
	}

	extension := ""
	extractExtensions := format(u, "%e")
	if len(extractExtensions) == 1 {
		extension = extractExtensions[0]
	}

	newstructure := UrlStruct{
		Scheme:        u.Scheme,
		Opaque:        u.Opaque,
		User:          u.User.String(),
		Host:          u.Host,
		Path:          u.Path,
		RawPath:       u.RawPath,
		RawQuery:      u.RawQuery,
		Fragment:      u.Fragment,
		Parameters:    parameters,
		Apex:          apex,
		Url:           u.String(),
		Domain:        domain,
		Subdomain:     subdomain,
		Root:          root,
		TLD:           tld,
		Port:          port,
		PathExtension: extension,
	}
	outBytes, err := json.Marshal(newstructure)

	if err == nil {
		out := bytes.NewBuffer(outBytes).String()
		return []string{out}
	}
	return []string{""}
}

// keys returns all of the keys used in the query string
// portion of the URL. E.g. for /?one=1&two=2&three=3 it
// will return []string{"one", "two", "three"}
func keys(u *url.URL, _ string) []string {
	out := make([]string, 0)
	for key, _ := range u.Query() {
		out = append(out, key)
	}
	return out
}

// values returns all of the values in the query string
// portion of the URL. E.g. for /?one=1&two=2&three=3 it
// will return []string{"1", "2", "3"}
func values(u *url.URL, _ string) []string {
	out := make([]string, 0)
	for _, vals := range u.Query() {
		for _, val := range vals {
			out = append(out, val)
		}
	}
	return out
}

// keyPairs returns all the key=value pairs in
// the query string portion of the URL. E.g for
// /?one=1&two=2&three=3 it will return
// []string{"one=1", "two=2", "three=3"}
func keyPairs(u *url.URL, _ string) []string {
	out := make([]string, 0)
	for key, vals := range u.Query() {
		for _, val := range vals {
			out = append(out, fmt.Sprintf("%s=%s", key, val))
		}
	}
	return out
}

// domains returns the domain portion of the URL. e.g.
// for http://sub.example.com/path it will return
// []string{"sub.example.com"}
func domains(u *url.URL, f string) []string {
	return format(u, "%d")
}

// apexes return the apex portion of the URL. e.g.
// for http://sub.example.com/path it will return
// []string{"example.com"}
func apexes(u *url.URL, f string) []string {
	root, tld := extractFromDomain(u, "root"), extractFromDomain(u, "tld")
	if root == "" || tld == "" {
		return []string{""}
	}
	return []string{root + "." + tld}
}

// paths returns the path portion of the URL. e.g.
// for http://sub.example.com/path it will return
// []string{"/path"}
func paths(u *url.URL, f string) []string {
	return format(u, "%p")
}

// format is a little bit like a special sprintf for
// URLs; it will return a single formatted string
// based on the URL and the format string. e.g. for
// http://example.com/path and format string "%d%p"
// it will return example.com/path
func format(u *url.URL, f string) []string {
	return formatInput(u, u.String(), f)
}

// formatInput is format with the original input line that u
// was parsed from, which is what the %i directive outputs.
// The line can't be recovered from u, because parsing may
// add a scheme or change the encoding.
func formatInput(u *url.URL, input string, f string) []string {
	out := &bytes.Buffer{}

	inFormat := false
	for _, r := range f {

		if r == '%' && !inFormat {
			inFormat = true
			continue
		}

		if !inFormat {
			out.WriteRune(r)
			continue
		}

		switch r {

		// a literal percent rune
		case '%':
			out.WriteRune('%')

		// the scheme; e.g. http
		case 's':
			out.WriteString(u.Scheme)

		// the userinfo; e.g. user:pass
		case 'u':
			if u.User != nil {
				out.WriteString(u.User.String())
			}

		// the domain; e.g. sub.example.com
		case 'd':
			out.WriteString(u.Hostname())

		// the port; e.g. 8080
		case 'P':
			out.WriteString(u.Port())

		// the subdomain; e.g. www
		case 'S':
			out.WriteString(extractFromDomain(u, "subdomain"))

		// the root; e.g. example
		case 'r':
			out.WriteString(extractFromDomain(u, "root"))

		// the tld; e.g. com
		case 't':
			out.WriteString(extractFromDomain(u, "tld"))

		// the path; e.g. /users
		case 'p':
			out.WriteString(u.EscapedPath())

		// the paths's file extension
		case 'e':
			paths := strings.Split(u.EscapedPath(), "/")
			if len(paths) > 1 {
				parts := strings.Split(paths[len(paths)-1], ".")
				if len(parts) > 1 {
					out.WriteString(parts[len(parts)-1])
				}
			} else {
				parts := strings.Split(u.EscapedPath(), ".")
				if len(parts) > 1 {
					out.WriteString(parts[len(parts)-1])
				}
			}

		// the query string; e.g. one=1&two=2
		case 'q':
			out.WriteString(u.RawQuery)

		// the fragment / hash value; e.g. section-1
		case 'f':
			out.WriteString(u.Fragment)

		// an @ if user info is specified
		case '@':
			if u.User != nil {
				out.WriteRune('@')
			}

		// a colon if a port is specified
		case ':':
			if u.Port() != "" {
				out.WriteRune(':')
			}

		// a question mark if there's a query string
		case '?':
			if u.RawQuery != "" {
				out.WriteRune('?')
			}

		// a hash if there is a fragment
		case '#':
			if u.Fragment != "" {
				out.WriteRune('#')
			}

		// the authority; e.g. user:pass@example.com:8080
		case 'a':
			out.WriteString(format(u, "%u%@%d%:%P")[0])

		// the raw input line, exactly as provided
		case 'i':
			out.WriteString(input)

		// default to literal
		default:
			// output untouched
			out.WriteRune('%')
			out.WriteRune(r)
		}

		inFormat = false
	}

	return []string{out.String()}
}

// extractFromDomain extracts subdomain, root domain, or TLD from a URL's hostname
// using the publicsuffix-go library which correctly handles multi-part TLDs
func extractFromDomain(u *url.URL, selection string) string {
	// a fully-qualified name like xyz.example.com. is the same host as
	// xyz.example.com, so drop the trailing dot(s) before looking it up
	hostname := strings.TrimRight(u.Hostname(), ".")
	if hostname == "" || net.ParseIP(hostname) != nil {
		return ""
	}

	// the rules are stored in punycode, so a Unicode name has to be looked
	// up in that form or suffixes like 公司.cn are never matched
	unicodeName := ""
	if ascii, err := publicsuffix.ToASCII(strings.ToLower(hostname)); err == nil && !isASCII(hostname) {
		unicodeName = strings.ToLower(hostname)
		hostname = ascii
	}

	// Parse the domain using publicsuffix-go
	domainName, err := publicsuffix.Parse(hostname)
	if err != nil {
		// the hostname is itself a private suffix (brave.app, github.io,
		// s3.ap-south-1.amazonaws.com): someone owns exactly this name, so
		// it is its own apex. ICANN suffixes like co.uk stay an error.
		domainName = privateSuffixAsApex(hostname)
		if domainName != nil {
			err = nil
		}
	}
	if err != nil {
		// If parsing fails, return empty string for safety
		return ""
	}

	// unknown TLDs are let through by the default "*" rule (so new TLDs
	// work), but a real TLD is never a single character or all digits
	if domainName.Rule == publicsuffix.DefaultRule && !plausibleTLD(domainName.TLD) {
		return ""
	}

	extendPseudoSuffix(domainName)

	if unicodeName != "" {
		restoreUnicode(domainName, unicodeName)
	}

	switch selection {
	case "subdomain":
		// TRD (Third-level domain) is the subdomain
		return domainName.TRD
	case "root":
		// SLD (Second-level domain) is the root domain
		return domainName.SLD
	case "tld":
		// TLD is the top-level domain (public suffix)
		return domainName.TLD
	default:
		return ""
	}
}

// isASCII reports whether s has only ASCII characters.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// restoreUnicode replaces the punycode labels in d with the matching labels
// of name, the Unicode hostname d was looked up from, so that the output has
// the same characters as the input.
func restoreUnicode(d *publicsuffix.DomainName, name string) {
	labels := strings.Split(name, ".")
	// the SLD is always the single label in front of the TLD
	sld := len(labels) - strings.Count(d.TLD, ".") - 2
	if sld < 0 {
		return
	}
	d.TRD = strings.Join(labels[:sld], ".")
	d.SLD = labels[sld]
	d.TLD = strings.Join(labels[sld+1:], ".")
}

// plausibleTLD reports whether an unlisted TLD could exist: at least two
// characters and not purely numeric.
func plausibleTLD(tld string) bool {
	if len(tld) < 2 {
		return false
	}
	return strings.Trim(tld, "0123456789") != ""
}

// privateSuffixAsApex returns hostname split as root + suffix when hostname
// is wholly matched by a PSL private rule (github.io, or www.quipelements.com
// via *.quipelements.com), or nil otherwise.
func privateSuffixAsApex(hostname string) *publicsuffix.DomainName {
	hostname = strings.ToLower(hostname)
	r := publicsuffix.DefaultList.Find(hostname, nil)
	// Decompose leaves the suffix part empty when the rule swallows the
	// whole name
	if r == nil || !r.Private || r.Decompose(hostname)[1] != "" {
		return nil
	}

	i := strings.IndexByte(hostname, '.')
	if i <= 0 || strings.Contains(hostname, "..") {
		return nil
	}
	return &publicsuffix.DomainName{SLD: hostname[:i], TLD: hostname[i+1:], Rule: r}
}

// legacySuffixes are ICANN rules that have been dropped from the Public
// Suffix List but still have live registrations under them (e.g. ac.tj).
// Keeping them means upgrading publicsuffix-go never turns amazon.ac.tj
// into a subdomain of ac.tj.
var legacySuffixes = []string{
	"nom.ad", "info.au", "schools.nsw.edu.au", "md.ci", "presse.ci",
	"arts.co", "firm.co", "info.co", "int.co", "rec.co", "web.co",
	"gov.cu", "mil.ge", "com.is", "edu.is", "gov.is", "int.is", "net.is",
	"org.is", "aquila.it", "trentinosudtirol.it", "valdaosta.it", "name.jo",
	"tm.mg", "museum.mw", "ca.na", "cc.na", "dr.na", "in.na", "info.na",
	"mobi.na", "mx.na", "name.na", "or.na", "pro.na", "school.na", "tv.na",
	"us.na", "ws.na", "audnedaln.no", "bjarkoy.no", "xn--bjarky-fya.no",
	"frei.no", "mosvik.no", "gon.pk", "info.pk", "belau.pw", "co.pw",
	"ed.pw", "go.pw", "ne.pw", "or.pw", "nom.re", "per.sg", "perso.sn",
	"ac.tj", "aero.tt", "coop.tt", "int.tt", "jobs.tt", "mobi.tt",
	"museum.tt", "travel.tt", "xn--czrw28b.tw", "xn--uc0atv.tw",
	"xn--zf0ao64a.tw", "fed.us", "kids.us", "lib.ms.us", "cc.nd.us",
	"lib.nd.us",
}

func init() {
	// AddRule replaces by value, so a rule upstream re-adds is left as-is
	for _, s := range legacySuffixes {
		publicsuffix.DefaultList.AddRule(publicsuffix.MustNewRule(s))
	}
}

// genericSLDs are labels that, placed in front of a ccTLD, form a zone that
// is sold like a TLD (com.cr, com.at, com.co.uk) even though the Public
// Suffix List doesn't list it.
var genericSLDs = map[string]bool{
	"com": true, "co": true, "net": true, "org": true,
}

// extendPseudoSuffix folds the SLD into the TLD when the SLD is a generic
// label sitting on a ccTLD, so bmw-motorrad.com.cr has apex
// bmw-motorrad.com.cr rather than com.cr. It only applies when there is a
// label left to become the new SLD, and never on top of a private suffix
// (x.com.github.io stays a github.io site).
func extendPseudoSuffix(d *publicsuffix.DomainName) {
	if d.TRD == "" || !genericSLDs[d.SLD] || (d.Rule != nil && d.Rule.Private) {
		return
	}

	tldLabels := strings.Split(d.TLD, ".")
	if len(tldLabels[len(tldLabels)-1]) != 2 {
		return
	}

	d.TLD = d.SLD + "." + d.TLD
	if i := strings.LastIndex(d.TRD, "."); i >= 0 {
		d.SLD = d.TRD[i+1:]
		d.TRD = d.TRD[:i]
	} else {
		d.SLD = d.TRD
		d.TRD = ""
	}
}

func init() {
	flag.Usage = func() {
		h := "Format URLs provided on stdin\n\n"

		h += "Usage:\n"
		h += "  unfurl [OPTIONS] [MODE] [FORMATSTRING]\n\n"

		h += "Options:\n"
		h += "  -u, --unique   Only output unique values\n"
		h += "  -v, --verbose  Verbose mode (output URL parse errors)\n\n"

		h += "Modes:\n"
		h += "  keys     Keys from the query string (one per line)\n"
		h += "  values   Values from the query string (one per line)\n"
		h += "  keypairs Key=value pairs from the query string (one per line)\n"
		h += "  domains  The hostname (e.g. sub.example.com)\n"
		h += "  paths    The request path (e.g. /users)\n"
		h += "  apexes   The apex domain (e.g. example.com from sub.example.com)\n"
		h += "  json     JSON encoded url/format objects\n"
		h += "  format   Specify a custom format (see below)\n\n"

		h += "Format Directives:\n"
		h += "  %%  A literal percent character\n"
		h += "  %s  The request scheme (e.g. https)\n"
		h += "  %u  The user info (e.g. user:pass)\n"
		h += "  %d  The domain (e.g. sub.example.com)\n"
		h += "  %S  The subdomain (e.g. sub)\n"
		h += "  %r  The root of domain (e.g. example)\n"
		h += "  %t  The TLD (e.g. com)\n"
		h += "  %P  The port (e.g. 8080)\n"
		h += "  %p  The path (e.g. /users)\n"
		h += "  %e  The path's file extension (e.g. jpg, html)\n"
		h += "  %q  The raw query string (e.g. a=1&b=2)\n"
		h += "  %f  The page fragment (e.g. page-section)\n"
		h += "  %@  Inserts an @ if user info is specified\n"
		h += "  %:  Inserts a colon if a port is specified\n"
		h += "  %?  Inserts a question mark if a query string exists\n"
		h += "  %#  Inserts a hash if a fragment exists\n"
		h += "  %a  Authority (alias for %u%@%d%:%P)\n"
		h += "  %i  The raw input line, exactly as provided\n\n"

		h += "Examples:\n"
		h += "  cat urls.txt | unfurl keys\n"
		h += "  cat urls.txt | unfurl format %s://%d%p?%q\n"

		fmt.Fprint(os.Stderr, h)
	}
}
