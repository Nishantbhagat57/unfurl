package main

import (
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestFormat(t *testing.T) {
	cases := []struct {
		url      string
		format   string
		expected string
	}{
		{"https://example.com/foo", "%d", "example.com"},
		{"https://example.com/foo", "%d%p", "example.com/foo"},
		{"https://example.com/foo", "%s://%d%p", "https://example.com/foo"},

		{"https://example.com:8080/foo", "%d", "example.com"},
		{"https://example.com:8080/foo", "%P", "8080"},

		{"https://example.com/foo?a=b&c=d", "%p", "/foo"},
		{"https://example.com/foo?a=b&c=d", "%q", "a=b&c=d"},

		{"https://example.com/foo.jpg?a=b&c=d", "%e", "jpg"},
		{"https://example.com/foo.html?a=b&c=d", "%e", "html"},
		{"https://example.com/foo.tar.gz?a=b&c=d", "%e", "gz"},
		{"https://example.com/foo?a=b&c=d", "%e", ""},
		{"https://example.com/foo.html/test?a=b&c=d", "%e", ""},

		{"https://example.com/foo#bar", "%f", "bar"},
		{"https://example.com#bar", "%f", "bar"},

		{"https://example.com#bar", "foo%%bar", "foo%bar"},
		{"https://example.com#bar", "%s://%%", "https://%"},

		{"https://example.com:8080/?foo=bar#frag", "%:", ":"},
		{"https://example.com/", "%:", ""},

		{"https://example.com:8080/?foo=bar#frag", "%?", "?"},
		{"https://example.com/", "%?", ""},

		{"https://example.com:8080/?foo=bar#frag", "%#", "#"},
		{"https://example.com/", "%#", ""},

		{"https://user:pass@example.com:8080/?foo=bar#frag", "%u", "user:pass"},
		{"https://user:pass@example.com:8080/?foo=bar#frag", "%@", "@"},
		{"https://example.com/", "%@", ""},
		{"https://example.com/", "%u", ""},

		{"https://user:pass@example.com:8080/?foo=bar#frag", "%a", "user:pass@example.com:8080"},
		{"https://example.com:8080/?foo=bar#frag", "%a", "example.com:8080"},
		{"https://example.com/?foo=bar#frag", "%a", "example.com"},

		{"https://sub.example.com:8080/foo", "%S", "sub"},
		{"https://sub.example.com:8080/foo", "%r", "example"},
		{"https://sub.example.com:8080/foo", "%t", "com"},
	}

	for i, c := range cases {

		t.Run(strconv.Itoa(i), func(t *testing.T) {

			u, err := url.Parse(c.url)
			if err != nil {
				t.Fatal(err)
			}

			actual := format(u, c.format)

			if actual[0] != c.expected {
				t.Errorf("want %s for format(%s, %s); have %s", c.expected, c.url, c.format, actual)
			}
		})
	}
}

func TestFormatInput(t *testing.T) {
	cases := []struct {
		input    string
		format   string
		expected string
	}{
		// no scheme is added
		{"example.com/path", "%i", "example.com/path"},
		// nothing is re-encoded or normalised
		{"HTTP://Example.com:80/a b?q=<x>#", "%i", "HTTP://Example.com:80/a b?q=<x>#"},
		// surrounding whitespace is kept
		{"  example.com ", "[%i]", "[  example.com ]"},
		// combined with other directives
		{"sub.example.com/a", "%r.%t %i", "example.com sub.example.com/a"},
		// directives inside the input are not expanded
		{"example.com/%64?x=%25d", "%i", "example.com/%64?x=%25d"},
		{"example.com", "%%i", "%i"},
	}

	for _, c := range cases {
		u, err := parseURL(strings.TrimSpace(c.input))
		if err != nil {
			t.Fatalf("failed to parse %q: %s", c.input, err)
		}

		actual := formatInput(u, c.input, c.format)[0]
		if actual != c.expected {
			t.Errorf("want %q for formatInput(%q, %q); have %q", c.expected, c.input, c.format, actual)
		}
	}
}
