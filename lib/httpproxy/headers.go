package httpproxy

import (
	"net/http"
	"net/url"
	"strings"
)

const (
	// All I2P proxies send this to I2P sites, so that users look the same.
	userAgentI2P = "MYOB/6.66 (AN/ON)"
	// Java I2P sends the same to other sites.
	userAgentOutproxy = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"
)

// cleanHeaders removes what tells something about the user or the browser from
// the headers of a request to target.
func cleanHeaders(h http.Header, target *url.URL) {
	for name := range h {
		if strings.HasPrefix(name, "Accept-") && name != "Accept-Encoding" {
			delete(h, name)
		}
	}
	h.Del("Via")
	h.Del("From")
	if auth := strings.ToLower(h.Get("Authorization")); strings.HasPrefix(auth, "ntlm") || strings.HasPrefix(auth, "negotiate") {
		h.Del("Authorization")
	}
	if referer, err := url.Parse(h.Get("Referer")); err != nil || !sameOrigin(referer, target) {
		h.Del("Referer")
	}
}

// hideHostname removes the name the user has for an I2P site from the headers,
// since others can have another name for it. The site is told its b32 name.
func hideHostname(h http.Header, target *url.URL, b32 string) {
	if referer, err := url.Parse(h.Get("Referer")); err == nil && referer.Host != "" {
		h.Set("Referer", referer.RequestURI())
	}
	if origin, err := url.Parse(h.Get("Origin")); err == nil && sameOrigin(origin, target) {
		h.Set("Origin", origin.Scheme+"://"+b32)
	}
}

func sameOrigin(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && strings.EqualFold(a.Host, b.Host)
}
