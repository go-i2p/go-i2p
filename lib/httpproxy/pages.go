package httpproxy

import (
	"html/template"
	"net/http"
)

var errorPage = template.Must(template.New("error").Parse(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>{{.Title}}</title></head>
<body><h1>{{.Title}}</h1><p>{{.Text}}</p><hr><p>go-i2p HTTP proxy</p></body></html>
`))

// writeError sends an error page to the browser.
func writeError(w http.ResponseWriter, status int, title, text string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := errorPage.Execute(w, struct{ Title, Text string }{title, text}); err != nil {
		log.WithError(err).Debug("failed to send error page")
	}
}
