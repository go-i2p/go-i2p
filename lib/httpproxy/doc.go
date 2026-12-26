// Package httpproxy is an HTTP proxy for web browsers.
//
// Requests to .i2p hosts go to their destination over I2P. All other requests
// go to an outproxy, a proxy inside I2P that reaches the normal web, or are
// refused if none is configured. Nothing is ever sent outside of I2P.
//
// Server handles the browser's requests, and Client opens the streams for them
// through the router's I2CP server.
package httpproxy
