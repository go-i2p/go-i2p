package router

import (
	"github.com/go-i2p/go-i2p/lib/httpproxy"
	"github.com/go-i2p/logger"
)

// startHTTPProxy starts the HTTP proxy for web browsers if it is enabled.
func (r *Router) startHTTPProxy() error {
	if r.cfg.HTTPProxy == nil || !r.cfg.HTTPProxy.Enabled {
		return nil
	}
	client := httpproxy.NewClient(httpproxy.ClientConfig{
		Address:  r.cfg.I2CP.Address,
		Username: r.cfg.I2CP.Username,
		Password: r.cfg.I2CP.Password,
	})
	proxy := httpproxy.NewServer(r.cfg.HTTPProxy.Address, r.cfg.HTTPProxy.Outproxy, client)
	if err := proxy.Start(); err != nil {
		return err
	}
	client.Start()
	r.httpProxy, r.httpProxyClient = proxy, client
	log.WithFields(logger.Fields{
		"at":       "(Router) startHTTPProxy",
		"address":  proxy.Addr(),
		"outproxy": r.cfg.HTTPProxy.Outproxy,
	}).Info("HTTP proxy started")
	return nil
}

// stopHTTPProxy stops the HTTP proxy if it is running.
func (r *Router) stopHTTPProxy() {
	if r.httpProxy == nil {
		return
	}
	r.httpProxy.Stop()
	r.httpProxyClient.Stop()
}
