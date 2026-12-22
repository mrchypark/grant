package main

import (
	"net"

	"github.com/mrchypark/grant/internal/grant"
	"github.com/mrchypark/grant/internal/pdpserver"
)

const (
	pdpGRPCListenEnv = pdpserver.ListenEnv
	pdpGRPCCertEnv   = pdpserver.CertEnv
	pdpGRPCKeyEnv    = pdpserver.KeyEnv
)

var servePDPGRPC = pdpserver.Serve

type pdpGRPCConfig struct {
	pdpserver.Config
}

func pdpGRPCFromEnv(db grant.DatabaseConfig) (pdpGRPCConfig, error) {
	c, err := pdpserver.FromEnv(db.RuntimeMode)
	return pdpGRPCConfig{Config: c}, err
}

func (cfg pdpGRPCConfig) listen() (net.Listener, error) {
	return cfg.Listen()
}

func (cfg pdpGRPCConfig) start(listener net.Listener, service *grant.Service, done chan<- error) func() {
	return cfg.Start(listener, service, service.Config().Security.AppAuthKey, done)
}
