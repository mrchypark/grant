package pdpserver

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/mrchypark/grant/internal/api"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

const (
	ListenEnv = "GRANT_PDP_GRPC_LISTEN_ADDR"
	CertEnv   = "GRANT_PDP_GRPC_TLS_CERT_FILE"
	KeyEnv    = "GRANT_PDP_GRPC_TLS_KEY_FILE"
)

// Config holds the listener and optional TLS configuration for a gRPC PDP server.
type Config struct {
	Addr string
	TLS  *tls.Config
}

// FromEnv loads and validates gRPC PDP listener settings from environment variables.
func FromEnv(runtimeMode string) (Config, error) {
	addr, certFile, keyFile := os.Getenv(ListenEnv), os.Getenv(CertEnv), os.Getenv(KeyEnv)
	if (certFile == "") != (keyFile == "") {
		return Config{}, errors.New("PDP gRPC TLS certificate and key must be configured together")
	}
	if addr == "" {
		if certFile != "" {
			return Config{}, errors.New("PDP gRPC TLS requires " + ListenEnv)
		}
		return Config{}, nil
	}
	if runtimeMode == "remote" {
		return Config{}, errors.New("PDP gRPC listener requires a local Grant voter or learner")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return Config{}, errors.New(ListenEnv + " must be a TCP host:port")
	}
	cfg := Config{Addr: addr}
	if certFile == "" {
		ip, err := netip.ParseAddr(host)
		if err != nil || !(ip == netip.IPv6Loopback() || ip.Is4() && ip.IsLoopback()) {
			return Config{}, errors.New("PDP gRPC requires TLS unless bound to a literal loopback address")
		}
		return cfg, nil
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return Config{}, errors.New("cannot load PDP gRPC TLS certificate and key")
	}
	cfg.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	return cfg, nil
}

// Listen binds the configured TCP listener, or returns (nil, nil) when disabled.
func (cfg Config) Listen() (net.Listener, error) {
	if cfg.Addr == "" {
		return nil, nil
	}
	listener, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("bind PDP gRPC listener: %w", err)
	}
	return listener, nil
}

// Start registers the PDP gRPC service on listener and returns a shutdown function.
func (cfg Config) Start(listener net.Listener, service api.PDPService, appAuthKey string, done chan<- error) func() {
	opts := []grpc.ServerOption{
		grpc.MaxRecvMsgSize(api.PDPGRPCMaxWireBytes),
		grpc.MaxSendMsgSize(api.PDPGRPCMaxWireBytes),
		grpc.ConnectionTimeout(5 * time.Second),
	}
	if cfg.TLS != nil {
		opts = append(opts, grpc.Creds(credentials.NewTLS(cfg.TLS)))
	}
	server := grpc.NewServer(opts...)
	api.RegisterPDPGRPCWithService(server, service, appAuthKey)
	return Serve(server, listener, done)
}

// Serve runs server on listener in the background and returns a shutdown function.
func Serve(server *grpc.Server, listener net.Listener, done chan<- error) func() {
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		err := server.Serve(listener)
		if errors.Is(err, grpc.ErrServerStopped) {
			err = nil
		}
		if err != nil {
			err = fmt.Errorf("serve PDP gRPC: %w", err)
		}
		done <- err
	}()
	return sync.OnceFunc(func() {
		// Stop closes transports and cancels RPCs immediately so listeners
		// cannot outlive the underlying store.
		server.Stop()
		<-exited
	})
}
