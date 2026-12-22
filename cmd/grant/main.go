package main

import (
	"context"
	"errors"
	"fmt"
	"github.com/mrchypark/grant/internal/adminserver"
	"github.com/mrchypark/grant/internal/api"
	"github.com/mrchypark/grant/internal/grant"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	switch filepath.Base(os.Args[0]) {
	case "grant-admin":
		if e := adminserver.Run(); e != nil {
			slog.Error("Grant admin stopped", "error", e)
			os.Exit(1)
		}
		return
	case "replica-members":
		runReplicaMembers()
		return
	}
	if e := run(); e != nil {
		slog.Error("Grant stopped", "error", e)
		os.Exit(1)
	}
}
func run() (result error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if handled, err := commandLine(ctx); handled {
		return err
	}
	if os.Getenv("GRANT_RUNTIME_MODE") == "partition-learner" {
		return errors.New("partition-learner mode moved to the grant-partition-learner binary/image")
	}
	cfg, e := grant.ConfigFromEnv()
	if e != nil {
		return e
	}
	pdpGRPC, e := pdpGRPCFromEnv(cfg.Database)
	if e != nil {
		return e
	}
	// Bind all listeners before touching storage. A collision cannot leave a
	// partially initialized database or expose private SQL on the public mux.
	public, e := net.Listen("tcp", cfg.Server.BindAddr)
	if e != nil {
		return e
	}
	defer public.Close()
	var private net.Listener
	if cfg.Database.RuntimeBindAddr != "" {
		private, e = net.Listen("tcp", cfg.Database.RuntimeBindAddr)
		if e != nil {
			return e
		}
		defer private.Close()
	}
	managedMode := grant.ManagedModeRequested()
	var operator net.Listener
	if !managedMode && cfg.Database.OperatorBindAddr != "" {
		operator, e = net.Listen("tcp", cfg.Database.OperatorBindAddr)
		if e != nil {
			return e
		}
		defer operator.Close()
	}
	pdpListener, e := pdpGRPC.listen()
	if e != nil {
		return e
	}
	if pdpListener != nil {
		defer pdpListener.Close()
	}
	done := make(chan error, 5)
	servers := make([]*http.Server, 0, 3)
	startOperator := func(handler http.Handler) error {
		if operator == nil {
			return nil
		}
		server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
		servers = append(servers, server)
		go func() { done <- server.Serve(operator) }()
		return nil
	}
	var store *grant.Store
	if managedMode {
		store, e = grant.OpenManagedStore(ctx, cfg)
	} else {
		store, e = grant.OpenStoreWithOperator(ctx, cfg, startOperator)
	}
	if e != nil {
		return e
	}
	defer func() {
		if err := store.Close(); err != nil {
			result = errors.Join(result, fmt.Errorf("close Grant store: %w", err))
		}
	}()
	service := grant.NewService(cfg, store)
	if managedMode {
		if e = store.WaitForManagedReady(ctx); e != nil {
			return fmt.Errorf("wait for managed Grant readiness: %w", e)
		}
		if e = service.Bootstrap(ctx); e != nil {
			return fmt.Errorf("initialize Grant catalog: %w", e)
		}
	} else if cfg.Database.Rhiza.Learner == nil {
		if e = service.Bootstrap(ctx); e != nil {
			return fmt.Errorf("initialize Grant catalog: %w", e)
		}
	}
	apiHandler, err := mountVoterPartitionRoutes(ctx, api.New(service, false), store, cfg.Security.MasterKey)
	if err != nil {
		return err
	}
	publicHandler := store.WrapRecoveryProbe(apiHandler)
	runtimeHandler := store.RuntimeHandler()
	server := &http.Server{Addr: cfg.Server.BindAddr, Handler: publicHandler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	go func() { done <- server.Serve(public) }()
	servers = append(servers, server)
	if private != nil {
		runtimeServer := &http.Server{Handler: runtimeHandler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
		servers = append(servers, runtimeServer)
		go func() { done <- runtimeServer.Serve(private) }()
	}
	defer func() {
		for _, srv := range servers {
			_ = srv.Close()
		}
	}()
	stopPDPGRPC := func() {}
	if pdpListener != nil {
		stopPDPGRPC = pdpGRPC.start(pdpListener, service, done)
		defer stopPDPGRPC()
	}
	select {
	case e = <-done:
		if !errors.Is(e, http.ErrServerClosed) {
			return e
		}
	case <-ctx.Done():
		stopPDPGRPC()
		shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		var errs []error
		for _, srv := range servers {
			if err := srv.Shutdown(shutdown); err != nil {
				errs = append(errs, err)
			}
		}
		if err := errors.Join(errs...); err != nil {
			return fmt.Errorf("HTTP shutdown: %w", err)
		}
	}
	return nil
}
