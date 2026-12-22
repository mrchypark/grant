package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mrchypark/grant/internal/api"
	"github.com/mrchypark/grant/internal/grant"
	"github.com/mrchypark/grant/internal/pdpserver"
)

func main() {
	if err := run(); err != nil {
		slog.Error("Grant learner stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := grant.ConfigFromEnv()
	if err != nil {
		return err
	}
	if cfg.Database.RuntimeMode != "replica" {
		return errors.New("grant-learner requires GRANT_RUNTIME_MODE=replica")
	}
	if cfg.Database.Replica.EnableObjectStore || cfg.Database.Replica.ObjStoreProvider != "" || cfg.Database.Rhiza.ObjStoreProvider != "" || cfg.Database.Replica.ObjStoreBucket != "" || cfg.Database.Rhiza.ObjStoreBucket != "" || cfg.Database.Replica.ObjStoreEndpoint != "" || cfg.Database.Rhiza.ObjStoreEndpoint != "" || cfg.Database.Replica.ObjStoreDir != "" || cfg.Database.Rhiza.ObjStoreDir != "" {
		return errors.New("grant-learner is peer-only and does not support object storage configuration")
	}
	pdpCfg, err := pdpserver.FromEnv(cfg.Database.RuntimeMode)
	if err != nil {
		return err
	}
	public, err := net.Listen("tcp", cfg.Server.BindAddr)
	if err != nil {
		return err
	}
	defer public.Close()

	pdpListener, err := pdpCfg.Listen()
	if err != nil {
		return err
	}
	if pdpListener != nil {
		defer pdpListener.Close()
	}

	store, err := grant.OpenStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()

	svc := grant.NewService(cfg, store)
	done := make(chan error, 2)
	stopGRPC := func() {}
	if pdpListener != nil {
		stopGRPC = pdpCfg.Start(pdpListener, svc, cfg.Security.AppAuthKey, done)
		defer stopGRPC()
	}

	server := &http.Server{
		Handler:           api.New(svc, true),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() { done <- server.Serve(public) }()

	select {
	case err := <-done:
		stopGRPC()
		shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		stopGRPC()
		shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
	return nil
}
