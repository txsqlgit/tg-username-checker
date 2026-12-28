package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/k3bit/tg-username-checker/internal/fragment"
	"github.com/k3bit/tg-username-checker/internal/model"
	"github.com/k3bit/tg-username-checker/internal/proxies"
	"github.com/k3bit/tg-username-checker/internal/scanner"
	"github.com/k3bit/tg-username-checker/internal/server"
	"github.com/k3bit/tg-username-checker/internal/storage"
)

func main() {
	isCodespaces := strings.EqualFold(os.Getenv("CODESPACES"), "true") ||
		strings.TrimSpace(os.Getenv("CODESPACE_NAME")) != ""
	defaultHost := "127.0.0.1"
	if isCodespaces {
		defaultHost = "0.0.0.0"
	}

	explicitHost := strings.TrimSpace(os.Getenv("HOST"))
	host := explicitHost
	if host == "" {
		host = defaultHost
	}
	port := envOrDefault("PORT", "8000")
	dataDir := envOrDefault("DATA_DIR", "data")
	exportDir := envOrDefault("EXPORT_DIR", "exports")

	dbPath := filepath.Join(dataDir, "history.db")
	store, err := storage.Open(dbPath)
	if err != nil {
		log.Fatalf("open sqlite (%s): %v", dbPath, err)
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			log.Printf("sqlite close warning: %v", closeErr)
		}
	}()

	exporter, err := storage.NewExporter(exportDir)
	if err != nil {
		log.Fatalf("init exporter (%s): %v", exportDir, err)
	}

	proxyMgr := proxies.NewManager(fragment.NewHTTPClient)
	hub := server.NewSSEHub()

	engine := scanner.NewEngine(scanner.Options{
		Store:         store,
		Exporter:      exporter,
		ProxyMgr:      proxyMgr,
		BaseURL:       fragment.DefaultBaseURL,
		TmeBaseURL:    fragment.DefaultTmeBaseURL,
		NFTBaseURL:    fragment.DefaultNFTBaseURL,
		PeerBaseURL:   fragment.DefaultBaseURL,
		ClientFactory: fragment.NewHTTPClient,
		Callbacks: scanner.Callbacks{
			OnResult: func(res model.CheckResult) {
				hub.Broadcast("result", res)
			},
			OnStats: func(st model.ScanStats) {
				hub.Broadcast("stats", st)
			},
			OnProxyStats: func(ps model.ProxyStats) {
				hub.Broadcast("proxy_stats", ps)
			},
			OnCleared: func(deleted int64, st model.ScanStats) {
				hub.Broadcast("cleared", map[string]any{"deleted": deleted, "stats": st})
			},
			OnLog: func(entry model.LogEntry) {
				hub.Broadcast("log", entry)
			},
		},
	})

	var allowedHosts []string
	if explicitHost != "" && explicitHost != "0.0.0.0" && explicitHost != "::" {
		allowedHosts = append(allowedHosts, explicitHost)
	}

	srv := server.New(server.Options{
		Store:        store,
		Exporter:     exporter,
		ProxyMgr:     proxyMgr,
		Engine:       engine,
		Hub:          hub,
		AllowedHosts: allowedHosts,
	})

	addr := net.JoinHostPort(host, port)
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	displayHost := host
	if displayHost == "0.0.0.0" || displayHost == "::" || displayHost == "" {
		displayHost = "localhost"
	}
	fmt.Printf("TG Username Checker listening on http://%s:%s (bound on %s)\n", displayHost, port, addr)
	fmt.Printf("SQLite: %s | Exports: %s\n", dbPath, exportDir)

	errCh := make(chan error, 1)
	go func() {
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	select {
	case err := <-errCh:
		if err != nil {
			log.Fatalf("server error: %v", err)
		}
	case sig := <-sigCh:
		log.Printf("received signal %s, shutting down...", sig)
		engine.Stop()
		hub.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(ctx); err != nil {
			log.Printf("http shutdown warning: %v", err)
		}
	}
}

func envOrDefault(key, fallback string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	return v
}
