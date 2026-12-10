// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/dellarb/quollcall/internal/server"
	"golang.org/x/term"
)

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func passwordHash() error {
	var password []byte
	var err error
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, "Password: ")
		password, err = term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
	} else {
		password, err = bufio.NewReader(io.LimitReader(os.Stdin, 1026)).ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			err = nil
		}
		password = bytes.TrimSuffix(password, []byte("\n"))
		password = bytes.TrimSuffix(password, []byte("\r"))
	}
	if err != nil {
		return errors.New("unable to read password")
	}
	defer clear(password)
	hash, err := server.HashPassword(password)
	if err != nil {
		return err
	}
	fmt.Println(hash)
	return nil
}

func healthcheck() error {
	host, port, err := net.SplitHostPort(env("QUOLLCALL_PUBLIC_ADDR", ":8080"))
	if err != nil {
		return errors.New("invalid public listen address")
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	client := http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return errors.New("public listener unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New("public listener unhealthy")
	}
	return nil
}

// adminHash returns the Argon2id hash that the admin login checks. A plain
// QUOLLCALL_ADMIN_PASSWORD is hashed here, once, at startup; only the hash is kept.
func adminHash() (string, error) {
	password, hash := os.Getenv("QUOLLCALL_ADMIN_PASSWORD"), os.Getenv("QUOLLCALL_ADMIN_HASH")
	switch {
	case password != "" && hash != "":
		return "", errors.New("set QUOLLCALL_ADMIN_PASSWORD or QUOLLCALL_ADMIN_HASH, not both")
	case password != "":
		out, err := server.HashPassword([]byte(password))
		if err != nil {
			return "", fmt.Errorf("QUOLLCALL_ADMIN_PASSWORD: %w", err)
		}
		return out, nil
	case hash != "":
		return hash, nil
	}
	return "", errors.New("set QUOLLCALL_ADMIN_PASSWORD (or QUOLLCALL_ADMIN_HASH)")
}

func run() error {
	if len(os.Args) > 1 {
		if len(os.Args) == 2 {
			switch os.Args[1] {
			case "hash-password":
				return passwordHash()
			case "healthcheck":
				return healthcheck()
			}
		}
		return errors.New("usage: quollcall [hash-password|healthcheck]")
	}
	if os.Getenv("QUOLLCALL_ADMIN_USER") == "" {
		return errors.New("set QUOLLCALL_ADMIN_USER and QUOLLCALL_ADMIN_PASSWORD")
	}
	hash, err := adminHash()
	if err != nil {
		return err
	}
	capacity, err := strconv.ParseInt(env("QUOLLCALL_CAPACITY_BYTES", "5000000000"), 10, 64)
	if err != nil || capacity < 1048576 {
		return errors.New("QUOLLCALL_CAPACITY_BYTES must be at least 1048576")
	}
	store, err := server.Open(env("QUOLLCALL_DB", "/data/telemetry.db"), capacity)
	if err != nil {
		return err
	}
	defer store.Close()
	var limits server.IngestLimits
	for _, setting := range []struct {
		name  string
		value *int
	}{
		{"QUOLLCALL_MAX_CONCURRENT", &limits.Concurrent},
		{"QUOLLCALL_MAX_REQUESTS_PER_MINUTE", &limits.RequestsPerMinute},
		{"QUOLLCALL_MAX_REGISTRATIONS_PER_HOUR", &limits.RegistrationsPerHour},
	} {
		if raw := os.Getenv(setting.name); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 {
				return fmt.Errorf("%s must be a positive integer", setting.name)
			}
			*setting.value = n
		}
	}
	proxies := os.Getenv("QUOLLCALL_TRUSTED_PROXIES")
	ingest, err := server.NewIngest(store, proxies, limits)
	if err != nil {
		return err
	}
	publicHandler := ingest.ServeHTTP
	switch env("QUOLLCALL_LOG_LEVEL", "off") {
	case "off":
	case "access":
		publicHandler = server.LogIngest(publicHandler, log.Default())
	default:
		return errors.New("QUOLLCALL_LOG_LEVEL must be off or access")
	}
	public := server.HTTP(env("QUOLLCALL_PUBLIC_ADDR", ":8080"), server.Public(publicHandler, store))
	admin, err := server.NewAdmin(store, os.Getenv("QUOLLCALL_ADMIN_USER"), hash, os.Getenv("QUOLLCALL_ADMIN_ORIGIN"), proxies)
	if err != nil {
		return err
	}
	if os.Getenv("QUOLLCALL_ADMIN_ORIGIN") == "" {
		log.Print("WARNING: QUOLLCALL_ADMIN_ORIGIN is not set; dashboard origin checks are disabled, HTTPS proxy cookies may lack Secure, and notification links use localhost")
	}
	notifications, err := server.NewNotifier(store, os.Getenv("QUOLLCALL_ADMIN_ORIGIN"))
	if err != nil {
		return err
	}
	defer notifications.Close()
	ingest.UseNotifier(notifications)
	maintenance, err := server.NewMaintenance(store, env("QUOLLCALL_BACKUPS", "/data/backups"))
	if err != nil {
		return err
	}
	defer maintenance.Close()
	if err := admin.UseOperations(maintenance, notifications, env("QUOLLCALL_PUBLIC_URL", "")); err != nil {
		return err
	}
	private := server.HTTP(env("QUOLLCALL_PRIVATE_ADDR", ":8081"), server.Private(admin))
	return serve(public, private)
}

func serve(public, private *http.Server) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pub, err := net.Listen("tcp", public.Addr)
	if err != nil {
		return err
	}
	defer pub.Close()
	priv, err := net.Listen("tcp", private.Addr)
	if err != nil {
		return err
	}
	defer priv.Close()
	errs := make(chan error, 2)
	go func() { errs <- public.Serve(pub) }()
	go func() { errs <- private.Serve(priv) }()
	select {
	case err = <-errs:
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	done := make(chan error, 2)
	go func() { done <- public.Shutdown(shutdown) }()
	go func() { done <- private.Shutdown(shutdown) }()
	return errors.Join(err, <-done, <-done)
}

func main() {
	log.SetFlags(0)
	if err := run(); err != nil {
		log.Fatal(fmt.Errorf("quollcall: %w", err))
	}
}
