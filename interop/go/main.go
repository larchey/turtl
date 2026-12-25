// A TLS 1.3 peer for turtl's hybrid interop test, using Go's own crypto/tls
// (Go 1.26 or later), an implementation independent of turtl.
//
//	go run . cert <dir>                    write a throwaway CA and certificate
//	go run . server <group> <dir>          serve one connection; print the port first
//	go run . client <group> <port> <dir>   connect once
//
// Only the named group is offered or accepted, so the handshake succeeds only
// if both sides agree on the hybrid key exchange. Each side sends a line and
// expects it echoed, then reports the group it negotiated.
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

var groups = map[string]tls.CurveID{
	"X25519MLKEM768":     tls.X25519MLKEM768,
	"SecP256r1MLKEM768":  tls.SecP256r1MLKEM768,
	"SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024,
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// writeCert writes a throwaway CA (ca.pem) and a localhost certificate it
// signed (cert.pem, key.pem).
func writeCert(dir string) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "turtl interop CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	check(err)
	ca, err = x509.ParseCertificate(caDER)
	check(err)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	check(err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	check(err)
	write := func(name, kind string, b []byte) {
		check(os.WriteFile(filepath.Join(dir, name),
			pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}), 0o600))
	}
	write("ca.pem", "CERTIFICATE", caDER)
	write("cert.pem", "CERTIFICATE", der)
	write("key.pem", "PRIVATE KEY", pkcs8)
}

func config(group, dir string) *tls.Config {
	id, ok := groups[group]
	if !ok {
		check(fmt.Errorf("unknown group %q", group))
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	check(err)
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	check(err)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		check(fmt.Errorf("no CA certificate"))
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{id},
		Certificates:     []tls.Certificate{cert},
		RootCAs:          roots,
		ServerName:       "localhost",
	}
}

// talk sends a line, reads one back, and checks the negotiated group.
func talk(conn *tls.Conn, cfg *tls.Config, server bool) {
	check(conn.Handshake())
	if got := conn.ConnectionState().CurveID; got != cfg.CurvePreferences[0] {
		check(fmt.Errorf("negotiated %v, want %v", got, cfg.CurvePreferences[0]))
	}
	r := bufio.NewReader(conn)
	if server {
		line, err := r.ReadString('\n')
		check(err)
		_, err = conn.Write([]byte(line))
		check(err)
	} else {
		_, err := conn.Write([]byte("hello from go\n"))
		check(err)
		line, err := r.ReadString('\n')
		check(err)
		if line != "hello from go\n" {
			check(fmt.Errorf("echo %q", line))
		}
	}
	fmt.Println("ok", conn.ConnectionState().CurveID)
}

func main() {
	if len(os.Args) < 3 {
		check(fmt.Errorf("usage: cert <dir> | server <group> <dir> | client <group> <port> <dir>"))
	}
	switch os.Args[1] {
	case "cert":
		writeCert(os.Args[2])
	case "server":
		cfg := config(os.Args[2], os.Args[3])
		ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
		check(err)
		fmt.Println(ln.Addr().(*net.TCPAddr).Port)
		conn, err := ln.Accept()
		check(err)
		check(conn.SetDeadline(time.Now().Add(30 * time.Second)))
		talk(conn.(*tls.Conn), cfg, true)
		conn.Close()
	case "client":
		cfg := config(os.Args[2], os.Args[4])
		conn, err := tls.Dial("tcp", "127.0.0.1:"+os.Args[3], cfg)
		check(err)
		check(conn.SetDeadline(time.Now().Add(30 * time.Second)))
		talk(conn, cfg, false)
		conn.Close()
	default:
		check(fmt.Errorf("unknown command %q", os.Args[1]))
	}
}
