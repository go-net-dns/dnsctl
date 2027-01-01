package client

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-net-dns/libdnsd"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// verify checks a signature the way dnsd does: the signature field is the base64
// of an SSH signature, which names its own algorithm.
func verify(signed, publicKey, signature string) error {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey))
	if err != nil {
		return fmt.Errorf("invalid public_key: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return fmt.Errorf("invalid signature encoding: %w", err)
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(raw, &sig); err != nil {
		return fmt.Errorf("invalid signature format: %w", err)
	}
	return pub.Verify([]byte(signed), &sig)
}

// What checkCommands sends, and startServer expects.
const (
	sentPayload = "zone \"example.com\" {}\n"
	sentFQDN    = "www.example.com"
	sentToken   = "a-token"
)

// startServer runs a gRPC server that answers dnsd's four calls, and refuses the
// ones whose content is not what checkCommands sends or whose signature does not
// verify.
func startServer(t *testing.T) string {
	t.Helper()
	answer := func(_ any, stream grpc.ServerStream) error {
		method, _ := grpc.MethodFromServerStream(stream)
		var signed, publicKey, signature string
		var resp any
		switch method {
		case "/dnsd.DynamicDNS/Submit":
			var req libdnsd.DynamicSubmitRequest
			if err := stream.RecvMsg(&req); err != nil {
				return err
			}
			if req.PayloadHCL != sentPayload {
				return status.Errorf(codes.InvalidArgument, "payload %q", req.PayloadHCL)
			}
			signed, publicKey, signature = req.PayloadHCL, req.PublicKey, req.Signature
			resp = &libdnsd.DynamicSubmitResponse{ID: "submitted"}
		case "/dnsd.ACMETokens/Create":
			var req libdnsd.AcmeTokenCreateRequest
			if err := stream.RecvMsg(&req); err != nil {
				return err
			}
			if req.FQDN != sentFQDN {
				return status.Errorf(codes.InvalidArgument, "name %q", req.FQDN)
			}
			signed = "acme-token-create:" + libdnsd.AcmeChallengeFQDN(req.FQDN)
			publicKey, signature = req.PublicKey, req.Signature
			resp = &libdnsd.AcmeTokenCreateResponse{Token: "created"}
		case "/dnsd.ACMETokens/Revoke":
			var req libdnsd.AcmeTokenRevokeRequest
			if err := stream.RecvMsg(&req); err != nil {
				return err
			}
			if req.Token != sentToken {
				return status.Errorf(codes.InvalidArgument, "token %q", req.Token)
			}
			signed = "acme-token-revoke:" + req.Token
			publicKey, signature = req.PublicKey, req.Signature
			resp = &libdnsd.AcmeTokenRevokeResponse{Revoked: true}
		case "/dnsd.ACMETokens/List":
			var req libdnsd.AcmeTokenListRequest
			if err := stream.RecvMsg(&req); err != nil {
				return err
			}
			signed = "acme-token-list"
			publicKey, signature = req.PublicKey, req.Signature
			resp = &libdnsd.AcmeTokenListResponse{Tokens: []libdnsd.ACMETokenEntry{{Token: "listed"}}}
		default:
			return status.Errorf(codes.Unimplemented, "unexpected method %s", method)
		}
		if err := verify(signed, publicKey, signature); err != nil {
			return status.Error(codes.Unauthenticated, err.Error())
		}
		return stream.SendMsg(resp)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(grpc.ForceServerCodec(jsonCodec{}), grpc.UnknownServiceHandler(answer))
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return listener.Addr().String()
}

// startAgent serves an ssh-agent that holds key, and points SSH_AUTH_SOCK at it.
func startAgent(t *testing.T, key crypto.PrivateKey) {
	t.Helper()
	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: key}); err != nil {
		t.Fatal(err)
	}
	// Not t.TempDir: a socket path is limited to about 100 bytes, and that
	// directory carries the name of the test.
	dir, err := os.MkdirTemp("", "agent")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = agent.ServeAgent(keyring, conn)
			}()
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", socket)
}

// Every command must send a signature that dnsd can read and verify, for both
// key types and both places a key can come from.
func TestCommandsSendSignaturesTheServerAccepts(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	target := startServer(t)

	for _, key := range []struct {
		name    string
		private crypto.PrivateKey
	}{{"ed25519", edKey}, {"rsa", rsaKey}} {
		t.Run(key.name+"/file", func(t *testing.T) {
			block, err := ssh.MarshalPrivateKey(key.private, "")
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "id")
			if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
				t.Fatal(err)
			}
			checkCommands(t, target, path, false)
		})
		t.Run(key.name+"/agent", func(t *testing.T) {
			startAgent(t, key.private)
			checkCommands(t, target, "", true)
		})
	}
}

func checkCommands(t *testing.T, target, keyPath string, useAgent bool) {
	t.Helper()
	submitted, err := SubmitDynamicPayload(target, sentPayload, keyPath, useAgent)
	if err != nil {
		t.Errorf("submit: %v", err)
	} else if submitted.ID != "submitted" {
		t.Errorf("submit: unexpected answer %+v", submitted)
	}
	created, err := CreateACMEToken(target, sentFQDN, keyPath, useAgent)
	if err != nil {
		t.Errorf("create: %v", err)
	} else if created.Token != "created" {
		t.Errorf("create: unexpected answer %+v", created)
	}
	listed, err := ListACMETokens(target, keyPath, useAgent)
	if err != nil {
		t.Errorf("list: %v", err)
	} else if len(listed.Tokens) != 1 || listed.Tokens[0].Token != "listed" {
		t.Errorf("list: unexpected answer %+v", listed)
	}
	revoked, err := RevokeACMEToken(target, sentToken, keyPath, useAgent)
	if err != nil {
		t.Errorf("revoke: %v", err)
	} else if !revoked.Revoked {
		t.Errorf("revoke: unexpected answer %+v", revoked)
	}
}
