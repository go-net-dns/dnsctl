package cmd

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/go-net-dns/libdnsd"
	"github.com/spf13/pflag"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc"
)

type jsonCodec struct{}

func (jsonCodec) Name() string                       { return "json" }
func (jsonCodec) Marshal(v any) ([]byte, error)      { return json.Marshal(v) }
func (jsonCodec) Unmarshal(data []byte, v any) error { return json.Unmarshal(data, v) }

// startRevokeServer answers every call as a revocation, and sends the token it
// was given on the returned channel.
func startRevokeServer(t *testing.T) (port string, tokens chan string) {
	t.Helper()
	tokens = make(chan string, 1)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(grpc.ForceServerCodec(jsonCodec{}), grpc.UnknownServiceHandler(
		func(_ any, stream grpc.ServerStream) error {
			var req libdnsd.AcmeTokenRevokeRequest
			if err := stream.RecvMsg(&req); err != nil {
				return err
			}
			tokens <- req.Token
			return stream.SendMsg(&libdnsd.AcmeTokenRevokeResponse{Revoked: true})
		}))
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	_, port, err = net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port, tokens
}

// run executes dnsctl with args, then gives every flag it set its default back:
// the commands are shared by all the tests.
func run(t *testing.T, stdin io.Reader, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	rootCmd.SetArgs(args)
	rootCmd.SetIn(stdin)
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	defer func() {
		found, _, err := rootCmd.Find(args)
		if err != nil {
			t.Fatal(err)
		}
		found.Flags().Visit(func(f *pflag.Flag) {
			if err := f.Value.Set(f.DefValue); err != nil {
				t.Fatal(err)
			}
			f.Changed = false
		})
	}()
	err := rootCmd.Execute()
	return out.String(), err
}

func TestRevokeReadsTheTokenFromAFile(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	key, file, config := filepath.Join(dir, "id"), filepath.Join(dir, "token"), filepath.Join(dir, "dnsctl.hcl")
	for path, content := range map[string][]byte{
		key: pem.EncodeToMemory(block), file: []byte("from-the-file\n"), config: nil,
	} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	port, tokens := startRevokeServer(t)

	for _, c := range []struct {
		name, want string
		args       []string
	}{
		{"file", "from-the-file", []string{"--token-file", file}},
		{"stdin", "from-stdin", []string{"--token-file", "-"}},
		{"argument", "from-the-argument", []string{"--token", "from-the-argument"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			args := append([]string{"acme", "token", "revoke", "--config", config,
				"--grpc-addr", "127.0.0.1", "--grpc-port", port, "--ssh-key", key}, c.args...)
			out, err := run(t, strings.NewReader("from-stdin\n"), args...)
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if got := <-tokens; got != c.want {
				t.Errorf("the server was asked to revoke %q, want %q", got, c.want)
			}
			if out != "token revoked\n" {
				t.Errorf("printed %q", out)
			}
		})
	}
}

func TestRevokeRefusesTwoTokens(t *testing.T) {
	_, err := run(t, strings.NewReader("b"), "acme", "token", "revoke", "--token", "a", "--token-file", "-")
	if err == nil || !strings.Contains(err.Error(), "none of the others can be") {
		t.Errorf("got %v, want a refusal of the two flags together", err)
	}
}

func TestRevokeStopsOnAnUnreadableTokenFile(t *testing.T) {
	_, err := run(t, strings.NewReader(""), "acme", "token", "revoke", "--token-file", filepath.Join(t.TempDir(), "absent"))
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("got %v, want the missing file", err)
	}
}

func TestReadTokenFile(t *testing.T) {
	longest := strings.Repeat("x", maxTokenFile)
	for _, c := range []struct{ name, content, want, err string }{
		{"plain", "secret", "secret", ""},
		{"white space around", "\n secret\r\n", "secret", ""},
		{"longest", longest, longest, ""},
		{"too long", longest + "x", "", "--token-file: more than 4096 bytes"},
		{"empty", "", "", "--token-file: want one token and nothing else"},
		{"blank", " \n", "", "--token-file: want one token and nothing else"},
		{"output of create", "token: secret\nfqdn:  example.com.\n", "", "--token-file: want one token and nothing else"},
	} {
		t.Run(c.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panic: %v, want error %q", r, c.err)
				}
			}()
			got, err := readTokenFile("-", strings.NewReader(c.content))
			if got != c.want {
				t.Errorf("got %d bytes, want %d", len(got), len(c.want))
			}
			if c.err == "" && err != nil || c.err != "" && (err == nil || err.Error() != c.err) {
				t.Errorf("got error %v, want %q", err, c.err)
			}
		})
	}

	broken := errors.New("broken")
	if _, err := readTokenFile("-", iotest.ErrReader(broken)); !errors.Is(err, broken) {
		t.Errorf("got %v, want the read error", err)
	}
}
