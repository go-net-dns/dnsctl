package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// maxTokenFile is the most that is read from a token file. dnsd's tokens are 64
// characters long, so a larger file is not a token.
const maxTokenFile = 4096

// readTokenFile returns the token that the file at path holds, or that stdin
// holds when path is "-". White space around the token is ignored. The errors
// never contain what was read, since it may be a secret.
func readTokenFile(path string, stdin io.Reader) (string, error) {
	in := stdin
	if path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return "", fmt.Errorf("--token-file: %w", err)
		}
		defer file.Close()
		in = file
	}
	content, err := io.ReadAll(io.LimitReader(in, maxTokenFile+1))
	if err != nil {
		return "", fmt.Errorf("--token-file: %w", err)
	}
	if len(content) > maxTokenFile {
		return "", fmt.Errorf("--token-file: more than %d bytes", maxTokenFile)
	}
	words := strings.Fields(string(content))
	if len(words) != 1 {
		return "", errors.New("--token-file: want one token and nothing else")
	}
	return words[0], nil
}
