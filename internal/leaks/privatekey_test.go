package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestReadablePrivateKey(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleReadableKey, `package p

import (
	"bytes"
	"encoding/pem"
	"os"
)

func direct(key, cert []byte) error {
	if err := os.WriteFile("cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), 0o644); err != nil {
		return err
	}
	return os.WriteFile("key.pem", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: key}), 0o644) // want "the code writes a private key to a file with a mode that lets all users read it"
}

func created(key []byte) error {
	file, err := os.Create("key.pem") // want "the code writes a private key"
	if err != nil {
		return err
	}
	defer file.Close()
	block := &pem.Block{Type: "PRIVATE KEY", Bytes: key}
	return pem.Encode(file, block)
}

func buffered(key []byte) error {
	buffer := new(bytes.Buffer)
	if err := pem.Encode(buffer, blockOf(key)); err != nil {
		return err
	}
	return os.WriteFile("key.pem", buffer.Bytes(), 0o644) // want "the code writes a private key"
}

func blockOf(key []byte) *pem.Block { return &pem.Block{Type: "EC PRIVATE KEY", Bytes: key} }

func private(key []byte) error {
	file, err := os.OpenFile("key.pem", os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := pem.Encode(file, blockOf(key)); err != nil {
		return err
	}
	return os.WriteFile("key2.pem", pem.EncodeToMemory(blockOf(key)), 0o600)
}

func changed(key []byte) error {
	file, err := os.Create("key.pem")
	if err != nil {
		return err
	}
	defer file.Close()
	if err := file.Chmod(0o600); err != nil {
		return err
	}
	return pem.Encode(file, blockOf(key))
}

func folder(key []byte) error {
	if err := os.MkdirAll("keys", 0o700); err != nil {
		return err
	}
	return os.WriteFile("keys/key.pem", pem.EncodeToMemory(blockOf(key)), 0o644)
}

func encrypted(key []byte) error {
	return os.WriteFile("key.pem", pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: key}), 0o644)
}

func written(key []byte) error {
	file, err := os.OpenFile("key.pem", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644) // want "the code writes a private key"
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = file.Write(pem.EncodeToMemory(blockOf(key)))
	return err
}

func existing(key []byte) error {
	file, err := os.OpenFile("key.pem", os.O_WRONLY|os.O_TRUNC, 0o644) // the mode has no effect
	if err != nil {
		return err
	}
	defer file.Close()
	return pem.Encode(file, blockOf(key))
}

func withPassword(key []byte) error {
	block := &pem.Block{Type: "RSA PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: key}
	return os.WriteFile("key.pem", pem.EncodeToMemory(block), 0o644)
}

func changedLater(key []byte) error {
	file, err := os.Create("key.pem")
	if err != nil {
		return err
	}
	defer func() {
		file.Chmod(0o600)
		file.Close()
	}()
	return pem.Encode(file, blockOf(key))
}
`)
}
