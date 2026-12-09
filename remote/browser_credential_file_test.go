package remote

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBrowserApplicationCredentialFileIsPrivateAndExclusive(t *testing.T) {
	directory := t.TempDir()
	credentialPath := filepath.Join(directory, "browser-credential")
	if err := os.WriteFile(credentialPath, []byte("target-browser-credential\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	credential, err := resolveBrowserApplicationCredential(Config{BrowserApplicationCredentialFile: credentialPath})
	if err != nil || credential != "target-browser-credential" {
		t.Fatalf("credential=%q error=%v", credential, err)
	}
	if _, err := resolveBrowserApplicationCredential(Config{
		BrowserApplicationCredential: "direct", BrowserApplicationCredentialFile: credentialPath,
	}); err == nil {
		t.Fatal("multiple browser credential sources were accepted")
	}
	if err := os.Chmod(credentialPath, 0o604); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveBrowserApplicationCredential(Config{BrowserApplicationCredentialFile: credentialPath}); err == nil {
		t.Fatal("world-readable browser credential was accepted")
	}
}
