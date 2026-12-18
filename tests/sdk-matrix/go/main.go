package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

const defaultScope = "https://storage.azure.com/.default"

func decodeJWTPart(segment string) (map[string]any, error) {
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if out == nil {
		return nil, fmt.Errorf("JWT segment did not decode to a JSON object")
	}
	return out, nil
}

func sanitize(text string) string {
	secret := os.Getenv("IDENTITY_HEADER")
	if secret != "" {
		return strings.ReplaceAll(text, secret, "<redacted>")
	}
	return text
}

func emit(payload map[string]any) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to marshal JSON output: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(encoded))
}

func fail(scope, errorType string, err error) {
	emit(map[string]any{
		"ok":         false,
		"sdk":        "go",
		"scope":      scope,
		"error_type": errorType,
		"error":      sanitize(err.Error()),
	})
	os.Exit(1)
}

func main() {
	scope := os.Getenv("AZUNIVERSE_SCOPE")
	if strings.TrimSpace(scope) == "" {
		scope = defaultScope
	}

	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		fail(scope, fmt.Sprintf("%T", err), err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	tok, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{scope}})
	if err != nil {
		fail(scope, fmt.Sprintf("%T", err), err)
	}

	parts := strings.Split(tok.Token, ".")
	if len(parts) != 3 {
		fail(scope, "ValueError", fmt.Errorf("expected 3-segment JWT, got %d segment(s)", len(parts)))
	}

	header, err := decodeJWTPart(parts[0])
	if err != nil {
		fail(scope, fmt.Sprintf("%T", err), err)
	}
	claims, err := decodeJWTPart(parts[1])
	if err != nil {
		fail(scope, fmt.Sprintf("%T", err), err)
	}

	sum := sha256.Sum256([]byte(tok.Token))
	emit(map[string]any{
		"ok":           true,
		"sdk":          "go",
		"scope":        scope,
		"token_sha256": hex.EncodeToString(sum[:]),
		"header":       header,
		"claims":       claims,
		"expires_on":   tok.ExpiresOn.Unix(),
	})
}
