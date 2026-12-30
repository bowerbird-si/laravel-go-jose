package jose_test

import (
	"bytes"
	"context"
	jose "github.com/bowerbird-si/laravel-go-jose"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRemote(t *testing.T) {
	key, e := jose.Generate("one", "ES256", 256)
	if e != nil {
		t.Fatal(e)
	}
	set := jose.Set{key}
	data, e := set.PublicJSON()
	if e != nil {
		t.Fatal(e)
	}
	data = bytes.Replace(data, []byte("[{"), []byte(`[{"kty":"other"},{`), 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(data) }))
	defer server.Close()
	keys, e := jose.Fetch(context.Background(), server.Client(), server.URL, "ES256", false)
	if e != nil {
		t.Fatal(e)
	}
	k, e := keys.Select("one", "sig", "ES256")
	if e != nil {
		t.Fatal(e)
	}
	uri, e := k.ThumbprintURI()
	want, _ := key.ThumbprintURI()
	if e != nil || uri != want {
		t.Fatal("public thumbprint")
	}
	if len((jose.Set{k, k}).Analyze()) != 1 {
		t.Fatal("IDs")
	}
	if _, e = jose.Fetch(context.Background(), server.Client(), "http://invalid.example", "ES256", false); e == nil {
		t.Fatal("HTTP")
	}
	cert := server.Certificate()
	if cert == nil {
		t.Fatal("certificate")
	}
	certAlg := "RS256"
	if cert.PublicKeyAlgorithm.String() == "ECDSA" {
		certAlg = "ES256"
	}
	endpoint := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(cert.Raw) }))
	defer endpoint.Close()
	if _, e = jose.Fetch(context.Background(), endpoint.Client(), endpoint.URL, certAlg, true); e != nil {
		t.Fatal(e)
	}
}
