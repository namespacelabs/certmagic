// Copyright 2015 Matthew Holt
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package certmagic

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mholt/acmez/v2/acme"
)

func TestSaveCertResource(t *testing.T) {
	ctx := context.Background()

	am := &ACMEIssuer{CA: "https://example.com/acme/directory"}
	testConfig := &Config{
		Issuers:   []Issuer{am},
		Storage:   &FileStorage{Path: "./_testdata_tmp"},
		Logger:    defaultTestLogger,
		certCache: new(Cache),
	}
	am.config = testConfig

	testStorageDir := testConfig.Storage.(*FileStorage).Path
	defer func() {
		err := os.RemoveAll(testStorageDir)
		if err != nil {
			t.Fatalf("Could not remove temporary storage directory (%s): %v", testStorageDir, err)
		}
	}()

	domain := "example.com"
	certContents := "certificate"
	keyContents := "private key"

	cert := CertificateResource{
		SANs:           []string{domain},
		PrivateKeyPEM:  []byte(keyContents),
		CertificatePEM: []byte(certContents),
		IssuerData: mustJSON(acme.Certificate{
			URL: "https://example.com/cert",
		}),
		issuerKey: am.IssuerKey(),
	}

	err := testConfig.saveCertResource(ctx, am, cert)
	if err != nil {
		t.Fatalf("Expected no error, got: %v", err)
	}

	siteData, err := testConfig.loadCertResource(ctx, am, domain)
	if err != nil {
		t.Fatalf("Expected no error reading site, got: %v", err)
	}
	siteData.IssuerData = bytes.ReplaceAll(siteData.IssuerData, []byte("\t"), []byte(""))
	siteData.IssuerData = bytes.ReplaceAll(siteData.IssuerData, []byte("\n"), []byte(""))
	siteData.IssuerData = bytes.ReplaceAll(siteData.IssuerData, []byte(" "), []byte(""))
	if !reflect.DeepEqual(cert, siteData) {
		t.Errorf("Expected '%+v' to match '%+v'\n%s\n%s", cert.IssuerData, siteData.IssuerData, string(cert.IssuerData), string(siteData.IssuerData))
	}
}

func mustJSON(val any) []byte {
	result, err := json.Marshal(val)
	if err != nil {
		panic("marshaling JSON: " + err.Error())
	}
	return result
}

func TestTLSConfigKeyExchange(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		DNSNames:              []string{"localhost"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)

	for _, test := range []struct {
		name       string
		version    uint16
		group      tls.CurveID
		clientAuth tls.ClientAuthType
		clientCert []tls.Certificate
		wantError  string
	}{
		{name: "hybrid TLS 1.3", version: tls.VersionTLS13, group: tls.X25519MLKEM768},
		{name: "X25519 TLS 1.3", version: tls.VersionTLS13, group: tls.X25519},
		{name: "P256 TLS 1.3", version: tls.VersionTLS13, group: tls.CurveP256},
		{name: "X25519 TLS 1.2", version: tls.VersionTLS12, group: tls.X25519},
		{name: "hybrid mutual TLS", version: tls.VersionTLS13, group: tls.X25519MLKEM768, clientAuth: tls.RequireAndVerifyClientCert, clientCert: []tls.Certificate{cert}},
		{name: "missing client certificate", version: tls.VersionTLS13, group: tls.X25519MLKEM768, clientAuth: tls.RequireAndVerifyClientCert, wantError: "certificate required"},
		{name: "TLS 1.1 rejected", version: tls.VersionTLS11, group: tls.X25519, wantError: "protocol version not supported"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var cfg Config
			serverTLS := cfg.TLSConfig()
			serverTLS.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }
			serverTLS.ClientAuth = test.clientAuth
			serverTLS.ClientCAs = roots
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.TLS = serverTLS
			server.StartTLS()
			defer server.Close()

			transport := &http.Transport{TLSClientConfig: &tls.Config{
				RootCAs:          roots,
				ServerName:       "localhost",
				MinVersion:       test.version,
				MaxVersion:       test.version,
				CurvePreferences: []tls.CurveID{test.group},
				Certificates:     test.clientCert,
			}}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			resp, err := client.Get(server.URL)
			if test.wantError != "" {
				if err == nil {
					resp.Body.Close()
					t.Fatal("expected TLS rejection")
				}
				if !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("got %v; want %q", err, test.wantError)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent || resp.TLS.Version != test.version || resp.TLS.CurveID != test.group {
				t.Fatalf("got status %d, TLS %x, group %s; want status %d, TLS %x, group %s", resp.StatusCode, resp.TLS.Version, resp.TLS.CurveID, http.StatusNoContent, test.version, test.group)
			}
			t.Logf("verified TLS %x with %s and client auth %v", resp.TLS.Version, resp.TLS.CurveID, test.clientAuth)
		})
	}
}
