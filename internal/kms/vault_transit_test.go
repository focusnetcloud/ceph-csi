/*
Copyright 2026 The Ceph-CSI Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package kms

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const (
	testNamespace        = "storage/team-a"
	testRole             = "ceph-csi"
	testJWT              = "jwt-sensitive-sentinel"
	testToken            = "token-sensitive-sentinel"
	testPlainDEK         = "dek-sensitive-sentinel"
	testCiphertext       = "vault:v1:Y2lwaGVydGV4dA=="
	testVolumeID         = "csi-volume-sensitive-sentinel"
	testOpenBaoAuthPath  = "/v1/auth/kubernetes/login"
	testEncryptPath      = "/v1/transit/encrypt/volume-key"
	testCAVerifyDisabled = "false"
)

type doneObservedContext struct {
	context.Context
	doneObserved chan struct{}
	once         sync.Once
}

func (ctx *doneObservedContext) Done() <-chan struct{} {
	ctx.once.Do(func() { close(ctx.doneObserved) })

	return ctx.Context.Done()
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (fn roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func TestOpenBaoTransitRegistrationAndInterface(t *testing.T) {
	t.Parallel()

	provider, ok := kmsManager.lookupProvider(kmsTypeOpenBaoTransit)
	require.True(t, ok)
	require.Equal(t, "openbao-transit", provider.UniqueID)

	server, ca := newOpenBaoTLSServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("initialization unexpectedly made a network request")
	}))
	tokenPath := writeTestJWT(t, testJWT)
	instance, err := provider.Initializer(ProviderInitArgs{
		Config:  validOpenBaoConfig(server.URL, tokenPath),
		Secrets: map[string]string{"openbao-ca": ca},
	})
	require.NoError(t, err)
	var _ EncryptionKMS = instance
	require.Equal(t, DEKStoreMetadata, instance.RequiresDEKStore())
	secret, err := instance.GetSecret(t.Context(), testVolumeID)
	require.Empty(t, secret)
	require.ErrorIs(t, err, ErrGetSecretUnsupported)
	instance.Destroy()
}

func TestOpenBaoTransitStrictConfiguration(t *testing.T) {
	t.Parallel()

	server, ca := newOpenBaoTLSServer(t, http.NotFoundHandler())
	tokenPath := writeTestJWT(t, testJWT)
	base := validOpenBaoConfig(server.URL, tokenPath)

	tests := []struct {
		name    string
		mutate  func(map[string]any)
		secrets map[string]string
	}{
		{name: "missing option", mutate: func(c map[string]any) { delete(c, openBaoVaultRole) }},
		{name: "missing provider", mutate: func(c map[string]any) { delete(c, kmsTypeKey) }},
		{name: "wrong type", mutate: func(c map[string]any) { c[openBaoVaultRole] = true }},
		{name: "empty", mutate: func(c map[string]any) { c[openBaoVaultNamespace] = "" }},
		{name: "surrounding whitespace", mutate: func(c map[string]any) { c[openBaoVaultRole] = " role" }},
		{name: "unknown", mutate: func(c map[string]any) { c["vaultInsecure"] = openBaoRequiredCAVerify }},
		{name: "wrong provider type", mutate: func(c map[string]any) { c[kmsTypeKey] = 7 }},
		{name: "wrong provider", mutate: func(c map[string]any) { c[kmsTypeKey] = "vault" }},
		{name: "CA verification false", mutate: func(c map[string]any) {
			c[openBaoVaultCAVerify] = testCAVerifyDisabled
		}},
		{name: "plain HTTP", mutate: func(c map[string]any) { c[openBaoVaultAddress] = "http://127.0.0.1:8200" }},
		{name: "address credentials", mutate: func(c map[string]any) {
			c[openBaoVaultAddress] = "https://user@example.test"
		}},
		{name: "address base path", mutate: func(c map[string]any) { c[openBaoVaultAddress] = server.URL + "/base" }},
		{name: "address empty port", mutate: func(c map[string]any) { c[openBaoVaultAddress] = "https://example.test:" }},
		{name: "address zero port", mutate: func(c map[string]any) { c[openBaoVaultAddress] = "https://example.test:0" }},
		{name: "auth relative", mutate: func(c map[string]any) { c[openBaoVaultAuthPath] = "v1/auth/login" }},
		{name: "auth arbitrary API", mutate: func(c map[string]any) { c[openBaoVaultAuthPath] = "/v1/sys/health" }},
		{name: "auth mount missing", mutate: func(c map[string]any) { c[openBaoVaultAuthPath] = "/v1/auth/login" }},
		{name: "auth login suffix missing", mutate: func(c map[string]any) {
			c[openBaoVaultAuthPath] = "/v1/auth/kubernetes/token"
		}},
		{name: "auth traversal", mutate: func(c map[string]any) { c[openBaoVaultAuthPath] = "/v1/auth/../login" }},
		{name: "auth escaped traversal", mutate: func(c map[string]any) {
			c[openBaoVaultAuthPath] = "/v1/auth/%2e%2e/login"
		}},
		{name: "mount absolute", mutate: func(c map[string]any) { c[openBaoVaultTransitPath] = "/transit" }},
		{name: "mount traversal", mutate: func(c map[string]any) { c[openBaoVaultTransitPath] = "transit/../secret" }},
		{name: "unsafe key", mutate: func(c map[string]any) { c[openBaoVaultTransitKey] = "key/name" }},
		{name: "relative token path", mutate: func(c map[string]any) { c[openBaoVaultTokenPath] = "token" }},
		{name: "noncanonical token path", mutate: func(c map[string]any) {
			tokenDir := filepath.Dir(tokenPath)
			c[openBaoVaultTokenPath] = tokenDir + "/../" + filepath.Base(tokenDir) + "/" + filepath.Base(tokenPath)
		}},
		{name: "namespace absolute", mutate: func(c map[string]any) { c[openBaoVaultNamespace] = "/storage/team-a" }},
		{name: "namespace trailing slash", mutate: func(c map[string]any) { c[openBaoVaultNamespace] = "storage/team-a/" }},
		{name: "namespace empty segment", mutate: func(c map[string]any) { c[openBaoVaultNamespace] = "storage//team-a" }},
		{name: "namespace traversal", mutate: func(c map[string]any) { c[openBaoVaultNamespace] = "storage/../root" }},
		{name: "namespace encoded", mutate: func(c map[string]any) { c[openBaoVaultNamespace] = "storage%2froot" }},
		{name: "header injection", mutate: func(c map[string]any) { c[openBaoVaultNamespace] = "ns\r\nInjected: yes" }},
		{name: "missing CA secret", mutate: func(map[string]any) {}, secrets: map[string]string{}},
		{name: "malformed CA", mutate: func(map[string]any) {}, secrets: map[string]string{"openbao-ca": "not PEM"}},
		{name: "CA with untracked text", mutate: func(map[string]any) {}, secrets: map[string]string{
			"openbao-ca": "untracked text\n" + ca,
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			config := cloneOpenBaoConfig(base)
			tt.mutate(config)
			secrets := tt.secrets
			if secrets == nil {
				secrets = map[string]string{"openbao-ca": ca}
			}
			instance, err := initOpenBaoTransitKMS(ProviderInitArgs{Config: config, Secrets: secrets})
			require.Error(t, err)
			require.Nil(t, instance)
		})
	}
}

func TestOpenBaoTransitConfigurationSizeLimits(t *testing.T) {
	t.Parallel()

	server, ca := newOpenBaoTLSServer(t, http.NotFoundHandler())
	tokenPath := writeTestJWT(t, testJWT)
	base := validOpenBaoConfig(server.URL, tokenPath)
	oversized := strings.Repeat("x", openBaoMaxConfigStringSize+1)
	for key := range base {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			config := cloneOpenBaoConfig(base)
			config[key] = oversized
			instance, err := initOpenBaoTransitKMS(ProviderInitArgs{
				Config:  config,
				Secrets: map[string]string{"openbao-ca": ca},
			})
			require.ErrorIs(t, err, errConfigOptionInvalid)
			require.ErrorContains(t, err, "must be at most")
			require.Nil(t, instance)
		})
	}

	instance, err := initOpenBaoTransitKMS(ProviderInitArgs{
		Config: base,
		Secrets: map[string]string{
			"openbao-ca": strings.Repeat("x", openBaoMaxCAPEMSize+1),
		},
	})
	require.ErrorIs(t, err, errConfigOptionInvalid)
	require.ErrorContains(t, err, "must be at most")
	require.Nil(t, instance)
}

func TestOpenBaoTransitWorkflowTLSNamespaceAndAAD(t *testing.T) {
	t.Parallel()

	var loginCount atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, testNamespace, r.Header.Get("X-Vault-Namespace"))
		if assert.NotNil(t, r.TLS) {
			assert.GreaterOrEqual(t, r.TLS.Version, uint16(tls.VersionTLS12))
		}
		switch r.URL.Path {
		case testOpenBaoAuthPath:
			loginCount.Add(1)
			assert.Empty(t, r.Header.Get("X-Vault-Token"))
			var request struct {
				Role string `json:"role"`
				JWT  string `json:"jwt"`
			}
			decodeTestJSON(t, r, &request)
			assert.Equal(t, testRole, request.Role)
			assert.Equal(t, testJWT, request.JWT)
			writeTestJSON(t, w, map[string]any{"auth": map[string]any{"client_token": testToken, "lease_duration": 60}})
		case testEncryptPath:
			assert.Equal(t, testToken, r.Header.Get("X-Vault-Token"))
			var request struct {
				Plaintext      string `json:"plaintext"`
				AssociatedData string `json:"associated_data"`
			}
			decodeTestJSON(t, r, &request)
			assert.Equal(t, base64.StdEncoding.EncodeToString([]byte(testPlainDEK)), request.Plaintext)
			assert.Equal(t, base64.StdEncoding.EncodeToString([]byte(testVolumeID)), request.AssociatedData)
			writeTestJSON(t, w, map[string]any{"data": map[string]any{"ciphertext": testCiphertext}})
		case "/v1/transit/decrypt/volume-key":
			assert.Equal(t, testToken, r.Header.Get("X-Vault-Token"))
			var request struct {
				Ciphertext     string `json:"ciphertext"`
				AssociatedData string `json:"associated_data"`
			}
			decodeTestJSON(t, r, &request)
			assert.Equal(t, testCiphertext, request.Ciphertext)
			if request.AssociatedData != base64.StdEncoding.EncodeToString([]byte(testVolumeID)) {
				http.Error(w, "AAD mismatch "+testPlainDEK, http.StatusBadRequest)

				return
			}
			writeTestJSON(t, w, map[string]any{"data": map[string]any{
				"plaintext": base64.StdEncoding.EncodeToString([]byte(testPlainDEK)),
			}})
		default:
			http.NotFound(w, r)
		}
	})
	server, ca := newOpenBaoTLSServer(t, handler)
	instance := newTestOpenBaoKMS(t, server.URL, ca, writeTestJWT(t, testJWT))

	ciphertext, err := instance.EncryptDEK(t.Context(), testVolumeID, testPlainDEK)
	require.NoError(t, err)
	require.Equal(t, testCiphertext, ciphertext)
	plaintext, err := instance.DecryptDEK(t.Context(), testVolumeID, ciphertext)
	require.NoError(t, err)
	require.Equal(t, testPlainDEK, plaintext)
	require.Equal(t, int32(1), loginCount.Load(), "a valid token should be cached")

	plaintext, err = instance.DecryptDEK(t.Context(), "wrong-volume", ciphertext)
	require.Error(t, err)
	require.Empty(t, plaintext)
	assertNoSensitiveError(t, err)
}

func TestOpenBaoTransitAuthorizationRetry(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		permanent  bool
		wantErr    bool
		wantLogins int32
	}{
		{name: "revoked token succeeds after one relogin", wantLogins: 2},
		{name: "permanent authorization failure stops after retry", permanent: true, wantErr: true, wantLogins: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tokenPath := writeTestJWT(t, "first-jwt")
			var loginCount, transitCount atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case testOpenBaoAuthPath:
					count := loginCount.Add(1)
					var body map[string]string
					decodeTestJSON(t, r, &body)
					if count == 1 {
						assert.Equal(t, "first-jwt", body["jwt"])
						writeTestJSON(t, w, map[string]any{"auth": map[string]any{"client_token": "stale-token", "lease_duration": 60}})
					} else {
						assert.Equal(t, "second-jwt", body["jwt"], "JWT must be reread for login")
						writeTestJSON(t, w, map[string]any{"auth": map[string]any{"client_token": "fresh-token", "lease_duration": 60}})
					}
				case testEncryptPath:
					transitCount.Add(1)
					if r.Header.Get("X-Vault-Token") == "stale-token" {
						assert.NoError(t, os.WriteFile(tokenPath, []byte("second-jwt\n"), 0o600))
						w.WriteHeader(http.StatusUnauthorized)

						return
					}
					if tt.permanent {
						w.WriteHeader(http.StatusForbidden)

						return
					}
					writeTestJSON(t, w, map[string]any{"data": map[string]any{"ciphertext": testCiphertext}})
				default:
					http.NotFound(w, r)
				}
			})
			server, ca := newOpenBaoTLSServer(t, handler)
			instance := newTestOpenBaoKMS(t, server.URL, ca, tokenPath)
			_, err := instance.EncryptDEK(t.Context(), testVolumeID, testPlainDEK)
			if tt.wantErr {
				require.Error(t, err)
				assertNoSensitiveError(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tt.wantLogins, loginCount.Load())
			require.Equal(t, int32(2), transitCount.Load(), "Transit must be attempted exactly twice")
			if tt.permanent {
				instance.tokenMu.Lock()
				require.Empty(t, instance.token, "a permanently rejected token must not remain cached")
				instance.tokenMu.Unlock()
			}
		})
	}
}

func TestOpenBaoTransitConcurrentStaleTokenRefresh(t *testing.T) {
	t.Parallel()

	const callers = 12
	tokenPath := writeTestJWT(t, "initial-jwt")
	var loginCount, staleCount, transitCount atomic.Int32
	allStale := make(chan struct{})
	var closeAllStale sync.Once
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case testOpenBaoAuthPath:
			login := loginCount.Add(1)
			var body map[string]string
			decodeTestJSON(t, r, &body)
			if login == 1 {
				assert.Equal(t, "initial-jwt", body["jwt"])
				writeTestJSON(t, w, map[string]any{"auth": map[string]any{
					"client_token": "stale-token", "lease_duration": 60,
				}})

				return
			}
			assert.Equal(t, "rotated-jwt", body["jwt"])
			writeTestJSON(t, w, map[string]any{"auth": map[string]any{
				"client_token": "fresh-token", "lease_duration": 60,
			}})
		case testEncryptPath:
			transitCount.Add(1)
			if r.Header.Get("X-Vault-Token") == "stale-token" {
				if staleCount.Add(1) == callers {
					assert.NoError(t, os.WriteFile(tokenPath, []byte("rotated-jwt\n"), 0o600))
					closeAllStale.Do(func() { close(allStale) })
				}
				<-allStale
				w.WriteHeader(http.StatusUnauthorized)

				return
			}
			assert.Equal(t, "fresh-token", r.Header.Get("X-Vault-Token"))
			writeTestJSON(t, w, map[string]any{"data": map[string]any{"ciphertext": testCiphertext}})
		default:
			http.NotFound(w, r)
		}
	})
	server, ca := newOpenBaoTLSServer(t, handler)
	instance := newTestOpenBaoKMS(t, server.URL, ca, tokenPath)

	var group sync.WaitGroup
	errorsByCaller := make(chan error, callers)
	for range callers {
		group.Go(func() {
			_, err := instance.EncryptDEK(t.Context(), testVolumeID, testPlainDEK)
			errorsByCaller <- err
		})
	}
	group.Wait()
	close(errorsByCaller)
	for err := range errorsByCaller {
		require.NoError(t, err)
	}
	require.Equal(t, int32(2), loginCount.Load(), "stale concurrent callers must share one refresh")
	require.Equal(t, int32(callers), staleCount.Load())
	require.Equal(t, int32(callers*2), transitCount.Load())
}

func TestOpenBaoTransitCanceledLoginOwnerDoesNotCancelWaiter(t *testing.T) {
	t.Parallel()

	var loginCount atomic.Int32
	loginStarted := make(chan struct{})
	releaseLogin := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseLogin) }) }
	t.Cleanup(release)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case testOpenBaoAuthPath:
			loginCount.Add(1)
			close(loginStarted)
			<-releaseLogin
			writeTestJSON(t, w, map[string]any{"auth": map[string]any{
				"client_token": testToken, "lease_duration": 60,
			}})
		default:
			http.NotFound(w, r)
		}
	})
	server, ca := newOpenBaoTLSServer(t, handler)
	instance := newTestOpenBaoKMS(t, server.URL, ca, writeTestJWT(t, testJWT))

	ownerCtx, cancelOwner := context.WithCancel(t.Context())
	ownerDone := make(chan error, 1)
	go func() {
		_, err := instance.authToken(ownerCtx)
		ownerDone <- err
	}()
	<-loginStarted

	waiterCtx := &doneObservedContext{Context: t.Context(), doneObserved: make(chan struct{})}
	type tokenResult struct {
		token string
		err   error
	}
	waiterDone := make(chan tokenResult, 1)
	go func() {
		token, err := instance.authToken(waiterCtx)
		waiterDone <- tokenResult{token: token, err: err}
	}()
	<-waiterCtx.doneObserved

	cancelOwner()
	require.ErrorIs(t, <-ownerDone, context.Canceled)
	require.Equal(t, int32(1), loginCount.Load())

	release()
	result := <-waiterDone
	require.NoError(t, result.err)
	require.Equal(t, testToken, result.token)
	require.Equal(t, int32(1), loginCount.Load(), "owner cancellation must not restart login")
}

func TestOpenBaoTransitRepeatedCanceledCallersShareLogin(t *testing.T) {
	t.Parallel()

	const canceledCallers = 20
	var loginCount atomic.Int32
	loginStarted := make(chan struct{})
	releaseLogin := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseLogin) }) }
	t.Cleanup(release)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		loginCount.Add(1)
		close(loginStarted)
		<-releaseLogin
		writeTestJSON(t, w, map[string]any{"auth": map[string]any{
			"client_token": testToken, "lease_duration": 60,
		}})
	})
	server, ca := newOpenBaoTLSServer(t, handler)
	instance := newTestOpenBaoKMS(t, server.URL, ca, writeTestJWT(t, testJWT))

	type tokenResult struct {
		token string
		err   error
	}
	startCaller := func(ctx context.Context) <-chan tokenResult {
		done := make(chan tokenResult, 1)
		go func() {
			token, err := instance.authToken(ctx)
			done <- tokenResult{token: token, err: err}
		}()

		return done
	}

	firstCtx, cancelFirst := context.WithCancel(t.Context())
	firstDone := startCaller(firstCtx)
	<-loginStarted
	cancelFirst()
	firstResult := <-firstDone
	require.ErrorIs(t, firstResult.err, context.Canceled)
	require.Empty(t, firstResult.token)

	for range canceledCallers {
		callerCtx, cancelCaller := context.WithCancel(t.Context())
		observedCtx := &doneObservedContext{Context: callerCtx, doneObserved: make(chan struct{})}
		done := startCaller(observedCtx)
		<-observedCtx.doneObserved
		cancelCaller()
		result := <-done
		require.ErrorIs(t, result.err, context.Canceled)
		require.Empty(t, result.token)
	}

	waiterCtx := &doneObservedContext{Context: t.Context(), doneObserved: make(chan struct{})}
	waiterDone := startCaller(waiterCtx)
	<-waiterCtx.doneObserved
	require.Equal(t, int32(1), loginCount.Load(), "canceled callers must not amplify login attempts")

	release()
	result := <-waiterDone
	require.NoError(t, result.err)
	require.Equal(t, testToken, result.token)
	require.Equal(t, int32(1), loginCount.Load())
}

func TestOpenBaoTransitDestroyDuringLogin(t *testing.T) {
	t.Parallel()

	var loginCount atomic.Int32
	loginStarted := make(chan struct{})
	loginCanceled := make(chan struct{})
	server, ca := newOpenBaoTLSServer(t, http.NotFoundHandler())
	instance := newTestOpenBaoKMS(t, server.URL, ca, writeTestJWT(t, testJWT))
	instance.client.Transport = roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		loginCount.Add(1)
		close(loginStarted)
		<-request.Context().Done()
		close(loginCanceled)

		return nil, request.Context().Err()
	})

	type tokenResult struct {
		token string
		err   error
	}
	startCaller := func(ctx context.Context) <-chan tokenResult {
		done := make(chan tokenResult, 1)
		go func() {
			token, err := instance.authToken(ctx)
			done <- tokenResult{token: token, err: err}
		}()

		return done
	}

	ownerDone := startCaller(t.Context())
	<-loginStarted
	waiterCtx := &doneObservedContext{Context: t.Context(), doneObserved: make(chan struct{})}
	waiterDone := startCaller(waiterCtx)
	<-waiterCtx.doneObserved

	instance.Destroy()
	for _, done := range []<-chan tokenResult{ownerDone, waiterDone} {
		result := <-done
		require.ErrorIs(t, result.err, errOpenBaoTransitDestroyed)
		require.Empty(t, result.token)
	}
	<-loginCanceled
	require.Equal(t, int32(1), loginCount.Load())
}

func TestOpenBaoTransitDestroyCancelsInflightAndIsFinal(t *testing.T) {
	t.Parallel()

	transitStarted := make(chan struct{})
	releaseTransit := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == testOpenBaoAuthPath {
			writeTestJSON(t, w, map[string]any{"auth": map[string]any{
				"client_token": testToken, "lease_duration": 60,
			}})

			return
		}
		close(transitStarted)
		<-releaseTransit
	})
	server, ca := newOpenBaoTLSServer(t, handler)
	instance := newTestOpenBaoKMS(t, server.URL, ca, writeTestJWT(t, testJWT))

	done := make(chan error, 1)
	go func() {
		_, err := instance.EncryptDEK(t.Context(), testVolumeID, testPlainDEK)
		done <- err
	}()
	<-transitStarted
	instance.Destroy()
	close(releaseTransit)
	require.Error(t, <-done)
	instance.Destroy() // idempotent

	instance.tokenMu.Lock()
	require.Empty(t, instance.token)
	require.True(t, instance.destroyed)
	instance.tokenMu.Unlock()
	_, err := instance.EncryptDEK(t.Context(), testVolumeID, testPlainDEK)
	require.ErrorIs(t, err, errOpenBaoTransitDestroyed)
	_, err = instance.DecryptDEK(t.Context(), testVolumeID, testCiphertext)
	require.ErrorIs(t, err, errOpenBaoTransitDestroyed)
}

func TestOpenBaoTransitStrictResponsesAndLimits(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		loginResponse string
		transitBody   string
		status        int
		decrypt       bool
	}{
		{name: "missing login token", loginResponse: `{"auth":{"lease_duration":60}}`},
		{name: "zero login lease", loginResponse: `{"auth":{"client_token":"` + testToken + `","lease_duration":0}}`},
		{name: "fractional login lease", loginResponse: `{"auth":{"client_token":"` + testToken + `","lease_duration":1.5}}`},
		{name: "malformed login", loginResponse: `{` + testJWT},
		{name: "oversized login", loginResponse: strings.Repeat("x", openBaoMaxResponseSize+1)},
		{name: "malformed encrypt", transitBody: `{` + testPlainDEK},
		{name: "missing ciphertext", transitBody: `{"data":{}}`},
		{
			name:        "oversized ciphertext",
			transitBody: `{"data":{"ciphertext":"vault:v1:` + strings.Repeat("Y", openBaoMaxCiphertextSize) + `"}}`,
		},
		{name: "invalid ciphertext prefix", transitBody: `{"data":{"ciphertext":"not-vault:` + testPlainDEK + `"}}`},
		{name: "noncanonical ciphertext base64", transitBody: `{"data":{"ciphertext":"vault:v1:YQ"}}`},
		{name: "oversized response", transitBody: strings.Repeat("x", openBaoMaxResponseSize+1)},
		{name: "status body is hidden", transitBody: strings.Join([]string{
			testJWT, testToken, testPlainDEK, testCiphertext, testVolumeID,
			base64.StdEncoding.EncodeToString([]byte(testVolumeID)),
		}, " "), status: http.StatusInternalServerError},
		{
			name:        "oversized status body is bounded",
			transitBody: strings.Repeat(testPlainDEK, openBaoMaxResponseSize/len(testPlainDEK)+2),
			status:      http.StatusBadGateway,
		},
		{name: "missing decrypt plaintext", transitBody: `{"data":{}}`, decrypt: true},
		{name: "empty decrypt plaintext", transitBody: `{"data":{"plaintext":""}}`, decrypt: true},
		{
			name: "oversized decrypt plaintext",
			transitBody: `{"data":{"plaintext":"` + base64.StdEncoding.EncodeToString(
				[]byte(strings.Repeat("x", openBaoMaxPlainDEKSize+1)),
			) + `"}}`,
			decrypt: true,
		},
		{name: "invalid decrypt base64", transitBody: `{"data":{"plaintext":"%%%` + testPlainDEK + `"}}`, decrypt: true},
		{name: "trailing JSON", transitBody: `{"data":{"ciphertext":"` + testCiphertext + `"}} {}`, decrypt: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			loginResponse := tt.loginResponse
			if loginResponse == "" {
				loginResponse = `{"auth":{"client_token":"` + testToken + `","lease_duration":60}}`
			}
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == testOpenBaoAuthPath {
					_, writeErr := w.Write([]byte(loginResponse))
					assert.NoError(t, writeErr)

					return
				}
				if tt.status != 0 {
					w.WriteHeader(tt.status)
				}
				_, writeErr := w.Write([]byte(tt.transitBody))
				assert.NoError(t, writeErr)
			})
			server, ca := newOpenBaoTLSServer(t, handler)
			instance := newTestOpenBaoKMS(t, server.URL, ca, writeTestJWT(t, testJWT))
			var err error
			if tt.decrypt {
				_, err = instance.DecryptDEK(t.Context(), testVolumeID, testCiphertext)
			} else {
				_, err = instance.EncryptDEK(t.Context(), testVolumeID, testPlainDEK)
			}
			require.Error(t, err)
			assertNoSensitiveError(t, err)
		})
	}
}

func TestOpenBaoTransitCancellationAndTimeout(t *testing.T) {
	t.Parallel()

	started := make(chan struct{}, 1)
	release := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	server, ca := newOpenBaoTLSServer(t, handler)
	instance := newTestOpenBaoKMS(t, server.URL, ca, writeTestJWT(t, testJWT))

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := instance.EncryptDEK(ctx, testVolumeID, testPlainDEK)
		done <- err
	}()
	<-started
	cancel()
	err := <-done
	require.ErrorIs(t, err, context.Canceled)
	assertNoSensitiveError(t, err)

	instance.client.Timeout = 25 * time.Millisecond
	_, err = instance.EncryptDEK(t.Context(), testVolumeID, testPlainDEK)
	require.Error(t, err)
	assertNoSensitiveError(t, err)
	close(release)
}

func TestOpenBaoTransitWrongCAConcurrentLoginAndDestroy(t *testing.T) {
	t.Parallel()

	var loginCount atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == testOpenBaoAuthPath {
			loginCount.Add(1)
			writeTestJSON(t, w, map[string]any{"auth": map[string]any{"client_token": testToken, "lease_duration": 60}})

			return
		}
		writeTestJSON(t, w, map[string]any{"data": map[string]any{"ciphertext": testCiphertext}})
	})
	server, ca := newOpenBaoTLSServer(t, handler)
	unrelated, unrelatedCA := newOpenBaoTLSServer(t, http.NotFoundHandler())
	unrelated.Close()
	wrongCAInstance := newTestOpenBaoKMS(t, server.URL, unrelatedCA, writeTestJWT(t, testJWT))
	_, err := wrongCAInstance.EncryptDEK(t.Context(), testVolumeID, testPlainDEK)
	require.Error(t, err)
	assertNoSensitiveError(t, err)

	instance := newTestOpenBaoKMS(t, server.URL, ca, writeTestJWT(t, testJWT))
	const callers = 12
	var wg sync.WaitGroup
	errorsByCaller := make(chan error, callers)
	for range callers {
		wg.Go(func() {
			_, callErr := instance.EncryptDEK(t.Context(), testVolumeID, testPlainDEK)
			errorsByCaller <- callErr
		})
	}
	wg.Wait()
	close(errorsByCaller)
	for callErr := range errorsByCaller {
		require.NoError(t, callErr)
	}
	require.Equal(t, int32(1), loginCount.Load(), "concurrent callers should share one login")

	instance.Destroy()
	_, err = instance.EncryptDEK(t.Context(), testVolumeID, testPlainDEK)
	require.ErrorIs(t, err, errOpenBaoTransitDestroyed)
	require.Equal(t, int32(1), loginCount.Load(), "a destroyed provider must not authenticate again")
}

func TestOpenBaoTransitRejectsInvalidInputsWithoutNetwork(t *testing.T) {
	t.Parallel()

	server, ca := newOpenBaoTLSServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("invalid input unexpectedly caused a network request")
	}))
	instance := newTestOpenBaoKMS(t, server.URL, ca, writeTestJWT(t, testJWT))
	tests := []struct {
		name     string
		volumeID string
		value    string
		decrypt  bool
	}{
		{name: "empty encrypt volume ID", value: testPlainDEK},
		{name: "oversized encrypt volume ID", volumeID: strings.Repeat("v", openBaoMaxVolumeIDSize+1), value: testPlainDEK},
		{name: "empty plaintext", volumeID: testVolumeID},
		{name: "oversized plaintext", volumeID: testVolumeID, value: strings.Repeat("d", openBaoMaxPlainDEKSize+1)},
		{name: "empty decrypt volume ID", value: testCiphertext, decrypt: true},
		{
			name:     "oversized decrypt volume ID",
			volumeID: strings.Repeat("v", openBaoMaxVolumeIDSize+1),
			value:    testCiphertext,
			decrypt:  true,
		},
		{name: "empty ciphertext", volumeID: testVolumeID, decrypt: true},
		{
			name:     "oversized ciphertext",
			volumeID: testVolumeID,
			value:    strings.Repeat("c", openBaoMaxCiphertextSize+1),
			decrypt:  true,
		},
		{
			name:     "malformed ciphertext",
			volumeID: testVolumeID,
			value:    "vault:v1:not base64 " + testCiphertext,
			decrypt:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var err error
			if tt.decrypt {
				_, err = instance.DecryptDEK(t.Context(), tt.volumeID, tt.value)
			} else {
				_, err = instance.EncryptDEK(t.Context(), tt.volumeID, tt.value)
			}
			require.Error(t, err)
			assertNoSensitiveError(t, err)
		})
	}
}

func TestReadOpenBaoJWT(t *testing.T) {
	t.Parallel()

	t.Run("valid", func(t *testing.T) {
		t.Parallel()
		jwt, err := readOpenBaoJWT(writeTestJWT(t, testJWT))
		require.NoError(t, err)
		require.Equal(t, testJWT, jwt)
	})
	t.Run("projected symlink", func(t *testing.T) {
		t.Parallel()
		target := writeTestJWT(t, testJWT)
		link := filepath.Join(t.TempDir(), "token")
		require.NoError(t, os.Symlink(target, link))
		jwt, err := readOpenBaoJWT(link)
		require.NoError(t, err)
		require.Equal(t, testJWT, jwt)
	})

	tests := []struct {
		name    string
		content string
		path    func(*testing.T) string
	}{
		{name: "empty"},
		{name: "whitespace only", content: " \n\t"},
		{name: "oversized", content: strings.Repeat("x", openBaoMaxJWTSize+1)},
		{name: "directory", path: func(t *testing.T) string {
			t.Helper()

			return t.TempDir()
		}},
		{name: "FIFO", path: func(t *testing.T) string {
			t.Helper()
			filename := filepath.Join(t.TempDir(), "token-fifo")
			require.NoError(t, unix.Mkfifo(filename, 0o600))

			return filename
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var filename string
			if tt.path != nil {
				filename = tt.path(t)
			} else {
				filename = filepath.Join(t.TempDir(), "token")
				require.NoError(t, os.WriteFile(filename, []byte(tt.content), 0o600))
			}
			jwt, err := readOpenBaoJWT(filename)
			require.Error(t, err)
			require.Empty(t, jwt)
			require.NotContains(t, err.Error(), filename)
			require.NotContains(t, err.Error(), testJWT)
		})
	}
}

func validOpenBaoConfig(address, tokenPath string) map[string]any {
	return map[string]any{
		kmsTypeKey:              kmsTypeOpenBaoTransit,
		openBaoVaultAddress:     address,
		openBaoVaultAuthPath:    testOpenBaoAuthPath,
		openBaoVaultRole:        testRole,
		openBaoVaultNamespace:   testNamespace,
		openBaoVaultTransitPath: "transit",
		openBaoVaultTransitKey:  "volume-key",
		openBaoVaultTokenPath:   tokenPath,
		openBaoVaultCAVerify:    openBaoRequiredCAVerify,
		openBaoVaultCAReference: "openbao-ca",
	}
}

func cloneOpenBaoConfig(input map[string]any) map[string]any {
	output := make(map[string]any, len(input))
	maps.Copy(output, input)

	return output
}

func newTestOpenBaoKMS(t *testing.T, address, ca, tokenPath string) *openBaoTransitKMS {
	t.Helper()
	instance, err := initOpenBaoTransitKMS(ProviderInitArgs{
		Config:  validOpenBaoConfig(address, tokenPath),
		Secrets: map[string]string{"openbao-ca": ca},
	})
	require.NoError(t, err)
	kms, ok := instance.(*openBaoTransitKMS)
	require.True(t, ok)
	t.Cleanup(kms.Destroy)

	return kms
}

func writeTestJWT(t *testing.T, jwt string) string {
	t.Helper()
	filename := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(filename, []byte(jwt+"\n"), 0o600))

	return filename
}

func decodeTestJSON(t *testing.T, r *http.Request, output any) {
	t.Helper()
	require.Equal(t, http.MethodPost, r.Method)
	require.Equal(t, "application/json", r.Header.Get("Content-Type"))
	require.NoError(t, json.NewDecoder(r.Body).Decode(output))
}

func writeTestJSON(t *testing.T, w http.ResponseWriter, value any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	require.NoError(t, json.NewEncoder(w).Encode(value))
}

func assertNoSensitiveError(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	message := err.Error()
	for _, sensitive := range []string{
		testJWT, testToken, testPlainDEK, testCiphertext, testVolumeID,
		base64.StdEncoding.EncodeToString([]byte(testPlainDEK)),
		base64.StdEncoding.EncodeToString([]byte(testVolumeID)),
	} {
		require.NotContains(t, message, sensitive)
	}
}

func newOpenBaoTLSServer(t *testing.T, handler http.Handler) (*httptest.Server, string) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Ceph CSI OpenBao test CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	require.NoError(t, err)
	certificate, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	)
	require.NoError(t, err)

	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{certificate},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	return server, string(caPEM)
}

func TestOpenBaoHelpers(t *testing.T) {
	t.Parallel()

	require.True(t, validOpenBaoCiphertext(testCiphertext))
	require.False(t, validOpenBaoCiphertext("vault:v0:YQ=="))
	require.False(t, validOpenBaoCiphertext("vault:v01:YQ=="))
	require.False(t, validOpenBaoCiphertext("vault:v1:"))
	require.False(t, validOpenBaoCiphertext("vault:v1:YQ"))
	require.False(t, validOpenBaoCiphertext("vault:v1:YQ==="))
	require.False(t, validOpenBaoCiphertext("vault:v1:_w=="))
	require.NoError(t, validateOpenBaoAPIPath(testOpenBaoAuthPath))
	require.NoError(t, validateOpenBaoAPIPath("/v1/auth/team/kubernetes/login"))
	require.Error(t, validateOpenBaoAPIPath("/v1/a/../b"))
	require.Error(t, validateOpenBaoAPIPath("/v1/auth/login"))
	require.Error(t, validateOpenBaoMountPath("../transit"))
	require.NoError(t, validateOpenBaoNamespace("storage/team-a"))
	require.Error(t, validateOpenBaoNamespace("storage/../root"))
	require.False(t, validOpenBaoHeader("namespace\n"))

	_, err := openBaoCertPool([]byte("garbage"))
	require.Error(t, err)
}
