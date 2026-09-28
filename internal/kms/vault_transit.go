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
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	kmsTypeOpenBaoTransit = "openbao-transit"

	openBaoVaultAddress     = "vaultAddress"
	openBaoVaultAuthPath    = "vaultAuthPath"
	openBaoVaultRole        = "vaultRole"
	openBaoVaultNamespace   = "vaultNamespace"
	openBaoVaultTransitPath = "vaultTransitPath"
	openBaoVaultTransitKey  = "vaultTransitKey"
	openBaoVaultTokenPath   = "vaultTokenPath"
	openBaoVaultCAVerify    = "vaultCAVerify"
	openBaoVaultCAReference = "vaultCAFromSecret"

	openBaoRequiredCAVerify = "true"

	openBaoMaxResponseSize     = 1 << 20
	openBaoMaxJWTSize          = 1 << 20
	openBaoMaxConfigStringSize = 4 << 10
	openBaoMaxCAPEMSize        = 1 << 20

	// Ceph-CSI generated identifiers and DEKs are far smaller than these
	// bounds. The limits prevent caller-controlled values from creating
	// disproportionately large Transit requests or metadata entries.
	openBaoMaxVolumeIDSize   = 4 << 10
	openBaoMaxPlainDEKSize   = 64 << 10
	openBaoMaxCiphertextSize = 128 << 10
	openBaoRequestTimeout    = 30 * time.Second
)

var (
	_ EncryptionKMS = (*openBaoTransitKMS)(nil)
	_               = RegisterProvider(Provider{
		UniqueID:    kmsTypeOpenBaoTransit,
		Initializer: initOpenBaoTransitKMS,
	})

	errOpenBaoTransitDestroyed = errors.New("OpenBao Transit provider is destroyed")
	openBaoPathSegment         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	openBaoCiphertext          = regexp.MustCompile(`^vault:v[1-9]\d*:([A-Za-z0-9+/]+={0,2})$`)
)

// openBaoTransitKMS wraps DEKs using the OpenBao Transit API. Authentication
// state is deliberately lazy so that constructing (and destroying) the KMS
// does not depend on OpenBao or Kubernetes authentication being available.
type openBaoTransitKMS struct {
	address     *url.URL
	authPath    string
	role        string
	namespace   string
	transitPath string
	transitKey  string
	tokenPath   string

	client    *http.Client
	transport *http.Transport

	// tokenMu protects the authentication and lifecycle state. login lets
	// concurrent callers share an attempt that is independent of their contexts.
	tokenMu     sync.Mutex
	token       string
	tokenExpiry time.Time
	login       *openBaoLoginAttempt
	destroyed   bool
	lifetime    context.Context
	cancel      context.CancelFunc
}

type openBaoLoginAttempt struct {
	done chan struct{}
	err  error
}

func initOpenBaoTransitKMS(args ProviderInitArgs) (EncryptionKMS, error) {
	values, err := readOpenBaoTransitConfig(args.Config)
	if err != nil {
		return nil, err
	}
	address, err := validateOpenBaoTransitConfig(values)
	if err != nil {
		return nil, err
	}
	roots, err := openBaoTransitRoots(values, args.Secrets)
	if err != nil {
		return nil, err
	}

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    roots,
		},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   openBaoRequestTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			// In particular, never forward an OpenBao token to another URL.
			return http.ErrUseLastResponse
		},
	}

	lifetime, cancel := context.WithCancel(context.Background())

	return &openBaoTransitKMS{
		address:     address,
		authPath:    values[openBaoVaultAuthPath],
		role:        values[openBaoVaultRole],
		namespace:   values[openBaoVaultNamespace],
		transitPath: values[openBaoVaultTransitPath],
		transitKey:  values[openBaoVaultTransitKey],
		tokenPath:   values[openBaoVaultTokenPath],
		client:      client,
		transport:   transport,
		lifetime:    lifetime,
		cancel:      cancel,
	}, nil
}

func readOpenBaoTransitConfig(config map[string]any) (map[string]string, error) {
	keys := []string{
		kmsTypeKey, openBaoVaultAddress, openBaoVaultAuthPath, openBaoVaultRole,
		openBaoVaultNamespace, openBaoVaultTransitPath, openBaoVaultTransitKey,
		openBaoVaultTokenPath, openBaoVaultCAVerify, openBaoVaultCAReference,
	}
	allowed := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		allowed[key] = struct{}{}
	}
	unknown := make([]string, 0)
	for key := range config {
		if _, ok := allowed[key]; !ok {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) != 0 {
		sort.Strings(unknown)

		return nil, fmt.Errorf("unsupported option for KMS provider %q: %s", kmsTypeOpenBaoTransit, unknown[0])
	}

	values := make(map[string]string, len(keys))
	for _, key := range keys {
		value, ok := config[key]
		if !ok {
			return nil, fmt.Errorf("%w: %s", errConfigOptionMissing, key)
		}
		str, ok := value.(string)
		if !ok {
			return nil, fmt.Errorf("%w: expected string for %q, but got %T", errConfigOptionInvalid, key, value)
		}
		if len(str) > openBaoMaxConfigStringSize {
			return nil, fmt.Errorf("%w: %q must be at most %d bytes", errConfigOptionInvalid, key, openBaoMaxConfigStringSize)
		}
		if str == "" || str != strings.TrimSpace(str) {
			return nil, fmt.Errorf("%w: %q must be nonempty and have no surrounding whitespace", errConfigOptionInvalid, key)
		}
		values[key] = str
	}

	return values, nil
}

func validateOpenBaoTransitConfig(values map[string]string) (*url.URL, error) {
	if values[kmsTypeKey] != kmsTypeOpenBaoTransit {
		return nil, fmt.Errorf("%w: unexpected provider in %q", errConfigOptionInvalid, kmsTypeKey)
	}
	if values[openBaoVaultCAVerify] != openBaoRequiredCAVerify {
		return nil, fmt.Errorf("%w: %q must be true", errConfigOptionInvalid, openBaoVaultCAVerify)
	}

	address, err := validateOpenBaoAddress(values[openBaoVaultAddress])
	if err != nil {
		return nil, err
	}
	if err = validateOpenBaoAPIPath(values[openBaoVaultAuthPath]); err != nil {
		return nil, fmt.Errorf("%w: invalid %q", errConfigOptionInvalid, openBaoVaultAuthPath)
	}
	if err = validateOpenBaoMountPath(values[openBaoVaultTransitPath]); err != nil {
		return nil, fmt.Errorf("%w: invalid %q", errConfigOptionInvalid, openBaoVaultTransitPath)
	}
	if !openBaoPathSegment.MatchString(values[openBaoVaultTransitKey]) {
		return nil, fmt.Errorf("%w: invalid %q", errConfigOptionInvalid, openBaoVaultTransitKey)
	}
	if err = validateOpenBaoTokenPath(values[openBaoVaultTokenPath]); err != nil {
		return nil, fmt.Errorf("%w: invalid %q", errConfigOptionInvalid, openBaoVaultTokenPath)
	}
	if err = validateOpenBaoNamespace(values[openBaoVaultNamespace]); err != nil {
		return nil, fmt.Errorf("%w: invalid %q", errConfigOptionInvalid, openBaoVaultNamespace)
	}

	return address, nil
}

func openBaoTransitRoots(values, secrets map[string]string) (*x509.CertPool, error) {
	caPEM, ok := secrets[values[openBaoVaultCAReference]]
	if !ok || caPEM == "" {
		return nil, fmt.Errorf("%w: CA data referenced by %q", errConfigOptionMissing, openBaoVaultCAReference)
	}
	if len(caPEM) > openBaoMaxCAPEMSize {
		return nil, fmt.Errorf(
			"%w: CA data referenced by %q must be at most %d bytes",
			errConfigOptionInvalid,
			openBaoVaultCAReference,
			openBaoMaxCAPEMSize,
		)
	}
	roots, err := openBaoCertPool([]byte(caPEM))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid CA data referenced by %q", errConfigOptionInvalid, openBaoVaultCAReference)
	}

	return roots, nil
}

func validateOpenBaoAddress(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil ||
		u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" ||
		(u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("%w: %q must be an HTTPS origin", errConfigOptionInvalid, openBaoVaultAddress)
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, fmt.Errorf("%w: %q has an invalid port", errConfigOptionInvalid, openBaoVaultAddress)
	}
	if port := u.Port(); port != "" {
		numericPort, parseErr := strconv.ParseUint(port, 10, 16)
		if parseErr != nil || numericPort == 0 {
			return nil, fmt.Errorf("%w: %q has an invalid port", errConfigOptionInvalid, openBaoVaultAddress)
		}
	}
	u.Path = ""

	return u, nil
}

func validateOpenBaoAPIPath(value string) error {
	const authPrefix = "/v1/auth/"
	if !strings.HasPrefix(value, authPrefix) || path.Clean(value) != value ||
		strings.ContainsAny(value, `?#%\\`) || strings.Contains(value, "//") {
		return errors.New("unsafe authentication path")
	}
	segments := strings.Split(strings.TrimPrefix(value, authPrefix), "/")
	if len(segments) < 2 || segments[len(segments)-1] != "login" {
		return errors.New("authentication path must identify an auth mount login endpoint")
	}
	for _, segment := range segments {
		if !openBaoPathSegment.MatchString(segment) {
			return errors.New("unsafe authentication path segment")
		}
	}

	return nil
}

func validateOpenBaoMountPath(value string) error {
	if strings.HasPrefix(value, "/") || path.Clean(value) != value ||
		strings.ContainsAny(value, `?#%\\`) || strings.Contains(value, "//") {
		return errors.New("unsafe mount path")
	}
	for segment := range strings.SplitSeq(value, "/") {
		if !openBaoPathSegment.MatchString(segment) {
			return errors.New("unsafe mount path segment")
		}
	}

	return nil
}

func validateOpenBaoNamespace(value string) error {
	if err := validateOpenBaoMountPath(value); err != nil {
		return errors.New("unsafe namespace path")
	}
	if !validOpenBaoHeader(value) {
		return errors.New("namespace is unsafe for an HTTP header")
	}

	return nil
}

func validateOpenBaoTokenPath(value string) error {
	if !filepath.IsAbs(value) || filepath.Clean(value) != value || strings.ContainsRune(value, '\x00') {
		return errors.New("unsafe token path")
	}

	return nil
}

func validOpenBaoHeader(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}

	return true
}

func openBaoCertPool(data []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	remaining := bytes.TrimSpace(data)
	count := 0
	for len(remaining) != 0 {
		if !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("invalid CA PEM")
		}
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("invalid CA PEM")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA || !cert.BasicConstraintsValid {
			return nil, errors.New("invalid CA certificate")
		}
		pool.AddCert(cert)
		count++
		remaining = bytes.TrimSpace(rest)
	}
	if count == 0 {
		return nil, errors.New("no CA certificates")
	}

	return pool, nil
}

func (kms *openBaoTransitKMS) Destroy() {
	kms.tokenMu.Lock()
	if !kms.destroyed {
		kms.destroyed = true
		kms.token = ""
		kms.tokenExpiry = time.Time{}
		kms.cancel()
	}
	kms.tokenMu.Unlock()
	kms.transport.CloseIdleConnections()
}

func (kms *openBaoTransitKMS) RequiresDEKStore() DEKStoreType {
	return DEKStoreMetadata
}

func (kms *openBaoTransitKMS) GetSecret(_ context.Context, _ string) (string, error) {
	return "", ErrGetSecretUnsupported
}

func (kms *openBaoTransitKMS) EncryptDEK(ctx context.Context, volumeID, plainDEK string) (string, error) {
	if err := validateOpenBaoValue("volume ID", volumeID, openBaoMaxVolumeIDSize); err != nil {
		return "", err
	}
	if err := validateOpenBaoValue("plaintext DEK", plainDEK, openBaoMaxPlainDEKSize); err != nil {
		return "", err
	}

	ctx, cancel, err := kms.operationContext(ctx)
	if err != nil {
		return "", err
	}
	defer cancel()

	request := struct {
		Plaintext      string `json:"plaintext"`
		AssociatedData string `json:"associated_data"`
	}{
		Plaintext:      base64.StdEncoding.EncodeToString([]byte(plainDEK)),
		AssociatedData: base64.StdEncoding.EncodeToString([]byte(volumeID)),
	}
	var response struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	if err = kms.transit(ctx, "encrypt", request, &response); err != nil {
		return "", err
	}
	if !validOpenBaoCiphertext(response.Data.Ciphertext) {
		return "", errors.New("openbao encrypt response contained an invalid ciphertext")
	}

	return response.Data.Ciphertext, nil
}

func (kms *openBaoTransitKMS) DecryptDEK(ctx context.Context, volumeID, encryptedDEK string) (string, error) {
	if err := validateOpenBaoValue("volume ID", volumeID, openBaoMaxVolumeIDSize); err != nil {
		return "", err
	}
	if err := validateOpenBaoValue("ciphertext", encryptedDEK, openBaoMaxCiphertextSize); err != nil {
		return "", err
	}
	if !validOpenBaoCiphertext(encryptedDEK) {
		return "", errors.New("openbao decrypt input is not a valid Transit ciphertext")
	}

	ctx, cancel, err := kms.operationContext(ctx)
	if err != nil {
		return "", err
	}
	defer cancel()

	request := struct {
		Ciphertext     string `json:"ciphertext"`
		AssociatedData string `json:"associated_data"`
	}{
		Ciphertext:     encryptedDEK,
		AssociatedData: base64.StdEncoding.EncodeToString([]byte(volumeID)),
	}
	var response struct {
		Data struct {
			Plaintext *string `json:"plaintext"`
		} `json:"data"`
	}
	if err := kms.transit(ctx, "decrypt", request, &response); err != nil {
		return "", err
	}
	if response.Data.Plaintext == nil {
		return "", errors.New("openbao decrypt response did not contain plaintext")
	}
	plaintext, err := base64.StdEncoding.DecodeString(*response.Data.Plaintext)
	if err != nil || base64.StdEncoding.EncodeToString(plaintext) != *response.Data.Plaintext {
		return "", errors.New("openbao decrypt response contained invalid plaintext encoding")
	}
	if len(plaintext) == 0 || len(plaintext) > openBaoMaxPlainDEKSize {
		return "", errors.New("openbao decrypt response contained invalid plaintext size")
	}

	return string(plaintext), nil
}

// operationContext ties an operation to both its caller and the provider
// lifetime. Destroy cancels in-flight HTTP requests and prevents new ones.
func (kms *openBaoTransitKMS) operationContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	kms.tokenMu.Lock()
	if kms.destroyed {
		kms.tokenMu.Unlock()

		return nil, nil, errOpenBaoTransitDestroyed
	}
	lifetime := kms.lifetime
	kms.tokenMu.Unlock()

	operationCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(lifetime, cancel)

	return operationCtx, func() {
		stop()
		cancel()
	}, nil
}

func validateOpenBaoValue(name, value string, maximum int) error {
	if value == "" || len(value) > maximum {
		return fmt.Errorf("openbao %s must be nonempty and at most %d bytes", name, maximum)
	}

	return nil
}

func validOpenBaoCiphertext(ciphertext string) bool {
	if ciphertext == "" || len(ciphertext) > openBaoMaxCiphertextSize {
		return false
	}
	matches := openBaoCiphertext.FindStringSubmatch(ciphertext)
	if matches == nil {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(matches[1])

	return err == nil && len(decoded) != 0 && base64.StdEncoding.EncodeToString(decoded) == matches[1]
}

func (kms *openBaoTransitKMS) transit(ctx context.Context, operation string, body, result any) error {
	encoded, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("could not encode OpenBao %s request", operation)
	}
	token, err := kms.authToken(ctx)
	if err != nil {
		return err
	}
	status, err := kms.doJSON(ctx, kms.transitAPIPath(operation), encoded, token, result)
	if err != nil {
		return fmt.Errorf("openbao %s request failed: %w", operation, err)
	}
	if status != http.StatusUnauthorized && status != http.StatusForbidden {
		return openBaoStatusError(operation, status)
	}

	// Authorization failures can be caused by a revoked cached token. Retry
	// the Transit operation once, and only once, after obtaining a new token.
	kms.invalidateToken(token)
	token, err = kms.authToken(ctx)
	if err != nil {
		return err
	}
	status, err = kms.doJSON(ctx, kms.transitAPIPath(operation), encoded, token, result)
	if err != nil {
		return fmt.Errorf("openbao %s retry failed: %w", operation, err)
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		// Do not retain a token that the retry proved unusable. The operation
		// still stops here; a later operation may initiate a new login.
		kms.invalidateToken(token)
	}

	return openBaoStatusError(operation, status)
}

func openBaoStatusError(operation string, status int) error {
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		return fmt.Errorf("openbao %s request returned HTTP status %d", operation, status)
	}

	return nil
}

func (kms *openBaoTransitKMS) transitAPIPath(operation string) string {
	return "/v1/" + kms.transitPath + "/" + operation + "/" + kms.transitKey
}

func (kms *openBaoTransitKMS) invalidateToken(expected string) {
	kms.tokenMu.Lock()
	defer kms.tokenMu.Unlock()
	if kms.token == expected {
		kms.token = ""
		kms.tokenExpiry = time.Time{}
	}
}

func (kms *openBaoTransitKMS) authToken(ctx context.Context) (string, error) {
	for {
		if err := kms.authContextError(ctx); err != nil {
			return "", err
		}

		kms.tokenMu.Lock()
		if kms.destroyed {
			kms.tokenMu.Unlock()

			return "", errOpenBaoTransitDestroyed
		}
		if kms.token != "" && time.Now().Before(kms.tokenExpiry) {
			token := kms.token
			kms.tokenMu.Unlock()

			return token, nil
		}

		attempt := kms.login
		if attempt == nil {
			attempt = &openBaoLoginAttempt{done: make(chan struct{})}
			kms.login = attempt
			loginCtx, cancel := context.WithTimeout(kms.lifetime, openBaoRequestTimeout)
			go kms.runLogin(attempt, loginCtx, cancel)
		}
		kms.tokenMu.Unlock()

		select {
		case <-ctx.Done():
			return "", kms.authContextError(ctx)
		case <-kms.lifetime.Done():
			return "", errOpenBaoTransitDestroyed
		case <-attempt.done:
		}
		if err := kms.authContextError(ctx); err != nil {
			return "", err
		}
		if attempt.err != nil {
			return "", attempt.err
		}
	}
}

// runLogin completes a shared login using only the provider lifetime and its
// own timeout. In particular, cancellation of the caller that created the
// attempt cannot cancel authentication for other callers.
func (kms *openBaoTransitKMS) runLogin(
	attempt *openBaoLoginAttempt,
	ctx context.Context,
	cancel context.CancelFunc,
) {
	defer cancel()

	token, expiry, err := kms.loginRequest(ctx)
	kms.tokenMu.Lock()
	if kms.destroyed {
		err = errOpenBaoTransitDestroyed
	} else if err == nil {
		kms.token = token
		kms.tokenExpiry = expiry
	}
	attempt.err = err
	kms.login = nil
	close(attempt.done)
	kms.tokenMu.Unlock()
}

// authContextError preserves Destroy's lifecycle error when it caused an
// operation context to be canceled; otherwise it returns the caller's error.
func (kms *openBaoTransitKMS) authContextError(ctx context.Context) error {
	err := ctx.Err()
	if err == nil {
		return nil
	}
	kms.tokenMu.Lock()
	destroyed := kms.destroyed
	kms.tokenMu.Unlock()
	if destroyed {
		return errOpenBaoTransitDestroyed
	}

	return err
}

func (kms *openBaoTransitKMS) loginRequest(ctx context.Context) (string, time.Time, error) {
	jwt, err := readOpenBaoJWT(kms.tokenPath)
	if err != nil {
		return "", time.Time{}, errors.New("could not read OpenBao authentication JWT")
	}
	request := struct {
		Role string `json:"role"`
		JWT  string `json:"jwt"`
	}{Role: kms.role, JWT: jwt}
	encoded, err := json.Marshal(request)
	if err != nil {
		return "", time.Time{}, errors.New("could not encode OpenBao login request")
	}
	var response struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int64  `json:"lease_duration"`
		} `json:"auth"`
	}
	status, err := kms.doJSON(ctx, kms.authPath, encoded, "", &response)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("openbao login request failed: %w", err)
	}
	if err = openBaoStatusError("login", status); err != nil {
		return "", time.Time{}, err
	}
	if response.Auth.ClientToken == "" || response.Auth.ClientToken != strings.TrimSpace(response.Auth.ClientToken) ||
		!validOpenBaoHeader(response.Auth.ClientToken) || response.Auth.LeaseDuration <= 0 ||
		response.Auth.LeaseDuration > int64((time.Duration(1<<63-1))/time.Second) {
		return "", time.Time{}, errors.New("openbao login response contained invalid authentication data")
	}

	lease := time.Duration(response.Auth.LeaseDuration) * time.Second
	margin := min(lease/10, 30*time.Second)
	if margin <= 0 {
		margin = time.Nanosecond
	}

	return response.Auth.ClientToken, time.Now().Add(lease - margin), nil
}

func readOpenBaoJWT(filename string) (string, error) {
	// O_NONBLOCK is essential here: opening a FIFO for reading would otherwise
	// block before its descriptor can be rejected as non-regular.
	// #nosec:G304 -- the configured projected service-account token path is the intended input.
	file, err := os.OpenFile(filename, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", errors.New("could not open JWT file")
	}
	defer file.Close() //nolint:errcheck // a read error is more useful than a close error

	// Validate the descriptor that will be read, rather than the path before it
	// is opened. Projected service-account token paths may be symlinks, and can
	// be atomically replaced while the application is running.
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("JWT path is not a regular file")
	}
	if info.Size() > openBaoMaxJWTSize {
		return "", errors.New("invalid JWT file")
	}
	// O_NONBLOCK has served its purpose and its effect on regular files is not
	// specified by POSIX.
	if _, err = unix.FcntlInt(file.Fd(), unix.F_SETFL, 0); err != nil {
		return "", errors.New("could not prepare JWT file")
	}
	data, err := io.ReadAll(io.LimitReader(file, openBaoMaxJWTSize+1))
	if err != nil || len(data) > openBaoMaxJWTSize {
		return "", errors.New("invalid JWT file")
	}
	jwt := strings.TrimSpace(string(data))
	if jwt == "" {
		return "", errors.New("empty JWT file")
	}

	return jwt, nil
}

func (kms *openBaoTransitKMS) doJSON(
	ctx context.Context,
	apiPath string,
	body []byte,
	token string,
	result any,
) (int, error) {
	target := *kms.address
	target.Path = apiPath
	// #nosec:G107 -- the endpoint is a validated HTTPS OpenBao origin from trusted configuration.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return 0, errors.New("could not create OpenBao request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Vault-Namespace", kms.namespace)
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}

	resp, err := kms.client.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, ctxErr
		}

		return 0, errors.New("openbao HTTP request did not complete")
	}
	defer resp.Body.Close() //nolint:errcheck // the response has already been read or discarded
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		// Drain a small bounded amount to improve connection reuse without
		// retaining or exposing an error body.
		_, _ = io.Copy( //nolint:errcheck // Response body draining is best effort.
			io.Discard,
			io.LimitReader(resp.Body, openBaoMaxResponseSize),
		)

		return resp.StatusCode, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, openBaoMaxResponseSize+1))
	if err != nil {
		return resp.StatusCode, errors.New("could not read OpenBao response")
	}
	if len(data) > openBaoMaxResponseSize {
		return resp.StatusCode, errors.New("openbao response exceeded the size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err = decoder.Decode(result); err != nil {
		return resp.StatusCode, errors.New("openbao response was not valid JSON")
	}
	var extra any
	if err = decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return resp.StatusCode, errors.New("openbao response contained trailing data")
	}

	return resp.StatusCode, nil
}
