/*
Copyright 2021 The Ceph-CSI Authors.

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
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func noinitKMS(args ProviderInitArgs) (EncryptionKMS, error) {
	return nil, nil
}

func TestRegisterProvider(t *testing.T) {
	t.Parallel()
	tests := []struct {
		provider Provider
		panics   bool
	}{{
		Provider{
			UniqueID: "incomplete-provider",
		},
		true,
	}, {
		Provider{
			UniqueID:    "initializer-only",
			Initializer: noinitKMS,
		},
		false,
	}}

	for _, test := range tests {
		provider := test.provider
		if test.panics {
			require.Panics(t, func() { RegisterProvider(provider) })
		} else {
			require.True(t, RegisterProvider(provider))
		}
	}
}

func TestProviderRegistryConcurrentAccess(t *testing.T) {
	t.Parallel()

	const providerCount = 64
	manager := kmsProviderList{providers: make(map[string]Provider)}
	start := make(chan struct{})
	errs := make(chan error, providerCount)
	var wg sync.WaitGroup
	for i := range providerCount {
		wg.Go(func() {
			<-start
			name := fmt.Sprintf("concurrent-provider-%d", i)
			manager.registerProvider(Provider{UniqueID: name, Initializer: noinitKMS})
			provider, ok := manager.lookupProvider(name)
			if !ok || provider.UniqueID != name {
				errs <- fmt.Errorf("provider %q was not registered", name)
			}
		})
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
}

func TestProviderInitializerRunsWithoutRegistryLock(t *testing.T) {
	t.Parallel()

	manager := kmsProviderList{providers: make(map[string]Provider)}
	manager.registerProvider(Provider{
		UniqueID: "outer-provider",
		Initializer: func(ProviderInitArgs) (EncryptionKMS, error) {
			manager.registerProvider(Provider{UniqueID: "inner-provider", Initializer: noinitKMS})

			return nil, nil
		},
	})

	done := make(chan error, 1)
	go func() {
		_, err := manager.buildKMS("", map[string]any{kmsTypeKey: "outer-provider"}, nil)
		done <- err
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("provider initializer was called while the registry lock was held")
	}
	_, ok := manager.lookupProvider("inner-provider")
	require.True(t, ok)
}

func TestGetDefaultKMSInitializerRunsWithoutRegistryLock(t *testing.T) {
	t.Parallel()

	manager := kmsProviderList{providers: make(map[string]Provider)}
	manager.registerProvider(Provider{
		UniqueID: DefaultKMSType,
		Initializer: func(ProviderInitArgs) (EncryptionKMS, error) {
			manager.registerProvider(Provider{UniqueID: "default-inner-provider", Initializer: noinitKMS})

			return nil, nil
		},
	})

	done := make(chan error, 1)
	go func() {
		_, err := manager.getDefaultKMS(nil)
		done <- err
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("default provider initializer was called while the registry lock was held")
	}
	_, ok := manager.lookupProvider("default-inner-provider")
	require.True(t, ok)
}
