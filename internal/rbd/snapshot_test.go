/*
Copyright 2025 The Ceph-CSI Authors.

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

package rbd

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/ceph/ceph-csi/internal/kms"
	"github.com/ceph/ceph-csi/internal/rbd/types"
	"github.com/ceph/ceph-csi/internal/util"
)

type destroyTrackingKMS struct {
	destroyed bool
}

func (tracker *destroyTrackingKMS) Destroy() {
	tracker.destroyed = true
}

func (tracker *destroyTrackingKMS) RequiresDEKStore() kms.DEKStoreType {
	return kms.DEKStoreIntegrated
}

func (tracker *destroyTrackingKMS) EncryptDEK(_ context.Context, _, plainDEK string) (string, error) {
	return plainDEK, nil
}

func (tracker *destroyTrackingKMS) DecryptDEK(_ context.Context, _, encryptedDEK string) (string, error) {
	return encryptedDEK, nil
}

func (tracker *destroyTrackingKMS) GetSecret(_ context.Context, _ string) (string, error) {
	return "", nil
}

func (tracker *destroyTrackingKMS) StoreDEK(_ context.Context, _, _ string) error {
	return nil
}

func (tracker *destroyTrackingKMS) FetchDEK(_ context.Context, _ string) (string, error) {
	return "", nil
}

func (tracker *destroyTrackingKMS) RemoveDEK(_ context.Context, _ string) error {
	return nil
}

func TestToCSISnapshot(t *testing.T) {
	t.Parallel()
	now := time.Now()
	tests := []struct {
		name    string
		rs      *rbdSnapshot
		wantErr bool
	}{
		{
			name: "all attributes set",
			rs: &rbdSnapshot{
				rbdImage: rbdImage{
					VolID:     "0001-unique-snapshot-id",
					CreatedAt: &now,
				},
				SourceVolumeID: "0001-unique-volume-id",
			},
			wantErr: false,
		},
		{
			name: "missing volume-id",
			rs: &rbdSnapshot{
				rbdImage: rbdImage{
					VolID:     "",
					CreatedAt: &now,
				},
				SourceVolumeID: "0001-unique-volume-id",
			},
			wantErr: true,
		},
		{
			name: "missing source-volume-id",
			rs: &rbdSnapshot{
				rbdImage: rbdImage{
					VolID:     "0001-unique-snapshot-id",
					CreatedAt: &now,
				},
				SourceVolumeID: "",
			},
			wantErr: true,
		},
		{
			name: "missing creation-time",
			rs: &rbdSnapshot{
				rbdImage: rbdImage{
					VolID:     "0001-unique-snapshot-id",
					CreatedAt: nil,
				},
				SourceVolumeID: "0001-unique-volume-id",
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := tt.rs.ToCSI(t.Context()); (err != nil) != tt.wantErr {
				t.Errorf("ToCSI() error = %v, unrecogniswantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestSnapshotToVolumeWithoutEncryptionDoesNotDestroySnapshotKMS(t *testing.T) {
	t.Parallel()

	blockKMS := &destroyTrackingKMS{}
	blockEncryption, err := util.NewVolumeEncryption("block", blockKMS, nil)
	if err != nil {
		t.Fatalf("failed to configure block encryption: %v", err)
	}
	fileKMS := &destroyTrackingKMS{}
	fileEncryption, err := util.NewVolumeEncryption("file", fileKMS, nil)
	if err != nil {
		t.Fatalf("failed to configure file encryption: %v", err)
	}
	snapshot := &rbdSnapshot{rbdImage: rbdImage{
		blockEncryption: blockEncryption,
		fileEncryption:  fileEncryption,
	}}

	volume := snapshot.toVolumeWithoutEncryption()
	volume.Destroy(t.Context())
	if blockKMS.destroyed || fileKMS.destroyed {
		t.Fatal("destroying metadata-only volume destroyed snapshot KMS")
	}

	snapshot.Destroy(t.Context())
	if !blockKMS.destroyed || !fileKMS.destroyed {
		t.Fatal("destroying snapshot did not destroy its KMS")
	}
}

func Test_rbdSnapFromSnapshot(t *testing.T) {
	t.Parallel()
	type args struct {
		snap types.Snapshot
	}

	// Create test data
	validRbdSnap := &rbdSnapshot{
		rbdImage: rbdImage{
			VolID:     "testVolID",
			Pool:      "testPool",
			ClusterID: "testClusterID",
		},
	}

	// Mock types.Snapshot that's not an rbdSnapshot
	mockSnap := struct{ types.Snapshot }{}

	tests := []struct {
		name    string
		args    args
		want    *rbdSnapshot
		wantErr bool
	}{
		{
			name: "valid rbdSnapshot",
			args: args{
				snap: validRbdSnap,
			},
			want:    validRbdSnap,
			wantErr: false,
		},
		{
			name: "nil snapshot",
			args: args{
				snap: nil,
			},
			want:    nil,
			wantErr: true,
		},
		{
			name: "invalid snapshot type",
			args: args{
				snap: &mockSnap,
			},
			want:    nil,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := rbdSnapFromSnapshot(tt.args.snap)
			if (err != nil) != tt.wantErr {
				t.Errorf("rbdSnapFromSnapshot() error = %v, wantErr %v", err, tt.wantErr)

				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("rbdSnapFromSnapshot() = %v, want %v", got, tt.want)
			}
		})
	}
}
