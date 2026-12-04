// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package fsim

import (
	"testing"

	"github.com/fido-device-onboard/go-fdo/cbor"
)

// Regression: the owner sent the credential type in place of the credential ID (field -1)
// and read the device's fields with ID/type swapped; CBOR integers decode as int64/uint64,
// which `.(int)` assertions missed.
func TestCredentialIDAndTypeFields(t *testing.T) {
	p := ProvisionedCredential{ID: "admin-password", Type: CredentialTypePassword}
	if p.id() != "admin-password" || p.credType() != CredentialTypePassword {
		t.Fatalf("got id=%q type=%d", p.id(), p.credType())
	}
	legacy := ProvisionedCredential{CredentialID: CredentialTypeSecret}
	if legacy.id() != "credential-2" || legacy.credType() != CredentialTypeSecret {
		t.Fatalf("legacy: got id=%q type=%d", legacy.id(), legacy.credType())
	}

	// Round-trip the begin fields through CBOR the way they travel on the wire.
	raw, err := cbor.Marshal(map[int]any{-1: "device-mtls-cert", -2: CredentialTypeX509Cert})
	if err != nil {
		t.Fatal(err)
	}
	var got map[int]any
	if err := cbor.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if id := credentialIDField(got[-1]); id != "device-mtls-cert" {
		t.Errorf("id field: %q", id)
	}
	if typ := credentialTypeField(got[-2], 0); typ != CredentialTypeX509Cert {
		t.Errorf("type field: %d (decoded as %T)", typ, got[-2])
	}
	if typ := credentialTypeField("ssh_public_key", 0); typ != CredentialTypeSSHPublicKey {
		t.Errorf("type name: %d", typ)
	}
	if id := credentialIDField(uint64(7)); id != "credential-7" {
		t.Errorf("numeric id: %q", id)
	}
}
