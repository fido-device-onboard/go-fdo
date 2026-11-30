// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package fdo

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"github.com/fido-device-onboard/go-fdo/cbor"
	"github.com/fido-device-onboard/go-fdo/serviceinfo"
)

// devmodMsg is one devmod ServiceInfo message from the Device.
type devmodMsg struct {
	name string
	body any
}

func numModules(n int) devmodMsg { return devmodMsg{"nummodules", n} }

func modules(start, length int, names ...string) devmodMsg {
	return devmodMsg{"modules", serviceinfo.DevmodModulesChunk{Start: start, Len: length, Modules: names}}
}

// sendDevmod feeds msgs to a new devmod owner module and returns it with the
// error of the first message that failed, if any.
func sendDevmod(t *testing.T, msgs ...devmodMsg) (*devmodOwnerModule, error) {
	t.Helper()
	d := new(devmodOwnerModule)
	for _, msg := range msgs {
		body, err := cbor.Marshal(msg.body)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.HandleInfo(context.Background(), msg.name, bytes.NewReader(body)); err != nil {
			return d, err
		}
	}
	return d, nil
}

func TestDevmodModules(t *testing.T) {
	for _, tc := range []struct {
		name string
		msgs []devmodMsg
		want []string
	}{
		{"nummodules first", []devmodMsg{numModules(3), modules(0, 2, "a", "b"), modules(2, 1, "c")}, []string{"a", "b", "c"}},
		{"no nummodules", []devmodMsg{modules(0, 2, "a", "b"), modules(2, 1, "c")}, []string{"a", "b", "c"}},
		{"nummodules after modules keeps them", []devmodMsg{modules(0, 1, "a"), numModules(2), modules(1, 1, "b")}, []string{"a", "b"}},
		{"nummodules equal to modules received", []devmodMsg{modules(0, 2, "a", "b"), numModules(2)}, []string{"a", "b"}},
		{"more modules than announced", []devmodMsg{numModules(1), modules(0, 2, "a", "b")}, []string{"a", "b"}},
		{"start always 0 fills the next empty slot", []devmodMsg{numModules(3), modules(0, 1, "a"), modules(0, 2, "b", "c")}, []string{"a", "b", "c"}},
		// The chunk is moved to the first empty slot (index 1) and no longer
		// fits in the 2 slots announced: the list grows instead of the copy
		// running past its end.
		{"moved chunk grows the list", []devmodMsg{numModules(2), modules(0, 1, "a"), modules(0, 2, "b", "c")}, []string{"a", "b", "c"}},
		{"zero modules", []devmodMsg{modules(0, 0)}, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := sendDevmod(t, tc.msgs...)
			if err != nil {
				t.Fatal(err)
			}
			if d.Modules == nil || !slices.Equal(d.Modules, tc.want) {
				t.Fatalf("modules = %q, want %q", d.Modules, tc.want)
			}
		})
	}
}

// Invalid devmod module messages from a Device are rejected with an error;
// none may panic or size an allocation from unvalidated values.
func TestDevmodModulesInvalid(t *testing.T) {
	for _, tc := range []struct {
		name string
		msgs []devmodMsg
	}{
		{"negative start", []devmodMsg{modules(-1, 1, "a")}},
		{"huge negative start", []devmodMsg{modules(-1<<62, 1, "a")}},
		{"negative len", []devmodMsg{modules(0, -1)}},
		{"len does not match names", []devmodMsg{modules(0, 2, "a")}},
		{"huge len", []devmodMsg{modules(0, 1<<62, "a")}},
		{"start after the list", []devmodMsg{modules(1, 1, "a")}},
		{"huge start", []devmodMsg{numModules(2), modules(0, 2, "a", "b"), modules(1<<62, 1, "c")}},
		{"empty name", []devmodMsg{modules(0, 1, "")}},
		{"negative nummodules", []devmodMsg{numModules(-1)}},
		{"huge nummodules", []devmodMsg{numModules(maxDevmodModules + 1)}},
		{"nummodules fewer than received", []devmodMsg{modules(0, 2, "a", "b"), numModules(1)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := sendDevmod(t, tc.msgs...); err == nil {
				t.Fatal("invalid devmod messages were accepted")
			}
		})
	}
}
