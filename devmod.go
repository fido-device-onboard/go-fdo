// SPDX-FileCopyrightText: (C) 2024 Intel Corporation
// SPDX-License-Identifier: Apache 2.0

package fdo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"

	"github.com/fido-device-onboard/go-fdo/cbor"
	"github.com/fido-device-onboard/go-fdo/serviceinfo"
)

// maxDevmodModules bounds devmod:nummodules, which sizes an allocation before
// any module name has been received.
const maxDevmodModules = 65535

type devmodOwnerModule struct {
	serviceinfo.Devmod
	Modules []string
}

func (d *devmodOwnerModule) HandleInfo(ctx context.Context, messageName string, messageBody io.Reader) error {
	switch messageName {
	case "active":
		var ignore bool
		return cbor.NewDecoder(messageBody).Decode(&ignore)
	case "nummodules":
		var numModules int
		if err := cbor.NewDecoder(messageBody).Decode(&numModules); err != nil {
			return err
		}
		// nummodules may arrive after (some of) the modules: keep the ones
		// already received. It may not be fewer than those.
		if numModules < len(d.Modules) || numModules > maxDevmodModules {
			return fmt.Errorf("invalid devmod nummodules %d (%d modules received)", numModules, len(d.Modules))
		}
		modules := make([]string, numModules)
		copy(modules, d.Modules)
		d.Modules = modules
		return nil
	case "modules":
		return d.parseModules(messageBody)
	}

	dm := reflect.ValueOf(&d.Devmod).Elem()
	for i := range dm.NumField() {
		tag := dm.Type().Field(i).Tag.Get("devmod")
		fieldMessageName, _, _ := strings.Cut(tag, ",")
		if fieldMessageName != messageName {
			continue
		}
		return cbor.NewDecoder(messageBody).Decode(dm.Field(i).Addr().Interface())
	}

	return fmt.Errorf("unknown devmod message name: %s", messageName)
}

func (d *devmodOwnerModule) parseModules(messageBody io.Reader) error {
	for {
		var chunk serviceinfo.DevmodModulesChunk
		if err := cbor.NewDecoder(messageBody).Decode(&chunk); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}

		// Validate the chunk before using any of its values. chunk.Len is
		// the number of names actually decoded, so it is bounded by the
		// message size.
		if chunk.Start < 0 || chunk.Len < 0 || len(chunk.Modules) != chunk.Len {
			return fmt.Errorf("invalid devmod module chunk")
		}
		if slices.Contains(chunk.Modules, "") {
			return fmt.Errorf("devmod sent an empty module name which is invalid")
		}

		// Handle implementations that don't use the first array item to
		// indicate the start index of the full module array to populate.
		if idx := slices.Index(d.Modules, ""); idx != -1 && chunk.Start != idx {
			chunk.Start = idx
		}

		// The chunk must continue the list without a gap. The list grows
		// when the chunk does not fit (nummodules not received yet, or the
		// Device sends more modules than it announced). If the FDO 2.0 spec
		// is made more clear, validate that start plus len is less than or
		// equal to numModules instead.
		if chunk.Start > len(d.Modules) {
			return fmt.Errorf("invalid devmod module chunk: start %d after %d modules", chunk.Start, len(d.Modules))
		}
		if end := chunk.Start + chunk.Len; end > len(d.Modules) || d.Modules == nil {
			modules := make([]string, end)
			copy(modules, d.Modules)
			d.Modules = modules
		}
		copy(d.Modules[chunk.Start:chunk.Start+chunk.Len], chunk.Modules)
	}
}

func (d *devmodOwnerModule) ProduceInfo(_ context.Context, _ *serviceinfo.Producer) (bool, bool, error) {
	if d.Modules == nil || slices.Contains(d.Modules, "") {
		return false, false, nil
	}

	// Validate required fields were sent
	if err := d.Validate(); err != nil {
		return false, false, err
	}

	return false, true, nil
}
