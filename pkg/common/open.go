/*
 ** Licensed under the Apache License, Version 2.0 (the "License");
 ** you may not use this file except in compliance with the License.
 ** You may obtain a copy of the License at
 **
 **     http://www.apache.org/licenses/LICENSE-2.0
 **
 ** Unless required by applicable law or agreed to in writing, software
 ** distributed under the License is distributed on an "AS IS" BASIS,
 ** WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 ** See the License for the specific language governing permissions and
 ** limitations under the License.
 */

package common

import (
	"errors"
	"fmt"
	"io"

	"github.com/google/go-attestation/attest"
	"github.com/google/go-tpm/legacy/tpm2"
)

// deviceChannel is a TPM 2.0 command channel over a character device such as /dev/tpmrm1, opened the way
// go-attestation opens the default device (go-tpm's tpm2.OpenTPM, which frames commands and responses).
type deviceChannel struct {
	io.ReadWriteCloser
}

// MeasurementLog is not read through an explicitly chosen device: the plugin does not use the event log.
func (deviceChannel) MeasurementLog() ([]byte, error) {
	return nil, errors.New("measurement log not available for an explicit tpm_path")
}

// OpenTPM opens the system's default TPM when path is empty, or the TPM 2.0 character device at path
// (for example /dev/tpmrm1: a second TPM, or a vTPM proxy device backed by swtpm).
func OpenTPM(path string) (*attest.TPM, error) {
	if path == "" {
		return attest.OpenTPM(&attest.OpenConfig{})
	}
	f, err := tpm2.OpenTPM(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open tpm_path %q: %w", path, err)
	}
	tpm, err := attest.OpenTPM(&attest.OpenConfig{CommandChannel: deviceChannel{f}})
	if err != nil {
		f.Close()
		return nil, err
	}
	return tpm, nil
}
