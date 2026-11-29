/*
 ** Copyright 2019 Bloomberg Finance L.P.
 **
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

package main

import (
	"errors"
	"flag"
	"fmt"
	"log"

	"github.com/bloomberg/spire-tpm-plugin/pkg/common"
	"github.com/google/go-attestation/attest"
)

func main() {
	tpmPath := flag.String("tpm-path", "", "TPM 2.0 character device, for example /dev/tpmrm1 (default: the system's TPM)")
	verbose := flag.Bool("verbose", false, "also print the EK certificate or public key")
	flag.Parse()
	tpm, err := common.OpenTPM(*tpmPath)
	if err != nil {
		log.Fatalln(err)
	}
	defer tpm.Close()

	tpmPubHash, err := getTpmPubHash(tpm)
	if err != nil {
		log.Fatalln(err)
	}
	if *verbose {
		if err = printTpmVerboseDetails(tpm); err != nil {
			log.Fatalln(err)
		}

	}
	fmt.Println(tpmPubHash)
}

func getTpmPubHash(tpm *attest.TPM) (string, error) {
	eks, err := tpm.EKs()
	if err != nil {
		return "", err
	}

	if len(eks) == 0 {
		return "", errors.New("no EK available")
	}

	ek := &eks[0]
	hashEncoded, err := common.GetPubHash(ek)
	if err != nil {
		return "", err
	}

	return hashEncoded, nil
}

func printTpmVerboseDetails(tpm *attest.TPM) error {
	eks, err := tpm.EKs()
	if err != nil {
		return err
	}

	for i, ek := range eks {
		b, e := common.EncodeEK(&ek)
		if e == nil {
			fmt.Printf("EndorsementKey[%d]:\n%v\n", i, string(b))
		}

	}
	return nil
}
