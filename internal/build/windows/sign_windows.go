// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

type providerSigner struct {
	Size           uint32
	VerifiedAt     windows.Filetime
	CertificateN   uint32
	Certificates   *providerCertificate
	SignerType     uint32
	SignerInfo     uintptr
	Error          uint32
	CounterSignerN uint32
	CounterSigners uintptr
	Chain          uintptr
}

type providerCertificate struct {
	Size        uint32
	Certificate *windows.CertContext
}

func verifySignature(file, expectedSubject string) error {
	wintrust := windows.NewLazySystemDLL("wintrust.dll")
	info := windows.WinTrustFileInfo{FilePath: windows.StringToUTF16Ptr(file)}
	info.Size = uint32(unsafe.Sizeof(info))
	data := windows.WinTrustData{
		UIChoice: 2, UnionChoice: 1, StateAction: 1,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&info),
	}
	data.Size = uint32(unsafe.Sizeof(data))
	action := windows.GUID{Data1: 0x00aac56b, Data2: 0xcd44, Data3: 0x11d0, Data4: [8]byte{0x8c, 0xc2, 0, 0xc0, 0x4f, 0xc2, 0x95, 0xee}}
	trust, _, _ := wintrust.NewProc("WinVerifyTrust").Call(0, uintptr(unsafe.Pointer(&action)), uintptr(unsafe.Pointer(&data)))
	defer func() {
		data.StateAction = 2
		_, _, _ = wintrust.NewProc("WinVerifyTrust").Call(0, uintptr(unsafe.Pointer(&action)), uintptr(unsafe.Pointer(&data)))
	}()
	if int32(trust) != 0 {
		return fmt.Errorf("authenticode trust verification failed: 0x%x", trust)
	}
	provider, _, _ := wintrust.NewProc("WTHelperProvDataFromStateData").Call(uintptr(data.StateData))
	signerPtr, _, _ := wintrust.NewProc("WTHelperGetProvSignerFromChain").Call(provider, 0, 0, 0)
	if signerPtr == 0 {
		return fmt.Errorf("authenticode signer missing")
	}
	signer := (*providerSigner)(unsafe.Pointer(signerPtr))
	if signer.CertificateN == 0 || signer.Certificates == nil || signer.CounterSignerN == 0 {
		return fmt.Errorf("authenticode certificate or trusted timestamp missing")
	}
	cert := signer.Certificates.Certificate
	if cert == nil || cert.CertInfo == nil {
		return fmt.Errorf("authenticode certificate information missing")
	}
	crypt := windows.NewLazySystemDLL("crypt32.dll").NewProc("CertNameToStrW")
	args := []uintptr{uintptr(cert.EncodingType), uintptr(unsafe.Pointer(&cert.CertInfo.Subject)), 3 | 0x02000000, 0, 0}
	length, _, _ := crypt.Call(args...)
	if length == 0 {
		return fmt.Errorf("cannot read Authenticode publisher")
	}
	buf := make([]uint16, length)
	args[3], args[4] = uintptr(unsafe.Pointer(&buf[0])), length
	_, _, _ = crypt.Call(args...)
	subject := windows.UTF16ToString(buf)
	runtime.KeepAlive(cert)
	if subject != expectedSubject {
		return fmt.Errorf("authenticode publisher %q does not match configured %q", subject, expectedSubject)
	}
	return nil
}
