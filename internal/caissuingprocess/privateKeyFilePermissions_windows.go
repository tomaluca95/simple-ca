//go:build windows

package caissuingprocess

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const privateKeyAclAdvice = `restrict it to its owner, e.g. icacls <file> /inheritance:r /grant:r "%USERNAME%:F"`

// processUser is the SID of the account this CA runs as.
func processUser() (*windows.SID, error) {
	token, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("reading the current user: %w", err)
	}
	return token.User.Sid, nil
}

// restrictPrivateKeyFile replaces the file's DACL with one that is protected
// from inheritance and holds a single entry: full access for the account this
// CA runs as. It runs on the temporary file before the key is written into it.
func restrictPrivateKeyFile(filename string) error {
	runAs, err := processUser()
	if err != nil {
		return err
	}
	onlyRunAs := windows.EXPLICIT_ACCESS{AccessPermissions: windows.GENERIC_ALL, AccessMode: windows.SET_ACCESS}
	onlyRunAs.Trustee.TrusteeForm = windows.TRUSTEE_IS_SID
	onlyRunAs.Trustee.TrusteeType = windows.TRUSTEE_IS_USER
	onlyRunAs.Trustee.TrusteeValue = windows.TrusteeValueFromSID(runAs)
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{onlyRunAs}, nil)
	if err == nil {
		// PROTECTED: the data directory's inheritable entries stay out.
		const what = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
		err = windows.SetNamedSecurityInfo(filename, windows.SE_FILE_OBJECT, what, nil, nil, acl, nil)
	}
	if err != nil {
		return fmt.Errorf("restricting the DACL of %s to %s: %w", filename, runAs, err)
	}
	return nil
}

// ensurePrivateKeyFilePermissions accepts a key file only when each entry of
// its DACL that grants anything names the file's owner or the account this CA
// runs as. Deny entries are harmless. A file without a DACL is open to
// everyone and is refused like any other grant to a stranger.
func ensurePrivateKeyFilePermissions(filename string) error {
	security, err := windows.GetNamedSecurityInfo(filename, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("reading the DACL of %s: %w", filename, err)
	}
	fileOwner, _, err := security.Owner()
	if err != nil {
		return fmt.Errorf("reading the owner of %s: %w", filename, err)
	}
	runAs, err := processUser()
	if err != nil {
		return err
	}
	acl, _, err := security.DACL()
	if err != nil || acl == nil {
		return fmt.Errorf("private key file %s has no DACL, which grants everyone access; %s", filename, privateKeyAclAdvice)
	}
	trusted := func(sid *windows.SID) bool { return sid.Equals(fileOwner) || sid.Equals(runAs) }
	for position := range uint32(acl.AceCount) {
		if err := checkKeyFileAce(acl, position, trusted); err != nil {
			return fmt.Errorf("private key file %s %w; %s", filename, err, privateKeyAclAdvice)
		}
	}
	return nil
}

// checkKeyFileAce looks at one DACL entry: a deny is fine, an allow must name
// a trusted SID, and any other kind of entry is not something a key file needs.
func checkKeyFileAce(acl *windows.ACL, position uint32, trusted func(*windows.SID) bool) error {
	var entry *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(acl, position, &entry); err != nil {
		return fmt.Errorf("has an unreadable DACL: %w", err)
	}
	switch entry.Header.AceType {
	case windows.ACCESS_DENIED_ACE_TYPE:
		return nil
	case windows.ACCESS_ALLOWED_ACE_TYPE:
		// Allow and deny entries share a layout: the SID starts at SidStart.
		grantee := (*windows.SID)(unsafe.Pointer(&entry.SidStart))
		if trusted(grantee) {
			return nil
		}
		return fmt.Errorf("grants access to %s", grantee.String())
	default:
		return fmt.Errorf("has a DACL entry of type %d this CA does not accept", entry.Header.AceType)
	}
}
