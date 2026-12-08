//go:build windows

package outfile

import (
	"strings"

	"golang.org/x/sys/windows"
)

// protect gives path an explicit, protected access list that grants the
// current user full control and nobody else anything: Windows ignores POSIX
// mode bits, and a new file would otherwise inherit its folder's entries. A
// folder's entry is inherited by what is created inside it.
func protect(path string, dir bool) error {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	inherit := uint32(windows.NO_INHERITANCE)
	if dir {
		inherit = windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_ALL,
		AccessMode:        windows.SET_ACCESS,
		Inheritance:       inherit,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(u.User.Sid),
		},
	}}, nil)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

// Describe returns path's access list in SDDL, for test failure messages.
func Describe(path string) string {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err.Error()
	}
	u, _ := windows.GetCurrentProcessToken().GetTokenUser()
	who := ""
	if u != nil {
		who = " user " + u.User.Sid.String()
	}
	return sd.String() + who
}

// Private reports whether path's access list is protected from inheritance
// and holds exactly one entry, for the current user.
func Private(path string) (bool, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false, err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	sddl := sd.String() // e.g. D:PAI(A;;FA;;;S-1-5-21-...)
	dacl, ok := strings.CutPrefix(sddl, "D:")
	if !ok {
		return false, nil
	}
	flags, aces, _ := strings.Cut(dacl, "(")
	return strings.Contains(flags, "P") && strings.Count(dacl, "(") == 1 &&
		strings.Contains(aces, ";"+u.User.Sid.String()+")"), nil
}
