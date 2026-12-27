//go:build windows

package outfile

import (
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ownerOnly returns security attributes for a new file or folder: an
// explicit access list, protected from inheritance, that grants the current
// user full control and nobody else anything. Windows ignores POSIX mode
// bits, and an object created without this would carry its folder's entries
// until they were replaced, long enough for another account to open it. A
// folder's entry is inherited by what is created inside it.
func ownerOnly(dir bool) (*windows.SecurityAttributes, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	inherit := ""
	if dir {
		inherit = "OICI"
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;" + inherit + ";FA;;;" + u.User.Sid.String() + ")")
	if err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return sa, nil
}

// winPath is path as the Windows API takes it, with the long-path prefix
// where the name would pass MAX_PATH.
func winPath(path string) (*uint16, error) {
	if abs, err := filepath.Abs(path); err == nil && len(abs) >= 240 && !strings.HasPrefix(abs, `\\`) {
		path = `\\?\` + abs
	}
	return windows.UTF16PtrFromString(path)
}

// mkdirPrivate creates one folder with the owner-only access list in force
// from the instant it exists.
func mkdirPrivate(path string) error {
	sa, err := ownerOnly(true)
	if err != nil {
		return err
	}
	p, err := winPath(path)
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(p, sa); err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	return nil
}

// createPrivate creates a new file with the owner-only access list in force
// from the instant it exists. CREATE_NEW fails on anything already at the
// name, a link included, and nothing else can open the file until it is
// closed.
func createPrivate(path string) (*os.File, error) {
	sa, err := ownerOnly(false)
	if err != nil {
		return nil, err
	}
	p, err := winPath(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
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
// and every entry in it is for the current user.
func Private(path string) (bool, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false, err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	ctl, _, err := sd.Control()
	if err != nil {
		return false, err
	}
	if ctl&windows.SE_DACL_PROTECTED == 0 {
		return false, nil
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount == 0 {
		return false, err
	}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return false, err
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.Equals(u.User.Sid) {
			return false, nil
		}
	}
	return true, nil
}
