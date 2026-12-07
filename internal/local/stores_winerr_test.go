package local

import (
	"errors"
	"fmt"
	"syscall"
	"testing"
)

func TestWinStoreFailure(t *testing.T) {
	cases := []struct {
		err    error
		reason string
		empty  bool
	}{
		{syscall.Errno(2), "", true},
		{syscall.Errno(5), "needs-elevation", false},
		{syscall.Errno(0x80070005), "needs-elevation", false},
		{fmt.Errorf("open: %w", syscall.Errno(5)), "needs-elevation", false},
		{syscall.Errno(0x80092004), "unreadable", false},
		{errors.New("other"), "unreadable", false},
	}
	for _, c := range cases {
		r, empty := winStoreFailure(c.err)
		if string(r) != c.reason || empty != c.empty {
			t.Errorf("winStoreFailure(%v) = %q, %v; want %q, %v", c.err, r, empty, c.reason, c.empty)
		}
	}
}
