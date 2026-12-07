package live

import (
	"strings"
	"testing"
)

func TestParseTarget(t *testing.T) {
	tests := []struct {
		in      string
		want    Target
		wantErr bool
	}{
		{in: "example.edu", want: Target{"example.edu", 443, "tls"}},
		{in: "example.edu:22", want: Target{"example.edu", 22, "ssh"}},
		{in: "example.edu:8443", want: Target{"example.edu", 8443, "tls"}},
		{in: "[::1]:8443", want: Target{"::1", 8443, "tls"}},
		{in: "[::1]", want: Target{"::1", 443, "tls"}},
		{in: "::1", want: Target{"::1", 443, "tls"}},
		{in: "10.0.0.5", want: Target{"10.0.0.5", 443, "tls"}},
		{in: "ssh://h:2222", want: Target{"h", 2222, "ssh"}},
		{in: "ssh://h", want: Target{"h", 22, "ssh"}},
		{in: "tls://h:22", want: Target{"h", 22, "tls"}},
		{in: "tls://h", want: Target{"h", 443, "tls"}},
		{in: "  example.edu  ", want: Target{"example.edu", 443, "tls"}},
		{in: "h:abc", wantErr: true},
		{in: "h:", wantErr: true},
		{in: "[::1]:", wantErr: true},
		{in: "ssh://h:", wantErr: true},
		{in: "h:0", wantErr: true},
		{in: "h:65536", wantErr: true},
		{in: "", wantErr: true},
		{in: ":443", wantErr: true},
		{in: "https://example.edu", wantErr: true},
		{in: "example.edu/path", wantErr: true},
		{in: "two words", wantErr: true},
		{in: "ssh://", wantErr: true},
	}
	for _, tc := range tests {
		got, err := ParseTarget(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseTarget(%q) = %+v, want error", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("ParseTarget(%q) = %+v, %v; want %+v", tc.in, got, err, tc.want)
		}
	}
}

func TestTargetAddr(t *testing.T) {
	if got := (Target{"::1", 443, "tls"}).Addr(); got != "[::1]:443" {
		t.Errorf("Addr = %q", got)
	}
	if got := (Target{"example.edu", 22, "ssh"}).Addr(); got != "example.edu:22" {
		t.Errorf("Addr = %q", got)
	}
}

func TestParseTargetsFile(t *testing.T) {
	in := "# targets\n\nexample.edu\n  ssh://bastion.example.edu  # jump host\n[::1]:8443\n\n"
	got, err := ParseTargetsFile(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []Target{{"example.edu", 443, "tls"}, {"bastion.example.edu", 22, "ssh"}, {"::1", 8443, "tls"}}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}

	_, err = ParseTargetsFile(strings.NewReader("example.edu\nh:abc\n"))
	if err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("bad line: err = %v, want mention of line 2", err)
	}
}
