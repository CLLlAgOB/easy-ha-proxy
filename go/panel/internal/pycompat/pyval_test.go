package pycompat

import "testing"

// Expected values come from CPython 3.12 bytes.decode("utf-8", "replace").
func TestPyDecodeReplace(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"\xe2\x82\x78", "�x"},
		{"\xff\xfe\x20\x6f\x6b", "�� ok"},
		{"\xed\xa0\x80", "���"},
		{"\xf0\x9f\x98", "�"},
		{"\xf0\x9f\x98\x80\x21", "\U0001F600!"},
		{"\xc0\xaf", "��"},
		{"\xe0\x80\xaf", "���"},
		{"\xf4\x90\x80\x80", "����"},
		{"\x61\xc3", "a�"},
		{"\xe1\x80\xe1\x80\x80", "�က"},
	} {
		if got := DecodeReplace([]byte(tc.in)); got != tc.want {
			t.Errorf("DecodeReplace(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
