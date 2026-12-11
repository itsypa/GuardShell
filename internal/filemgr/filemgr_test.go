package filemgr

import "testing"

func TestLooksBinary(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		want bool
	}{
		{"empty", nil, false},
		{"text", []byte("hello\nworld\n"), false},
		{"utf8", []byte("中文内容\n"), false},
		{"nul", []byte("abc\x00def"), true},
		{"elf", []byte{0x7f, 'E', 'L', 'F', 0, 0, 0}, true},
	}
	for _, c := range cases {
		if got := looksBinary(c.data); got != c.want {
			t.Errorf("%s: looksBinary()=%v，期望 %v", c.name, got, c.want)
		}
	}
}
