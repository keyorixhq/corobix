package mysql

import "testing"

func try(t *testing.T, name string, f func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Logf("PANIC %s: %v", name, r)
		} else {
			t.Logf("ok    %s: no panic", name)
		}
	}()
	f()
}

func TestZZRepro(t *testing.T) {
	try(t, "readLengthEncodedInteger(0xfc) truncated", func() { readLengthEncodedInteger([]byte{0xfc}) })
	try(t, "readLengthEncodedInteger(0xfd,1) truncated", func() { readLengthEncodedInteger([]byte{0xfd, 1}) })
	try(t, "readLengthEncodedInteger(0xfe,1,2) truncated", func() { readLengthEncodedInteger([]byte{0xfe, 1, 2}) })
	mc := &mysqlConn{}
	try(t, "handleErrorPacket(0xff)", func() { mc.handleErrorPacket([]byte{0xff}) })
	try(t, "binary row 1-byte packet, 1 column", func() { _, err := newBinaryRowReader([]byte{0x00}, 1); t.Logf("  err=%v", err) })
}

func TestZZColumnCount(t *testing.T) {
	pkt := []byte{0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f} // valid 9-byte lenenc, huge count
	num, _, _ := readLengthEncodedInteger(pkt)
	mc := &mysqlConn{}
	try(t, "readColumns(huge declared count)", func() { mc.readColumns(int(num), nil) })
	pkt2 := []byte{0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	num2, _, _ := readLengthEncodedInteger(pkt2)
	try(t, "readColumns(2^64-1 -> int -1)", func() { mc.readColumns(int(num2), nil) })
}
