//go:build android

// SPDX-License-Identifier: MIT

package hushivowg

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

type testProtector bool

func (p testProtector) ProtectSocket(int32) bool { return bool(p) }

// Run only on a disposable Android test image with permission to create a TUN.
// No system routes are installed. The peer endpoint is loopback.
func TestAndroidTunnelOwnership(t *testing.T) {
	if os.Getenv("HUSHIVOWG_TEST_TUN") != "1" {
		t.Skip("requires a dedicated Android TUN test image")
	}
	fd, err := unix.Open("/dev/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	req, err := unix.NewIfreq("hvt%d")
	if err != nil {
		t.Fatal(err)
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		t.Fatal(err)
	}
	sock, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(sock)
	req.SetUint32(1360)
	if err := unix.IoctlIfreq(sock, unix.SIOCSIFMTU, req); err != nil {
		t.Fatal(err)
	}
	key := func() *ecdh.PrivateKey {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	config := func(mtu int) string {
		return fmt.Sprintf(`{"privateKey":%q,"serverPublicKey":%q,"host":"127.0.0.1","port":51820,"mtu":%d,"udpBudget":1394,"persistentKeepalive":0}`,
			base64.StdEncoding.EncodeToString(key().Bytes()), base64.StdEncoding.EncodeToString(key().PublicKey().Bytes()), mtu)
	}
	checkOwner := func() {
		t.Helper()
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil {
			t.Fatal("caller lost TUN descriptor", err)
		}
		if active != nil {
			t.Fatal("active tunnel leaked")
		}
	}
	for _, tc := range []struct {
		mtu     int
		protect testProtector
		code    string
	}{
		{1280, true, "HUSHIVOWG_INVALID_TUN"},
		{1360, false, "HUSHIVOWG_START_FAILED"},
	} {
		tunnel, err := Start(int64(fd), config(tc.mtu), tc.protect)
		if tunnel != nil {
			tunnel.Close()
			t.Fatal("unexpected startup success")
		}
		if err == nil || err.Error() != tc.code {
			t.Fatalf("expected %s, got %v", tc.code, err)
		}
		checkOwner()
	}
	tunnel, err := Start(int64(fd), config(1360), testProtector(true))
	if err != nil {
		t.Fatal(err)
	}
	tunnel.Close()
	checkOwner()
}
