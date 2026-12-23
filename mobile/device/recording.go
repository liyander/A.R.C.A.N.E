package device

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// Recording sends app traffic through ARCANE's proxy. The device sees the
// host's loopback as 10.0.2.2. The proxy's certificate becomes a system
// authority through a memory-only overlay on the certificate folder, so the
// system image stays untouched.
//
// Turning recording off cannot wait for apps to notice: a firewall rule cuts
// the way to the proxy and resets the connections still using it.

const (
	hostAlias = "10.0.2.2"
	caDir     = "/system/etc/security/cacerts"
)

// deviceProxy translates the proxy's host address for the device.
func deviceProxy(addr string) (hostPort, port string, err error) {
	addr = strings.TrimPrefix(addr, "http://")
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", "", fmt.Errorf("unusable proxy address %q", addr)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", "", fmt.Errorf("unusable proxy address %q", addr)
	}
	if ip := net.ParseIP(host); host != "" && host != "localhost" && (ip == nil || !(ip.IsLoopback() || ip.IsUnspecified())) {
		return "", "", fmt.Errorf("the recording proxy must run on this machine, not at %q", host)
	}
	return hostAlias + ":" + port, port, nil
}

// caFile returns the certificate's file name and content for Android's trust
// store, which looks certificates up by the old OpenSSL subject hash.
func caFile(pemData []byte) (name string, content []byte, err error) {
	var block *pem.Block
	for rest := pemData; ; {
		block, rest = pem.Decode(rest)
		if block == nil {
			return "", nil, errors.New("the proxy's certificate file holds no certificate")
		}
		if block.Type == "CERTIFICATE" {
			break
		}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", nil, err
	}
	sum := md5.Sum(cert.RawSubject)
	return fmt.Sprintf("%08x.0", binary.LittleEndian.Uint32(sum[:4])), pem.EncodeToMemory(block), nil
}

func (m *Manager) SetRecording(ctx context.Context, on bool) error {
	in, err := m.ready()
	if err != nil {
		return err
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	m.record = on
	m.mu.Unlock()
	return m.applyRecording(ctx, in, on)
}

func (m *Manager) applyRecording(ctx context.Context, in *instance, on bool) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if !on {
		_, err := in.shell(ctx, recordingOff)
		if err == nil {
			m.setInfo(func(g *guestInfo) { g.recording = false })
		}
		return err
	}
	addr, caPath := m.opt.Proxy()
	if addr == "" {
		return errors.New("ARCANE's recording proxy is not running")
	}
	hostPort, port, err := deviceProxy(addr)
	if err != nil {
		return err
	}
	pemData, err := os.ReadFile(caPath)
	if err != nil {
		return fmt.Errorf("the recording proxy has no certificate yet: %w", err)
	}
	name, content, err := caFile(pemData)
	if err != nil {
		return err
	}
	var out capped
	if err := in.exec(ctx, installCA(name), bytes.NewReader(content), &out); err != nil {
		return fmt.Errorf("installing the proxy's certificate: %w", err)
	}
	if _, err := in.shell(ctx, recordingOn(hostPort, port)); err != nil {
		return err
	}
	m.setInfo(func(g *guestInfo) { g.recording = true })
	return nil
}

// installCA puts the certificate from stdin into the system trust store.
func installCA(name string) string {
	return `set -e
d=` + caDir + `
t=` + devDir + `/ca
mkdir -p $t
cat > $t/` + name + `
if ! grep -q "tmpfs $d " /proc/mounts; then
  mkdir -p $t/system
  cp $d/* $t/system/
  mount -t tmpfs -o mode=755 tmpfs $d
  cp $t/system/* $d/
  rm -rf $t/system
fi
cp $t/` + name + ` $d/` + name + `
chown 0:0 $d/*
chmod 644 $d/*
chcon u:object_r:system_security_cacerts_file:s0 $d $d/* 2>/dev/null || chcon u:object_r:system_file:s0 $d $d/*
cmp $t/` + name + ` $d/` + name
}

const cutChain = "arcane_cut"

func recordingOn(hostPort, port string) string {
	return `iptables -w -D OUTPUT -j ` + cutChain + ` 2>/dev/null
iptables -w -F ` + cutChain + ` 2>/dev/null
iptables -w -X ` + cutChain + ` 2>/dev/null
iptables -w -N ` + cutChain + ` && iptables -w -A ` + cutChain + ` -p tcp -d ` + hostAlias + ` --dport ` + port + ` -j REJECT --reject-with tcp-reset
settings put global http_proxy ` + quote(hostPort)
}

// recordingOff cuts first and tidies up afterwards. The chain knows the port
// from when recording was turned on; without it there is nothing to cut.
const recordingOff = `iptables -w -C OUTPUT -j ` + cutChain + ` 2>/dev/null || iptables -w -I OUTPUT -j ` + cutChain + ` 2>/dev/null
settings put global http_proxy :0
exit 0`
