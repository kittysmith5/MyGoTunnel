package utlsconn

import (
	"crypto/tls"
	"net"
	"testing"
)

func TestDialReportsNodeDNSWithoutChangingInclusiveTCP(t *testing.T) {
	addr, pin, roots := sessionFixture(t, tls.VersionTLS13)
	_, port, _ := net.SplitHostPort(addr)
	for _, host := range []string{"127.0.0.1", "localhost"} {
		t.Run(host, func(t *testing.T) {
			phases, err := sessionRoundTrip(net.JoinHostPort(host, port), "localhost", pin, false, roots, nil)
			if err != nil {
				t.Fatal(err)
			}
			if phases.NodeTCPDuration <= 0 || phases.TLSDuration <= 0 || phases.TCPDuration < phases.NodeTCPDuration || phases.TCPDuration < phases.NodeDNSDuration {
				t.Fatalf("invalid or double-counted node timings: %+v", phases)
			}
			if host == "127.0.0.1" && phases.NodeDNSDuration != 0 {
				t.Fatal("literal IP reported node DNS work", phases)
			}
			if host == "localhost" && phases.NodeDNSDuration <= 0 {
				t.Fatal("hostname resolution was not observed", phases)
			}
		})
	}
}
