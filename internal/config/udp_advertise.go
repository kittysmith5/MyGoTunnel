package config

import (
	"fmt"
	"net/netip"
	"strings"
)

// ValidateUDPAdvertiseHost validates only a host, never an endpoint or URL. A
// domain is sent in the SOCKS reply unchanged, so dynamic DNS is not frozen by
// a resolver cache in this process. Unicode names must be supplied as punycode.
func ValidateUDPAdvertiseHost(host string) error {
	if host == "" {
		return nil
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return fmt.Errorf("udp_advertise_host cannot contain an interface scope")
		}
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsMulticast() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return fmt.Errorf("udp_advertise_host must be a usable IP or ASCII domain")
		}
		return nil
	}
	if len(host) > 253 || strings.ContainsAny(host, ":%/\\[]@") {
		return fmt.Errorf("udp_advertise_host must contain only an IP or ASCII domain")
	}
	domain := strings.TrimSuffix(host, ".")
	if domain == "" {
		return fmt.Errorf("udp_advertise_host domain is empty")
	}
	numeric := true
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("udp_advertise_host has an invalid domain label")
		}
		for _, c := range label {
			if c >= '0' && c <= '9' {
				continue
			}
			numeric = false
			if c == '-' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
				continue
			}
			return fmt.Errorf("udp_advertise_host must be an ASCII domain")
		}
	}
	if numeric {
		return fmt.Errorf("udp_advertise_host contains an invalid IP literal")
	}
	return nil
}

// ValidateUDPAdvertisement keeps public relay ports explicit. This option does
// not open a firewall or relax source authentication; operators must forward
// this same range to the listener and keep TCP/UDP public source IPs aligned.
func (cfg *ClientConfig) ValidateUDPAdvertisement() error {
	if err := ValidateUDPAdvertiseHost(cfg.UDPAdvertiseHost); err != nil {
		return err
	}
	if cfg.UDPAdvertiseHost != "" {
		lo, hi := cfg.UDPRelayPortMin, cfg.UDPRelayPortMax
		if lo < 1 || hi < lo || hi > 65535 || hi-lo >= 1024 {
			return fmt.Errorf("udp_advertise_host requires a bounded udp_relay_port_min/max range")
		}
	}
	return nil
}
