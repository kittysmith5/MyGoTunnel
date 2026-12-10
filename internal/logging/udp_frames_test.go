package logging

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"mygotunnel/internal/datagram"
	"mygotunnel/internal/tunnel"
)

func TestUDPFrameProgressIsOnlyAnEndRecord(t *testing.T) {
	for _, format := range []string{"json", "text"} {
		t.Run(format, func(t *testing.T) {
			var output bytes.Buffer
			logger, err := New(&output, Options{Component: "client", Format: format})
			if err != nil {
				t.Fatal(err)
			}
			resources := datagram.NewResources(1, 1024)
			defer resources.Close()
			attrs := UDPFrameReadAttrs(tunnel.DatagramReadStats{Frames: 2, Bytes: 100, MaxFrameBytes: 64, State: "body", PrefixBytes: 2, DeclaredBytes: 32778, BodyBytes: 4096})
			LogUDPResult(logger, resources, "udp_tunnel_read", io.ErrUnexpectedEOF, tunnel.DatagramWriteStats{Bytes: 900}, attrs...)
			if strings.Count(output.String(), "\n") != 1 {
				t.Fatal("unexpected additional events", output.String())
			}
			if format == "json" {
				var row map[string]any
				if err := json.Unmarshal(output.Bytes(), &row); err != nil {
					t.Fatal(err)
				}
				if row["close_reason"] != "truncated" || row["udp_tunnel_read_frames"] != float64(2) || row["udp_tunnel_read_declared_bytes"] != float64(32778) || row["udp_tunnel_read_partial_bytes"] != float64(4096) || row["udp_tunnel_write_bytes"] != float64(900) {
					t.Fatal(row)
				}
			} else {
				for _, field := range []string{"udp_tunnel_read_frames=2", "udp_tunnel_read_state=body", "udp_tunnel_read_partial_bytes=4096", "udp_tunnel_write_bytes=900"} {
					if !strings.Contains(output.String(), field) {
						t.Fatal("missing field", field, output.String())
					}
				}
			}
		})
	}
}
