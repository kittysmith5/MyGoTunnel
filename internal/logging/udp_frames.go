package logging

import "mygotunnel/internal/tunnel"

// UDPFrameReadAttrs is emitted once at session end, after joining the reader.
// Partial progress describes local TLS plaintext framing, not network packets.
func UDPFrameReadAttrs(s tunnel.DatagramReadStats) []any {
	return []any{"udp_tunnel_read_frames", s.Frames, "udp_tunnel_read_bytes", s.Bytes,
		"udp_tunnel_read_resource_drops", s.ResourceDrops, "udp_tunnel_read_max_frame_bytes", s.MaxFrameBytes,
		"udp_tunnel_read_state", s.State, "udp_tunnel_read_prefix_bytes", s.PrefixBytes,
		"udp_tunnel_read_declared_bytes", s.DeclaredBytes, "udp_tunnel_read_partial_bytes", s.BodyBytes}
}
