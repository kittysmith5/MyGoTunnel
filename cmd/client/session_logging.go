package main

// remoteSessionLogAttrs keeps foreground TCP and UDP setup diagnostics aligned.
// Prepared background dial timings remain zero for a hit; entry age and the
// failed prepared attempt are recorded independently of a subsequent cold dial.
func remoteSessionLogAttrs(s *remoteSession) []any {
	return []any{
		"pool_hit", s.PoolHit, "pool_fallback", s.PoolFallback,
		"pool_acquire_duration", s.PoolAcquireDuration, "pool_ack_duration", s.AckDuration,
		"pool_entry_age", s.PoolEntryAge, "pool_fallback_reason", s.PoolFallbackReason,
		"pool_fallback_stage", s.PoolFallbackStage,
		"pool_local_addr", s.PoolLocalAddr, "pool_remote_addr", s.PoolRemoteAddr,
		"handshake_queue_duration", s.HandshakeWait,
		"handshake_queue_order_duration", s.HandshakeWaitBreakdown.Order,
		"handshake_queue_capacity_duration", s.HandshakeWaitBreakdown.Capacity,
		"handshake_queue_rate_duration", s.HandshakeWaitBreakdown.Rate,
		"node_dns_duration", s.Dial.NodeDNSDuration, "node_tcp_duration", s.Dial.NodeTCPDuration,
		"tcp_duration", s.Dial.TCPDuration, "tls_duration", s.Dial.TLSDuration,
		"tls_resumed", s.Dial.TLSResumed, "control_duration", s.ControlDuration,
	}
}
