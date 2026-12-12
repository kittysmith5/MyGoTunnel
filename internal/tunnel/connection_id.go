package tunnel

import "encoding/hex"

const ConnectionIDLabel = "EXPORTER-MyGoTunnel-Log-ID"

func ConnectionID(export func(string, []byte, int) ([]byte, error)) string {
	id, err := export(ConnectionIDLabel, nil, 12)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(id)
}
