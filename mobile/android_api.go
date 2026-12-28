package mobile

import (
	"encoding/json"
)

func StartScan(ipRange int, ipType string) string {
	jsonResponse, err := json.Marshal("")
	if err != nil {
		return "[]"
	}
	return string(jsonResponse)
}
