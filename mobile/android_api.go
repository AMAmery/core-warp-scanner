package mobile

import (
	"encoding/json"

	"core-warp-scanner/generator"
)

func StartScan(ipRange int, ipType string) string {
	if ipType == "v4" {
		var provider generator.IPProvider = generator.AssetIPProvider{}
		cidrs, err := provider.GetIPv4()
		if err != nil {
			return "[]"
		}

		pools := make([]generator.CIDRPool, 0, len(cidrs))
		for _, cidr := range cidrs {
			pool, err := generator.NewCIDRPool(cidr)
			if err != nil {
				continue
			}
			pools = append(pools, pool)
		}

		_ = pools
		_ = ipRange
	} else {
		// TODO: if ipType is "v6", implement IPv6 flow
	}

	jsonResponse, err := json.Marshal("")
	if err != nil {
		return "[]"
	}
	return string(jsonResponse)
}
