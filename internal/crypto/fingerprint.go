package crypto

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"runtime"
	"sort"
	"strings"
)

type MachineInfo struct {
	Fingerprint string   `json:"fingerprint"`
	Hostname    string   `json:"hostname"`
	OS          string   `json:"os"`
	Arch        string   `json:"arch"`
	NumCPU      int      `json:"num_cpu"`
	MACCount    int      `json:"mac_count"`
	MACHashes   []string `json:"mac_hashes,omitempty"`
}

// GetMachineInfo collects stable host traits to derive a deterministic offline machine fingerprint.
func GetMachineInfo() MachineInfo {
	host, _ := os.Hostname()
	ifaces, _ := net.Interfaces()
	macSet := make(map[string]struct{})
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		mac := strings.ToLower(strings.TrimSpace(iface.HardwareAddr.String()))
		if mac == "" || mac == "00:00:00:00:00:00" {
			continue
		}
		macSet[mac] = struct{}{}
	}
	macs := make([]string, 0, len(macSet))
	for m := range macSet {
		macs = append(macs, m)
	}
	sort.Strings(macs)

	// Build canonical seed string
	seed := fmt.Sprintf("sap-offline-fp-v1|host=%s|os=%s|arch=%s|cpu=%d|macs=%s",
		strings.ToLower(host), runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), strings.Join(macs, ","))
	sum := sha256.Sum256([]byte(seed))
	fp := "SAP-FP-" + strings.ToUpper(hex.EncodeToString(sum[:8]))

	return MachineInfo{
		Fingerprint: fp,
		Hostname:    host,
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		NumCPU:      runtime.NumCPU(),
		MACCount:    len(macs),
	}
}
