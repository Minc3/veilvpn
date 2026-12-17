package model

import "time"

type VpnType string

const (
	VpnTypeWireGuard VpnType = "WIREGUARD"
	VpnTypeVeilTLS   VpnType = "VEIL_TLS"
)

type AppRoutingMode string

const (
	AppRoutingAllApps         AppRoutingMode = "ALL_APPS"
	AppRoutingIncludeSelected AppRoutingMode = "INCLUDE_SELECTED"
	AppRoutingExcludeSelected AppRoutingMode = "EXCLUDE_SELECTED"
)

type DnsRoutingMode string

const (
	DnsRoutingVpnServer DnsRoutingMode = "VPN_SERVER"
	DnsRoutingVpnCustom DnsRoutingMode = "VPN_CUSTOM"
	DnsRoutingBypassVpn DnsRoutingMode = "BYPASS_VPN"
)

type PortRoutingMode string

const (
	// PortRoutingDisabled uses standard IP/CIDR routing (default).
	PortRoutingDisabled PortRoutingMode = "DISABLED"
	// PortRoutingOnlySelected routes ONLY outbound traffic matching RoutedPorts through the VPN.
	PortRoutingOnlySelected PortRoutingMode = "ONLY_SELECTED_PORTS"
	// PortRoutingIncludeWithCidrs routes IncludedCidrs PLUS outbound traffic matching RoutedPorts through the VPN.
	PortRoutingIncludeWithCidrs PortRoutingMode = "INCLUDE_WITH_CIDRS"
)

// RoutingConfig matches Android's RoutingConfig JSON schema 1:1 for seamless cross-platform export/import.
type RoutingConfig struct {
	AppRoutingMode      AppRoutingMode  `json:"appRoutingMode"`
	SelectedPackages    []string        `json:"selectedPackages"`
	IncludedCidrs       []string        `json:"includedCidrs"`
	ExcludedCidrs       []string        `json:"excludedCidrs"`
	DnsRoutingMode      DnsRoutingMode  `json:"dnsRoutingMode"`
	CustomDnsServers    []string        `json:"customDnsServers"`
	PortRoutingMode     PortRoutingMode `json:"portRoutingMode"`
	RoutedPorts         []string        `json:"routedPorts"`
	AutoDisableSsids    []string        `json:"autoDisableSsids"`
	AutoDisableSubnets  []string        `json:"autoDisableSubnets"`
	AutoSwitchProfileId *string         `json:"autoSwitchProfileId"`
	AutoSwitchSsids     []string        `json:"autoSwitchSsids"`
	AutoSwitchSubnets   []string        `json:"autoSwitchSubnets"`
}

func DefaultRoutingConfig() RoutingConfig {
	return RoutingConfig{
		AppRoutingMode:     AppRoutingAllApps,
		SelectedPackages:   []string{},
		IncludedCidrs:      []string{"0.0.0.0/0"},
		ExcludedCidrs:      []string{},
		DnsRoutingMode:     DnsRoutingVpnServer,
		CustomDnsServers:   []string{"1.1.1.1", "9.9.9.9"},
		PortRoutingMode:    PortRoutingDisabled,
		RoutedPorts:        []string{},
		AutoDisableSsids:   []string{},
		AutoDisableSubnets: []string{},
		AutoSwitchSsids:    []string{},
		AutoSwitchSubnets:  []string{},
	}
}

type WireGuardConfig struct {
	PrivateKey          string `json:"privateKey"`
	Addresses           string `json:"addresses"`
	DNS                 string `json:"dns"`
	MTU                 int    `json:"mtu"`
	PeerPublicKey       string `json:"peerPublicKey"`
	PresharedKey        string `json:"presharedKey"`
	Endpoint            string `json:"endpoint"`
	PersistentKeepalive int    `json:"persistentKeepalive"`
}

func DefaultWireGuardConfig() WireGuardConfig {
	return WireGuardConfig{
		Addresses:           "10.0.0.2/32",
		DNS:                 "1.1.1.1",
		MTU:                 1420,
		PersistentKeepalive: 25,
	}
}

type VeilTlsConfig struct {
	ServerHost       string `json:"serverHost"`
	ServerPort       int    `json:"serverPort"`
	SniHost          string `json:"sniHost"`
	UpgradePath      string `json:"upgradePath"`
	TokenHeader      string `json:"tokenHeader"`
	ResponseHeader   string `json:"responseHeader"`
	ServerPublicKey  string `json:"serverPublicKey"`
	ClientPrivateKey string `json:"clientPrivateKey"`
	PresharedKey     string `json:"presharedKey"`
	SpkiPin          string `json:"spkiPin"`
	MaxPadding       int    `json:"maxPadding"`
}

func DefaultVeilTlsConfig() VeilTlsConfig {
	return VeilTlsConfig{
		ServerPort:     443,
		UpgradePath:    "/api/v1/sync",
		TokenHeader:    "X-Veil-Token",
		ResponseHeader: "X-Veil-Session",
		MaxPadding:     48,
	}
}

type VpnProfile struct {
	ID        string           `json:"id"`
	Name      string           `json:"name"`
	Type      VpnType          `json:"type"`
	IsDefault bool             `json:"isDefault"`
	WireGuard *WireGuardConfig `json:"wireGuard,omitempty"`
	VeilTls   *VeilTlsConfig   `json:"veilTls,omitempty"`
	Routing   RoutingConfig    `json:"routing"`
}

// ExportBundle is the portable `.veilvpn.json` container shared by Android, Linux, and Windows.
type ExportBundle struct {
	Format     string       `json:"format"`
	Version    int          `json:"version"`
	ExportedAt string       `json:"exportedAt"`
	Profiles   []VpnProfile `json:"profiles"`
}

const (
	BundleFormatV1  = "veilvpn-bundle-v1"
	BundleVersionV1 = 1
)

type ConnectionStatus string

const (
	StatusDisconnected ConnectionStatus = "DISCONNECTED"
	StatusConnecting   ConnectionStatus = "CONNECTING"
	StatusConnected    ConnectionStatus = "CONNECTED"
	StatusPausedWifi   ConnectionStatus = "PAUSED_ON_TRUSTED_WIFI"
	StatusError        ConnectionStatus = "ERROR"
)

type TrafficStats struct {
	RxBytes int64 `json:"rxBytes"`
	TxBytes int64 `json:"txBytes"`
}

type TunnelState struct {
	Status             ConnectionStatus `json:"status"`
	ActiveProfileId    string           `json:"activeProfileId,omitempty"`
	ActiveProfileName  string           `json:"activeProfileName,omitempty"`
	ActiveVpnType      VpnType          `json:"activeVpnType,omitempty"`
	PrimaryProfileId   string           `json:"primaryProfileId,omitempty"`
	PrimaryProfileName string           `json:"primaryProfileName,omitempty"`
	AutoSwitchedReason string           `json:"autoSwitchedReason,omitempty"`
	FullRouteOverride  bool             `json:"fullRouteOverride"`
	CanToggleFullRoute bool             `json:"canToggleFullRoute"`
	AssignedIp         string           `json:"assignedIp,omitempty"`
	ActiveDnsSummary   string           `json:"activeDnsSummary,omitempty"`
	ActiveRouteSummary string           `json:"activeRouteSummary,omitempty"`
	PausedSsid         string           `json:"pausedSsid,omitempty"`
	Stats              TrafficStats     `json:"stats"`
	ErrorMessage       string           `json:"errorMessage,omitempty"`
	RetryMessage       string           `json:"retryMessage,omitempty"`
	ConnectedSinceMs   int64            `json:"connectedSinceMs,omitempty"`
	Privileged         bool             `json:"privileged"`
	Platform           string           `json:"platform"`
	AppVersion         string           `json:"appVersion"`
}

func NowISO8601() string {
	return time.Now().UTC().Format(time.RFC3339)
}
