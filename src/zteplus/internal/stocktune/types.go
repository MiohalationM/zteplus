// Package stocktune implements v1.1 controlled stock ZTE router telemetry
// (Level 1 read-only) and hardware-attested, readiness-aware auto-rollback
// stock system tuning (Level 3) with zero third-party dependencies.
package stocktune

import "time"

// Capabilities records the read-only startup capability probe of the host
// stock firmware so every tool gracefully degrades across ZTE router models.
type Capabilities struct {
	HasSendcmd         bool            `json:"has_sendcmd"`
	IWPath             string          `json:"-"`
	HasIW              bool            `json:"has_iw"`
	HasApstats         bool            `json:"has_apstats"`
	HasWlanconfig      bool            `json:"has_wlanconfig"`
	HasTempSensor      bool            `json:"has_temp_sensor"`
	HasThermalTool     bool            `json:"has_thermal_tool"`
	HasFFEInfo         bool            `json:"has_ffe_info"`
	HasConntrackSysctl bool            `json:"has_conntrack_sysctl"`
	HasRPSSysfs        bool            `json:"has_rps_sysfs"`
	HasWlanMgr         bool            `json:"has_wlan_mgr"`
	WiFiApplyMode      string          `json:"wifi_apply_mode"` // wlan_mgr_hot | db_only | unsupported
	ReadinessMode      string          `json:"readiness_mode"`  // iw_operstate | carrier | none
	CSPTables          map[string]bool `json:"csp_tables"`
}

// Attestation is the firmware-bound unlock record written exclusively by
// ZTEPlus-Tool over SSH after verifying a matching stock config.bin cold
// backup and live SSH/Web recovery channels.
type Attestation struct {
	SchemaVersion    int    `json:"schema_version"`
	AttestedBy       string `json:"attested_by"`
	AttestedAt       string `json:"attested_at"`
	Host             string `json:"host,omitempty"`
	ProfileID        string `json:"profile_id,omitempty"`
	Firmware         string `json:"firmware"`
	BackupSHA256     string `json:"backup_sha256"`
	CleanStock       bool   `json:"clean_stock"`
	ExternalExported bool   `json:"external_exported"`
	SSHVerified      bool   `json:"ssh_verified"`
}

// AttestationStatus is the admin/MCP-safe validation summary of the unlock
// record against the live running firmware version.
type AttestationStatus struct {
	Present          bool   `json:"present"`
	Valid            bool   `json:"valid"`
	Reason           string `json:"reason,omitempty"`
	AttestedBy       string `json:"attested_by,omitempty"`
	AttestedAt       string `json:"attested_at,omitempty"`
	ProfileID        string `json:"profile_id,omitempty"`
	AttestedFirmware string `json:"attested_firmware,omitempty"`
	CurrentFirmware  string `json:"current_firmware,omitempty"`
	FirmwareMatch    bool   `json:"firmware_match"`
	BackupSHA256     string `json:"backup_sha256_short,omitempty"`
	CleanStock       bool   `json:"clean_stock"`
	ExternalExported bool   `json:"external_exported"`
	SSHVerified      bool   `json:"ssh_verified"`
}

// ChangeItem describes one atomic field/sysctl change for dry-run diff,
// rollback replay, and journal audit.
type ChangeItem struct {
	Kind      string            `json:"kind"` // csp_set | csp_add_row | csp_del_row | sysctl | sysfs
	Key       string            `json:"key"`  // canonical baseline key
	Table     string            `json:"table,omitempty"`
	Row       int               `json:"row,omitempty"`
	Field     string            `json:"field,omitempty"`
	Path      string            `json:"path,omitempty"`
	Before    string            `json:"before"`
	After     string            `json:"after"`
	RowFields map[string]string `json:"row_fields,omitempty"`
}

// BaselineEntry preserves the FIRST unmodified factory stock value of a key so
// rollback_all always returns cleanly to pre-tuning factory settings.
type BaselineEntry struct {
	Kind       string            `json:"kind"` // csp_set | csp_row_updated | csp_row_added | csp_row_deleted | sysctl | sysfs
	Table      string            `json:"table,omitempty"`
	Row        int               `json:"row,omitempty"`
	Field      string            `json:"field,omitempty"`
	Path       string            `json:"path,omitempty"`
	OrigValue  string            `json:"orig_value,omitempty"`
	OrigRow    map[string]string `json:"orig_row,omitempty"`
	RecordedAt string            `json:"recorded_at"`
}

// JournalEntry is one bounded audit record persisted in stock-tuning-journal.json.
type JournalEntry struct {
	Time    string       `json:"time"`
	TxID    string       `json:"tx_id"`
	Tool    string       `json:"tool"`
	Domain  string       `json:"domain"` // runtime | wifi | dhcp | port_forward | system_prefs | rollback
	Summary string       `json:"summary"`
	Status  string       `json:"status"` // committed | rolled_back | auto_rolled_back | failed
	Changes []ChangeItem `json:"changes,omitempty"`
}

// Journal is the on-flash recovery ledger (<= 32 KiB) read by both the router
// daemon and ZTEPlus-Tool's SSH rescue rollback.
type Journal struct {
	SchemaVersion int                      `json:"schema_version"`
	UpdatedAt     string                   `json:"updated_at,omitempty"`
	Firmware      string                   `json:"firmware,omitempty"`
	Unfinished    *PendingTx               `json:"unfinished,omitempty"`
	Baseline      map[string]BaselineEntry `json:"baseline"`
	Entries       []JournalEntry           `json:"entries"`
}

// PendingTx describes the single active unconfirmed Level-3 tuning transaction.
type PendingTx struct {
	ID              string       `json:"transaction_id"`
	Tool            string       `json:"tool"`
	Domain          string       `json:"domain"`
	Summary         string       `json:"summary"`
	Stage           string       `json:"stage"` // waiting_ready | waiting_confirm
	StartedAt       string       `json:"started_at"`
	ReadyAt         string       `json:"ready_at,omitempty"`
	ConfirmDeadline string       `json:"confirm_deadline,omitempty"`
	RemainingSec    int          `json:"remaining_seconds"`
	NeedsDBSave     bool         `json:"needs_db_save"`
	RadioCardIdx    int          `json:"radio_card_idx,omitempty"` // -1 or >=0 when Wi-Fi radio reload applies
	Changes         []ChangeItem `json:"changes"`
}

// Status is the combined Level-3 runtime status exposed to Web UI and MCP.
type Status struct {
	Attestation   AttestationStatus `json:"attestation"`
	Capabilities  Capabilities      `json:"capabilities"`
	Pending       *PendingTx        `json:"pending,omitempty"`
	UnfinishedTx  *PendingTx        `json:"unfinished_tx,omitempty"`
	JournalError  string            `json:"journal_error,omitempty"`
	BaselineCount int               `json:"baseline_count"`
	RecentEntries []JournalEntry    `json:"recent_entries"`
}

// ActionResult is returned by Level-3 dry_run, apply, confirm, cancel, and rollback_all.
type ActionResult struct {
	OK            bool         `json:"ok"`
	DryRun        bool         `json:"dry_run,omitempty"`
	Applied       bool         `json:"applied,omitempty"`
	Committed     bool         `json:"committed,omitempty"`
	RolledBack    bool         `json:"rolled_back,omitempty"`
	TransactionID string       `json:"transaction_id,omitempty"`
	Stage         string       `json:"stage,omitempty"`
	Summary       string       `json:"summary"`
	Changes       []ChangeItem `json:"changes,omitempty"`
	Warnings      []string     `json:"warnings,omitempty"`
	Pending       *PendingTx   `json:"pending,omitempty"`
	Data          any          `json:"data,omitempty"`
}

// ---- Level 1 Read-Only Telemetry Reports ----

type WiFiRadioDetail struct {
	CardIdx       int     `json:"card_idx"`
	Band          string  `json:"band"` // 2.4G | 5G | 6G | MLO
	Iface         string  `json:"iface,omitempty"`
	Enabled       bool    `json:"enabled"`
	Channel       int     `json:"channel"`
	AutoChannel   bool    `json:"auto_channel"`
	WidthMHz      int     `json:"width_mhz,omitempty"`
	WidthSetting  string  `json:"width_setting,omitempty"`
	TxPowerDBm    float64 `json:"tx_power_dbm,omitempty"`
	TxPowerMode   string  `json:"tx_power_mode,omitempty"` // high | standard | eco
	ClientCount   int     `json:"client_count"`
	LegalChannels []int   `json:"legal_channels,omitempty"`
	MLO           bool    `json:"mlo,omitempty"`
	Virtual       bool    `json:"virtual,omitempty"`
}

type WiFiStationDetail struct {
	DeviceName  string  `json:"device_name,omitempty"`
	MAC         string  `json:"mac,omitempty"`
	Iface       string  `json:"iface,omitempty"`
	Band        string  `json:"band,omitempty"`
	RSSIDBm     int     `json:"rssi_dbm,omitempty"`
	SNR         int     `json:"snr,omitempty"`
	LinkMbps    float64 `json:"link_mbps,omitempty"`
	RxMbps      float64 `json:"rx_mbps,omitempty"`
	Mode        string  `json:"mode,omitempty"`
	MCS         int     `json:"mcs,omitempty"`
	Antenna     int     `json:"antenna,omitempty"`
	BeamForming bool    `json:"beam_forming,omitempty"`
	RetryCount  uint64  `json:"retry_count,omitempty"`
	TxBytes     uint64  `json:"tx_bytes,omitempty"`
	RxBytes     uint64  `json:"rx_bytes,omitempty"`
}

type WiFiStatusReport struct {
	Vendor        string              `json:"vendor"`
	HasMLO        bool                `json:"has_mlo"`
	WiFiApplyMode string              `json:"wifi_apply_mode"`
	Radios        []WiFiRadioDetail   `json:"radios"`
	Stations      []WiFiStationDetail `json:"stations"`
	CollectedAt   string              `json:"collected_at"`
}

type ThermalReading struct {
	Sensor    string  `json:"sensor"`
	TempC     float64 `json:"temp_c"`
	VoltageMV int     `json:"voltage_mv,omitempty"`
	Level     int     `json:"level,omitempty"`
}

type FFEPerf struct {
	Available   bool   `json:"available"`
	Version     string `json:"version,omitempty"`
	Enabled     bool   `json:"enabled"`
	MaxFlows    int    `json:"max_flows,omitempty"`
	Current     int    `json:"current_flows"`
	HighWM      int    `json:"high_watermark,omitempty"`
	NPUFlows    int    `json:"npu_flows,omitempty"`
	OverflowCnt uint64 `json:"overflow_count"`
	SlowpathCnt uint64 `json:"slowpath_count"`
	CreateFail  uint64 `json:"create_fail"`
	Dropped     uint64 `json:"dropped"`
}

type IRQSummary struct {
	IRQ    string   `json:"irq"`
	Name   string   `json:"name"`
	Counts []uint64 `json:"counts"`
}

type HardwarePerfReport struct {
	Network                *NetworkSummary   `json:"network,omitempty"`
	Ethernet               []EthernetLink    `json:"ethernet,omitempty"`
	IPv4DefaultRoute       *bool             `json:"ipv4_default_route,omitempty"`
	CollectedAt            string            `json:"collected_at"`
	ConntrackCount         int               `json:"conntrack_count"`
	ConntrackMax           int               `json:"conntrack_max"`
	ConntrackPct           float64           `json:"conntrack_percent"`
	MemTotalBytes          uint64            `json:"mem_total_bytes"`
	MemAvailableBytes      uint64            `json:"mem_available_bytes"`
	SlabBytes              uint64            `json:"slab_bytes,omitempty"`
	CachedBytes            uint64            `json:"cached_bytes,omitempty"`
	FFE                    FFEPerf           `json:"ffe"`
	NetRXPerCPU            []uint64          `json:"net_rx_per_cpu,omitempty"`
	NetRXCPU0SharePct      float64           `json:"net_rx_cpu0_share_pct,omitempty"`
	NetRXDeltaPerCPU       []uint64          `json:"net_rx_delta_per_cpu,omitempty"`
	NetRXDeltaCPU0SharePct *float64          `json:"net_rx_delta_cpu0_share_pct,omitempty"`
	NetRXDeltaWindowSec    float64           `json:"net_rx_delta_window_sec,omitempty"`
	TopIRQs                []IRQSummary      `json:"top_irqs,omitempty"`
	RPSCPUs                map[string]string `json:"rps_cpus,omitempty"`
	Thermals               []ThermalReading  `json:"thermals,omitempty"`
	MTDBadBlocks           int               `json:"mtd_bad_blocks"`
	MTDCount               int               `json:"mtd_count"`
}

type CSPRow struct {
	No     int               `json:"row"`
	Fields map[string]string `json:"fields"`
}

type CSPInspectReport struct {
	Table          string   `json:"table"`
	RowCount       int      `json:"row_count"`
	RedactedFields []string `json:"redacted_fields,omitempty"`
	Rows           []CSPRow `json:"rows"`
	CollectedAt    string   `json:"collected_at"`
}

// ---- Level 3 Tool Input Requests ----

type RuntimeTuneRequest struct {
	DryRun           bool              `json:"dry_run"`
	Reset            bool              `json:"reset,omitempty"`
	ConntrackMax     *int              `json:"nf_conntrack_max,omitempty"`
	TCPTimeoutEstSec *int              `json:"tcp_timeout_established,omitempty"`
	UDPTimeoutSec    *int              `json:"udp_timeout,omitempty"`
	RPSCPUs          map[string]string `json:"rps_cpus,omitempty"` // iface -> hex mask e.g. "3"
}

type WiFiTuneRequest struct {
	DryRun      bool    `json:"dry_run"`
	Band        string  `json:"band"`                    // "2.4g" | "5g"
	Channel     *int    `json:"channel,omitempty"`       // 0 = auto, or legal channel
	Bandwidth   *string `json:"bandwidth,omitempty"`     // "auto" | "20MHz" | "40MHz" | "80MHz" | "160MHz"
	TxPowerMode *string `json:"tx_power_mode,omitempty"` // "high" | "standard" | "eco"
}

type DHCPLeaseRequest struct {
	DryRun bool   `json:"dry_run"`
	Action string `json:"action"` // list | upsert | delete
	Name   string `json:"name,omitempty"`
	MAC    string `json:"mac,omitempty"`
	IP     string `json:"ip,omitempty"`
}

type PortForwardRequest struct {
	DryRun       bool   `json:"dry_run"`
	Action       string `json:"action"` // list | upsert | delete | set_upnp
	Name         string `json:"name,omitempty"`
	Protocol     string `json:"protocol,omitempty"` // TCP | UDP | BOTH
	ExternalPort int    `json:"external_port,omitempty"`
	ExternalEnd  int    `json:"external_end_port,omitempty"`
	InternalIP   string `json:"internal_ip,omitempty"`
	InternalPort int    `json:"internal_port,omitempty"`
	InternalEnd  int    `json:"internal_end_port,omitempty"`
	Enabled      *bool  `json:"enabled,omitempty"`
	UPnPEnabled  *bool  `json:"upnp_enabled,omitempty"`
}

type SystemPrefsRequest struct {
	DryRun         bool  `json:"dry_run"`
	LEDEnabled     *bool `json:"led_enabled,omitempty"`
	DynQoSEnabled  *bool `json:"dyn_qos_enabled,omitempty"`
	DynQoSUpMbps   *int  `json:"dyn_qos_up_mbps,omitempty"`
	DynQoSDownMbps *int  `json:"dyn_qos_down_mbps,omitempty"`
}

// TimingPolicy controls readiness polling and confirm windows (zero user knobs;
// exposed only as internal Engine options for fast offline unit tests).
type TimingPolicy struct {
	PollInterval      time.Duration
	WiFiSettleGrace   time.Duration // Initial grace after wlansetall so async wlan_mgr transitions to busy
	WiFiReadyGuard    time.Duration // Stage 1 guardrail for radio/DFS reload
	WiFiConfirmWindow time.Duration // Stage 2 reconnect window after radio UP
	FastConfirmWindow time.Duration // Stage 2 confirm window for non-radio changes
}

func defaultTimingPolicy() TimingPolicy {
	return TimingPolicy{
		PollInterval:      2 * time.Second,
		WiFiSettleGrace:   5 * time.Second,
		WiFiReadyGuard:    180 * time.Second,
		WiFiConfirmWindow: 90 * time.Second,
		FastConfirmWindow: 60 * time.Second,
	}
}
