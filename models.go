package main

import (
	"strconv"
)

type AlertEvent struct {
	Timestamp   string          `json:"timestamp"`
	EventType   string          `json:"event_type"`
	SrcIP       string          `json:"src_ip"`
	DestIP      string          `json:"dest_ip"`
	SrcPort     int             `json:"src_port"`
	DestPort    int             `json:"dest_port"`
	Proto       string          `json:"proto"`
	Alert       *AlertInfo      `json:"alert,omitempty"`
	DNS         *DNSInfo        `json:"dns,omitempty"`
	HTTP        *HTTPInfo       `json:"http,omitempty"`
	TLS         *TLSInfo        `json:"tls,omitempty"`
	Flow        *FlowInfo       `json:"flow,omitempty"`
}

type AlertInfo struct {
	SignatureID int    `json:"signature_id"`
	Signature   string `json:"signature"`
	Category    string `json:"category"`
	Severity    int    `json:"severity"`
}

type DNSInfo struct {
	RRName string `json:"rrname"`
	RRType string `json:"rrtype"`
	RData  string `json:"rdata"`
}

type HTTPInfo struct {
	Hostname string `json:"hostname"`
	URL      string `json:"url"`
	Method   string `json:"http_method"`
}

type TLSInfo struct {
	SNI       string `json:"sni"`
	Version   string `json:"version"`
	Cipher    string `json:"cipher"`
	CertCount int    `json:"cert_count"`
}

type FlowInfo struct {
	Start         string `json:"start"`
	End           string `json:"end"`
	BytesToclient int64  `json:"bytes_toclient"`
	BytesToserver int64  `json:"bytes_toserver"`
	PktsToclient  int    `json:"pkts_toclient"`
	PktsToserver  int    `json:"pkts_toserver"`
}

type Verdict struct {
	IsRealThreat bool   `json:"is_real_threat"`
	Severity     string `json:"severity"`
	Title        string `json:"title"`
	Explanation  string `json:"explanation"`
	Action       string `json:"action"`
	BanIP        string `json:"ban_ip,omitempty"`
}

type ContextEvent struct {
	EventType string          `json:"event_type"`
	Timestamp string          `json:"timestamp"`
	SrcIP     string          `json:"src_ip"`
	DestIP    string          `json:"dest_ip"`
	DNS       *DNSInfo        `json:"dns,omitempty"`
	HTTP      *HTTPInfo       `json:"http,omitempty"`
	TLS       *TLSInfo        `json:"tls,omitempty"`
}

type CompactAlert struct {
	SignatureID int    `json:"signature_id"`
	Signature   string `json:"signature"`
	Category    string `json:"category"`
	Severity    int    `json:"severity"`
}

type CompactContext struct {
	Type  string `json:"type"`
	Src   string `json:"src"`
	Dest  string `json:"dest"`
	Query string `json:"query,omitempty"`
	Host  string `json:"host,omitempty"`
	URL   string `json:"url,omitempty"`
	SNI   string `json:"sni,omitempty"`
}

type AIPayload struct {
	Alert                CompactAlert     `json:"alert"`
	SrcIP                string           `json:"src_ip"`
	SrcPort              int              `json:"src_port"`
	DestIP               string           `json:"dest_ip"`
	DestPort             int              `json:"dest_port"`
	Proto                string           `json:"proto"`
	RecentRelatedEvents  []CompactContext `json:"recent_related_events"`
}

type BenignCacheEntry struct {
	Timestamp     float64 `json:"ts"`
	ContextMtime  float64 `json:"context_mtime"`
	Signature     string  `json:"signature"`
	Title         string  `json:"title"`
}

type DiscordEmbed struct {
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Color       int                    `json:"color"`
	Fields      []DiscordEmbedField    `json:"fields"`
}

type DiscordEmbedField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline"`
}

type DiscordPayload struct {
	Embeds []DiscordEmbed `json:"embeds"`
}

type Stats struct {
	AlertsTotal   int
	SkippedNoisy  int
	SkippedCached int
	SkippedDedup  int
	Triaged       int
}

func (e *AlertEvent) GetSeverity() int {
	if e.Alert != nil {
		return e.Alert.Severity
	}
	return 3
}

func (e *AlertEvent) GetSrcIP() string {
	return e.SrcIP
}

func (e *AlertEvent) GetDestIP() string {
	return e.DestIP
}

func (e *AlertEvent) GetSignature() string {
	if e.Alert != nil {
		return e.Alert.Signature
	}
	return "N/A"
}

func (e *AlertEvent) GetSignatureID() int {
	if e.Alert != nil {
		return e.Alert.SignatureID
	}
	return 0
}

func (e *AlertEvent) GetFlowString() string {
	return formatFlow(e.SrcIP, e.SrcPort, e.DestIP, e.DestPort)
}

func formatFlow(srcIP string, srcPort int, destIP string, destPort int) string {
	return srcIP + ":" + intToString(srcPort) + " -> " + destIP + ":" + intToString(destPort)
}

func intToString(i int) string {
	return strconv.Itoa(i)
}