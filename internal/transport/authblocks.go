package transport

import "encoding/json"

// RawAuthBlocks keeps connector inputs opaque for API lookups and MCP audit.
// Only the selected provider decodes its block. Audit records only known keys.
type RawAuthBlocks struct {
	AKS        json.RawMessage `json:"aks_auth"`
	AWS        json.RawMessage `json:"aws_auth"`
	Azure      json.RawMessage `json:"azure_auth"`
	EKS        json.RawMessage `json:"eks_auth"`
	GCP        json.RawMessage `json:"gcp_auth"`
	GKE        json.RawMessage `json:"gke_auth"`
	Kubernetes json.RawMessage `json:"kubernetes_auth"`
}

type authBlock struct {
	name string
	raw  json.RawMessage
}

// Keep the entries in audit key order. Never derive a logged key from caller text.
func (b *RawAuthBlocks) entries() []authBlock {
	return []authBlock{
		{"aks", b.AKS},
		{"aws", b.AWS},
		{"azure", b.Azure},
		{"eks", b.EKS},
		{"gcp", b.GCP},
		{"gke", b.GKE},
		{"kubernetes", b.Kubernetes},
	}
}

// Selected returns the connector's original JSON, treating null as absent.
func (b *RawAuthBlocks) Selected(connector string) json.RawMessage {
	for _, block := range b.entries() {
		if block.name == connector && string(block.raw) != "null" {
			return block.raw
		}
	}
	return nil
}

// Keys lists every known key supplied by the caller, including explicit nulls.
func (b *RawAuthBlocks) Keys() []string {
	var keys []string
	for _, block := range b.entries() {
		if block.raw != nil {
			keys = append(keys, block.name+"_auth")
		}
	}
	return keys
}
