package controllers

import (
	"sync"
	"time"

	"github.com/kuadrant/authorino/pkg/utils"
)

func NewStatusReportMap() *StatusReportMap {
	return &StatusReportMap{
		statuses: make(map[string]StatusReport),
	}
}

type StatusReportMap struct {
	statuses map[string]StatusReport
	mu       sync.RWMutex
}

func (m *StatusReportMap) Get(id string) (status StatusReport, found bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	status, found = m.statuses[id]
	return
}

func (m *StatusReportMap) Set(id, reason, message string, hosts []string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.statuses[id] = StatusReport{
		Reason:        reason,
		Message:       message,
		LinkedHosts:   hosts,
		LastUpdatedAt: time.Now(),
	}
}

// SetMigratedPolicies records the names of OPA policies that are being adapted
// from Rego v0 to v1 at runtime. Pass nil to clear.
func (m *StatusReportMap) SetMigratedPolicies(id string, policies []string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	current := m.statuses[id]
	current.MigratedPolicies = policies
	m.statuses[id] = current
}

func (m *StatusReportMap) ReadAll() map[string]StatusReport {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return utils.CopyMap(m.statuses)
}

func (m *StatusReportMap) Clear(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	delete(m.statuses, id)
}

type StatusReport struct {
	Reason           string
	Message          string
	LinkedHosts      []string
	MigratedPolicies []string
	LastUpdatedAt    time.Time
}
