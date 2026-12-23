package devmock

import (
	"errors"
	"slices"
	"strconv"

	"zteplus/internal/config"
	"zteplus/internal/server"
)

func (b *Backend) Automation() server.AutomationView {
	s := b.Status()
	list, _ := b.ListSnapshots()
	b.mu.Lock()
	defer b.mu.Unlock()
	return server.AutomationView{Rules: append([]config.Rule{}, b.cfg.Automation...), Revision: strconv.Itoa(b.ruleRevision), Current: server.HealthSample{
		Epoch: "mock", Time: s.Time.Unix(), Uptime: s.UptimeS, Checked: s.Time.Unix(), Conditions: []string{},
		Flash: &s.Storage.PluginFreeBytes, Floor: s.Storage.PluginFloorBytes, Safe: s.SafeMode, Pending: s.UpdatePending, DNS: s.Adblock.RealRunning, Domains: s.Adblock.BlocklistDomains, Errors: s.Adblock.ErrorsToday, Snapshots: &list.Count, Baseline: list.HasBaseline, PasswordSet: b.passwordHash != "", AIWrite: b.cfg.AI.Enabled && b.cfg.AI.AllowWriteEnabled(),
	}}
}
func (b *Backend) SaveAutomation(rev string, rules []config.Rule) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if config.ValidateRules(rules, false) != nil || rev != strconv.Itoa(b.ruleRevision) {
		return errors.New("invalid rules")
	}
	b.cfg.Automation = slices.Clone(rules)
	b.ruleRevision++
	return nil
}
