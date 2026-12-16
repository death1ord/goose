package deadcode

import "github.com/death1ord/goose/internal/graph"

func (a *Analysis) consumerUses() graph.ConsumerUses {
	return graph.ScanConsumers(a.Proj, a.Cfg, a.Opts.Production)
}
