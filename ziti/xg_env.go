package ziti

import (
	"github.com/openziti/metrics"
	"github.com/openziti/sdk-golang/v2/xgress"
)

type xgEnv struct {
	metrics xgress.Metrics
}

// NewXgressEnv returns the environment a context's SDK flow control connections share, which reports
// their xgress metrics to registry. It has no payload ingester: the connections accept payloads on
// the router channel's receive goroutine.
func NewXgressEnv(registry metrics.Registry) xgress.Env {
	return &xgEnv{
		metrics: xgress.NewMetrics(registry),
	}
}

func (x xgEnv) GetPayloadIngester() *xgress.PayloadIngester {
	return nil
}

func (x xgEnv) GetMetrics() xgress.Metrics {
	return x.metrics
}
