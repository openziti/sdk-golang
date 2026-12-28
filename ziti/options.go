package ziti

import (
	"time"

	"github.com/openziti/edge-api/rest_model"
)

type ServiceEventType string

const (
	ServiceAdded   ServiceEventType = "Added"
	ServiceRemoved ServiceEventType = "Removed"
	ServiceChanged ServiceEventType = "Changed"

	DefaultServiceRefreshInterval = 5 * time.Minute
	DefaultSessionRefreshInterval = time.Hour
	MinRefreshInterval            = time.Second
	DefaultRefreshJitter          = 0.1

	DefaultApiSessionCertCheckInterval = 30 * time.Second

	DefaultAuthBackoffInitial = 5 * time.Second
	DefaultAuthBackoffMax     = 1 * time.Minute
	DefaultAuthMaxElapsed     = 5 * time.Minute
)

type serviceCB func(eventType ServiceEventType, service *rest_model.ServiceDetail)

type Options struct {
	// Service refresh interval. May not be less than 1 second
	RefreshInterval time.Duration

	// Edge session refresh interval. Edge session only need to be refreshed if the list of available
	// edge routers has changed. This should be a relatively rare occurrence. If a dial fails, the
	// edge session will be refreshed regardless.
	// May not be less than 1 second
	SessionRefreshInterval time.Duration

	// ApiSessionCertCheckInterval is the interval used to check whether its API Session Certificate
	// is due for renewal. The certificate is renewed at a point between two thirds and five sixths of
	// its lifetime. Each context picks that point at random.
	// Defaults to 30 seconds. May not be less than 1 second
	ApiSessionCertCheckInterval time.Duration

	// RefreshJitter is a fraction (0.0–0.5) representing ±percentage of the refresh interval
	// to randomize. For example, 0.1 means each refresh will fire at a random time within ±10%
	// of the configured interval, helping avoid thundering-herd load spikes on the controller.
	RefreshJitter float64

	// HttpTimeout sets the overall timeout for individual HTTP requests to the
	// controller (OIDC auth, service list fetches, etc.). Defaults to 30 seconds.
	HttpTimeout time.Duration

	// AuthBackoffInitial is the initial backoff interval after a failed authentication
	// attempt. Subsequent failures double the interval (with jitter) up to
	// AuthBackoffMax. Defaults to 5 seconds.
	AuthBackoffInitial time.Duration

	// AuthBackoffMax is the maximum backoff interval between authentication attempts
	// after repeated failures. Defaults to 1 minute.
	AuthBackoffMax time.Duration

	// AuthMaxElapsed is the total time budget for RefreshApiSessionWithBackoff,
	// which retries the api-session refresh under the auth lock. Once exceeded,
	// the refresh gives up and the caller falls back to a full re-authentication.
	// Defaults to 5 minutes.
	AuthMaxElapsed time.Duration

	// RxBufferSizeWithoutSdkFlowControl is how many bytes of received data a connection without SDK
	// flow control queues for its application. Past it, data for every connection on the same router
	// connection waits for that application to read. Each queued message counts 512 bytes beyond its
	// data. Defaults to 4 MiB.
	RxBufferSizeWithoutSdkFlowControl uint32

	// E2EEHandshakeTimeout is how long a connection waits for its peer during the E2EE handshake.
	// Defaults to 10 seconds.
	E2EEHandshakeTimeout time.Duration

	// Deprecated: OnContextReady is a callback that is invoked after the first successful authentication request. It
	// does not delineate between fully and partially authenticated API Sessions. Use context.AddListener() with the events
	// EventAuthenticationStateFull, EventAuthenticationStatePartial, EventAuthenticationStateUnAuthenticated instead.
	OnContextReady func(ctx Context)

	// Deprecated: OnServiceUpdate is a callback that is invoked when a service changes its definition.
	// Use `zitiContext.AddListener(<eventName>, handler)` where `eventName` may be EventServiceAdded, EventServiceChanged, EventServiceRemoved.
	OnServiceUpdate     serviceCB
	EdgeRouterUrlFilter func(string) bool
}

func (self *Options) isEdgeRouterUrlAccepted(url string) bool {
	return self.EdgeRouterUrlFilter == nil || self.EdgeRouterUrlFilter(url)
}

var DefaultOptions = &Options{
	RefreshInterval:        DefaultServiceRefreshInterval,
	SessionRefreshInterval: DefaultSessionRefreshInterval,
	RefreshJitter:          DefaultRefreshJitter,
	AuthBackoffInitial:     DefaultAuthBackoffInitial,
	AuthBackoffMax:         DefaultAuthBackoffMax,
	AuthMaxElapsed:         DefaultAuthMaxElapsed,
	OnServiceUpdate:        nil,
}

type DialOptions struct {
	ConnectTimeout  time.Duration
	Identity        string
	AppData         []byte
	StickinessToken []byte

	// WARNING: Experimental setting, may be removed and/or defaults may change
	//
	// If set to true, flow-control is managed per circuit from the SDK. This prevents multiplexed
	// circuits from interfering with each other. Without it, the router can't slow an individual
	// circuit: each connection queues up to Options.RxBufferSizeWithoutSdkFlowControl its
	// application hasn't read, and past that, data for every circuit on the same router connection
	// waits for that reader. If the embedding application is only opening one circuit at a time,
	// then it should not make much difference. Setting this to true may affect network traffic.
	//
	// NOTES:
	// 1. Currently defaults to false, but may change to true in the future.
	// 2. Requires router side support
	// 3. Note that if config.MaxDefaultConnects is set to a value greater than one, the SDK will
	//    always use sdk flow-control, as otherwise multiple data channels can lead to out-of-order
	//    data corruption.
	// 4. Only applies to V1 dials and listens. The V2 dial path always uses sdk flow-control in
	//    the go sdk and ignores this flag.
	SdkFlowControl *bool

	// ForceConnectV1 skips the ConnectV2 path for this dial even when the router advertises V2
	// support, falling back to the legacy session-based Connect flow. Intended as an escape hatch;
	// leave nil/false for normal use.
	ForceConnectV1 *bool

	// E2EEModes limits the E2EE (end-to-end encryption) modes the dial offers to the ones it
	// lists, for example e2ee.ModeTls13. Empty, the default, offers every mode the SDK
	// implements. The dial fails with an error that matches edge.ErrE2eeNoSupportedMode when the
	// network allows none of the listed modes. Legacy E2EE is still used with a host or a
	// router that does not implement the listed modes, while the network allows it.
	E2EEModes []string
}

func (d DialOptions) GetConnectTimeout() time.Duration {
	return d.ConnectTimeout
}

type ListenOptions struct {
	// Initial static cost assigned to terminators for this service
	Cost uint16

	// Initial precedence assigned to terminators for this service
	Precedence Precedence

	// When using WaitForNEstablishedListeners, how long to wait before giving
	// if N listeners can't be established
	ConnectTimeout time.Duration

	// Maximum number of terminators to establish. If a value less than 1 is provided,
	// will default to 1. At most one terminator will be established per available
	// edge router. If both MaxConnections and MaxTerminators have non-zer values,
	// the value from MaxTerminators will be used
	//
	// Deprecated: used MaxTerminators instead.
	MaxConnections int

	// Maximum number of terminators to establish. If a value less than 1 is provided,
	// will default to 1. At most one terminator will be established per available
	// edge router. If both MaxConnections and MaxTerminators have non-zer values,
	// the value from MaxTerminators will be used
	MaxTerminators int

	// Instance name to assign to terminators for this service
	Identity string

	// Assign the name of the edge identity hosting the service to the terminator's instance name
	// Overrides any name specified using the Identity field in ListenOptions
	BindUsingEdgeIdentity bool

	// If set to true, requires that AcceptEdge is called on the edge.Listener
	ManualStart bool

	// NOTE: Experimental setting, may be removed and/or defaults may change
	//
	// If set to true, flow-control is managed per circuit from the SDK. This prevents multiplexed
	// circuits from interfering with each other. Without it, the router can't slow an individual
	// circuit: each connection queues up to Options.RxBufferSizeWithoutSdkFlowControl its
	// application hasn't read, and past that, data for every circuit on the same router connection
	// waits for that reader. If the embedding application is only opening one circuit at a time,
	// then it should not make much difference. Setting this to true may affect network traffic.
	//
	// Currently defaults to false, but may change to true in the future.
	// Requires router side support
	SdkFlowControl *bool

	// If set to true, the dialing identity's id and name will not be saved to the connection
	// when a dial request is received.
	DoNotSaveDialerIdentity bool

	// Wait for N listeners before returning from the Listen call. By default it will return
	// before any listeners have been established.
	WaitForNEstablishedListeners uint

	// E2EEModes limits the E2EE (end-to-end encryption) modes the listener offers to the ones
	// it lists, for example e2ee.ModeTls13. Empty, the default, offers every mode the SDK
	// implements. A bind fails with an error that matches edge.ErrE2eeNoSupportedMode when the
	// network allows none of the listed modes. Legacy E2EE is still used with a dialer or a
	// router that does not implement the listed modes, while the network allows it.
	E2EEModes []string
}

func DefaultListenOptions() *ListenOptions {
	return &ListenOptions{
		Cost:           0,
		Precedence:     PrecedenceDefault,
		ConnectTimeout: 5 * time.Second,
		MaxTerminators: 3,
	}
}
