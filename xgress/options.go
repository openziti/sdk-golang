/*
	Copyright NetFoundry Inc.

	Licensed under the Apache License, Version 2.0 (the "License");
	you may not use this file except in compliance with the License.
	You may obtain a copy of the License at

	https://www.apache.org/licenses/LICENSE-2.0

	Unless required by applicable law or agreed to in writing, software
	distributed under the License is distributed on an "AS IS" BASIS,
	WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
	See the License for the specific language governing permissions and
	limitations under the License.
*/

package xgress

import (
	"encoding/json"
	"math"
	"time"

	"github.com/pkg/errors"
)

// Options contains common Xgress configuration options
type Options struct {
	Mtu         int32
	RandomDrops bool
	Drop1InN    int32
	TxQueueSize int32

	TxPortalStartSize      uint32
	TxPortalMaxSize        uint32
	TxPortalMinSize        uint32
	TxPortalIncreaseThresh uint32
	TxPortalIncreaseScale  float64
	TxPortalRetxThresh     uint32
	TxPortalRetxScale      float64
	TxPortalDupAckThresh   uint32
	TxPortalDupAckScale    float64

	RxBufferSize uint32
	RetxStartMs  uint32
	RetxScale    float64
	RetxAddMs    uint32
	RetxMaxMs    uint32
	// RetxMaxScale caps how far duplicate acks raise the RetxScale multiplier, which sets the
	// retransmit threshold when RttVarScale is 0. 0 leaves it uncapped; otherwise it must be at
	// least RetxScale.
	RetxMaxScale float64
	MaxRttScale  uint16

	// RttVarScale is K in the retransmit threshold SRTT + max(K*RTTVAR, floor*SRTT) + RetxAddMs,
	// where SRTT and RTTVAR are the smoothed RTT and RTT deviation (RFC 6298) and floor is
	// RttVarFloorFraction plus its boost. 0 sets the threshold to SRTT*RetxScale + RetxAddMs
	// instead.
	RttVarScale uint16

	// RttVarFloorFraction is the threshold margin's minimum as a fraction of SRTT, which keeps
	// the threshold above SRTT on a link whose RTT barely varies. 0 disables it.
	RttVarFloorFraction float64

	// RttVarFloorBoostStep is added to the floor each time duplicate acks reach
	// TxPortalDupAckThresh, up to RttVarFloorBoostMax.
	RttVarFloorBoostStep float64

	// RttVarFloorBoostMax caps the boost RttVarFloorBoostStep adds to the floor.
	RttVarFloorBoostMax float64

	// RttVarFloorAckDecay is taken off the floor's boost each time acks grow the send window.
	RttVarFloorAckDecay float64

	// RttVarFloorTimeDecayPerSec is taken off the floor's boost for each second that passes.
	RttVarFloorTimeDecayPerSec float64

	MaxCloseWait        time.Duration
	GetCircuitTimeout   time.Duration
	CircuitStartTimeout time.Duration
	ConnectTimeout      time.Duration
}

func LoadOptions(data OptionsData) (*Options, error) {
	options := DefaultOptions()

	if value, found := data["options"]; found {
		data = value.(map[interface{}]interface{})

		if value, found := data["mtu"]; found {
			options.Mtu = int32(value.(int))
		}
		if value, found := data["randomDrops"]; found {
			options.RandomDrops = value.(bool)
		}
		if value, found := data["drop1InN"]; found {
			options.Drop1InN = int32(value.(int))
		}
		if value, found := data["txQueueSize"]; found {
			options.TxQueueSize = int32(value.(int))
		}

		if value, found := data["txPortalStartSize"]; found {
			options.TxPortalStartSize = uint32(value.(int))
		}
		if value, found := data["txPortalMinSize"]; found {
			options.TxPortalMinSize = uint32(value.(int))
		}
		if value, found := data["txPortalMaxSize"]; found {
			options.TxPortalMaxSize = uint32(value.(int))
		}
		if value, found := data["txPortalIncreaseThresh"]; found {
			options.TxPortalIncreaseThresh = uint32(value.(int))
		}
		if value, found := data["txPortalIncreaseScale"]; found {
			options.TxPortalIncreaseScale = value.(float64)
		}
		if value, found := data["txPortalRetxThresh"]; found {
			options.TxPortalRetxThresh = uint32(value.(int))
		}
		if value, found := data["txPortalRetxScale"]; found {
			options.TxPortalRetxScale = value.(float64)
		}
		if value, found := data["txPortalDupAckThresh"]; found {
			options.TxPortalDupAckThresh = uint32(value.(int))
		}
		if value, found := data["txPortalDupAckScale"]; found {
			options.TxPortalDupAckScale = value.(float64)
		}

		if value, found := data["rxBufferSize"]; found {
			options.RxBufferSize = uint32(value.(int))
		}
		if value, found := data["retxStartMs"]; found {
			options.RetxStartMs = uint32(value.(int))
		}
		if value, found := data["retxScale"]; found {
			options.RetxScale = value.(float64)
		}
		if value, found := data["retxAddMs"]; found {
			options.RetxAddMs = uint32(value.(int))
		}
		if value, found := data["retxMaxMs"]; found {
			options.RetxMaxMs = uint32(value.(int))
		}
		if value, found := data["maxRttScale"]; found {
			v := uint16(value.(int))
			if v == 1 {
				v = 2
			}
			options.MaxRttScale = v
		}

		if err := data.loadUint16("rttVarScale", &options.RttVarScale); err != nil {
			return nil, err
		}
		for _, f := range []struct {
			key   string
			field *float64
		}{
			{"retxMaxScale", &options.RetxMaxScale},
			{"rttVarFloorFraction", &options.RttVarFloorFraction},
			{"rttVarFloorBoostStep", &options.RttVarFloorBoostStep},
			{"rttVarFloorBoostMax", &options.RttVarFloorBoostMax},
			{"rttVarFloorAckDecay", &options.RttVarFloorAckDecay},
			{"rttVarFloorTimeDecayPerSec", &options.RttVarFloorTimeDecayPerSec},
		} {
			if err := data.loadNonNegativeFloat(f.key, f.field); err != nil {
				return nil, err
			}
		}
		if options.RetxMaxScale != 0 && options.RetxMaxScale < options.RetxScale {
			return nil, errors.Errorf("invalid 'retxMaxScale' value %v: must be 0 or at least 'retxScale' (%v)",
				options.RetxMaxScale, options.RetxScale)
		}

		if value, found := data["maxCloseWaitMs"]; found {
			options.MaxCloseWait = time.Duration(value.(int)) * time.Millisecond
		}

		if value, found := data["getCircuitTimeout"]; found {
			getCircuitTimeout, err := time.ParseDuration(value.(string))
			if err != nil {
				return nil, errors.Wrap(err, "invalid 'getCircuitTimeout' value")
			}
			options.GetCircuitTimeout = getCircuitTimeout
		}

		if value, found := data["circuitStartTimeout"]; found {
			circuitStartTimeout, err := time.ParseDuration(value.(string))
			if err != nil {
				return nil, errors.Wrap(err, "invalid 'circuitStartTimeout' value")
			}
			options.CircuitStartTimeout = circuitStartTimeout
		}

		if value, found := data["connectTimeout"]; found {
			connectTimeout, err := time.ParseDuration(value.(string))
			if err != nil {
				return nil, errors.Wrap(err, "invalid 'connectTimeout' value")
			}
			options.ConnectTimeout = connectTimeout
		}
	}

	return options, nil
}

// loadNonNegativeFloat sets *field from key when key is present. It accepts an integer and
// returns an error for any other type or a negative value.
func (data OptionsData) loadNonNegativeFloat(key string, field *float64) error {
	value, found := data[key]
	if !found {
		return nil
	}
	var f float64
	switch v := value.(type) {
	case float64:
		f = v
	case int:
		f = float64(v)
	default:
		return errors.Errorf("invalid '%s' value %v: must be a number", key, value)
	}
	if f < 0 {
		return errors.Errorf("invalid '%s' value %v: must not be negative", key, value)
	}
	*field = f
	return nil
}

// loadUint16 sets *field from key when key is present, and returns an error for a value that
// isn't an integer from 0 to math.MaxUint16.
func (data OptionsData) loadUint16(key string, field *uint16) error {
	value, found := data[key]
	if !found {
		return nil
	}
	v, ok := value.(int)
	if !ok || v < 0 || v > math.MaxUint16 {
		return errors.Errorf("invalid '%s' value %v: must be an integer from 0 to %d", key, value, math.MaxUint16)
	}
	*field = uint16(v)
	return nil
}

func DefaultOptions() *Options {
	return &Options{
		Mtu:                        0,
		RandomDrops:                false,
		Drop1InN:                   100,
		TxQueueSize:                1,
		TxPortalStartSize:          4 * 1024 * 1024,
		TxPortalMinSize:            16 * 1024,
		TxPortalMaxSize:            4 * 1024 * 1024,
		TxPortalIncreaseThresh:     28,
		TxPortalIncreaseScale:      1.0,
		TxPortalRetxThresh:         64,
		TxPortalRetxScale:          0.75,
		TxPortalDupAckThresh:       64,
		TxPortalDupAckScale:        0.9,
		RxBufferSize:               4 * 1024 * 1024,
		RetxStartMs:                200,
		RetxScale:                  1.5,
		RetxAddMs:                  0,
		RetxMaxMs:                  10000,
		RetxMaxScale:               4.0,
		MaxRttScale:                4,
		RttVarScale:                4,
		RttVarFloorFraction:        1.0,
		RttVarFloorBoostStep:       0.1,
		RttVarFloorBoostMax:        1.0,
		RttVarFloorAckDecay:        0.01,
		RttVarFloorTimeDecayPerSec: 0.01,
		MaxCloseWait:               30 * time.Second,
		GetCircuitTimeout:          30 * time.Second,
		CircuitStartTimeout:        3 * time.Minute,
		ConnectTimeout:             0, // operating system default
	}
}

func (options Options) String() string {
	data, err := json.Marshal(options)
	if err != nil {
		return err.Error()
	}
	return string(data)
}
