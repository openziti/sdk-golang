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

package network

import (
	"fmt"

	"github.com/openziti/channel/v5"
	"github.com/openziti/edge-api/rest_model"
	"github.com/openziti/foundation/v2/stringz"
	"github.com/openziti/sdk-golang/v2/ziti/edge"
	"github.com/openziti/sdk-golang/v2/ziti/edge/e2ee"
	"github.com/sirupsen/logrus"
)

// newE2EEOffer returns the E2EE offer for a dial or a bind of service over this router conn. It
// returns nil when negotiation is nil. It returns a ConnError with CauseE2eeLegacyNotAllowed
// when the edge router does not implement E2EE and the network does not allow Legacy E2EE.
func (conn *routerConn) newE2EEOffer(negotiation *e2ee.Negotiation, role e2ee.Role, service *rest_model.ServiceDetail) (*e2ee.Offer, error) {
	if negotiation == nil {
		return nil, nil
	}

	offer, err := negotiation.NewOffer(role, conn.IsRouterCapable(edge.RouterCapabilityE2EE))
	if err != nil {
		return nil, &edge.ConnError{
			ServiceName: stringz.OrEmpty(service.Name),
			ServiceId:   stringz.OrEmpty(service.ID),
			RouterName:  conn.GetRouterName(),
			RouterId:    conn.GetRouterId(),
			Cause:       edge.CauseE2eeLegacyNotAllowed,
			Err:         err,
		}
	}

	return offer, nil
}

// sendsLegacyKey reports whether a dial or a bind with offer sends its Legacy E2EE public key.
// A nil offer sends it.
func sendsLegacyKey(offer *e2ee.Offer) bool {
	return offer == nil || offer.AllowsLegacy()
}

// applyE2EEOffer writes the headers of offer to a Connect or a Bind. A nil offer writes nothing.
func applyE2EEOffer(offer *e2ee.Offer, msg *channel.Message) {
	if offer != nil {
		offer.ApplyTo(msg.Headers)
	}
}

// checkE2EEReply checks the E2EE mode and the Circuit JWT an edge router sent for a circuit
// against offer. msg is the StateConnected of a dial or the Dial a host received. A nil offer
// and an offer that sent no modes check nothing.
func checkE2EEReply(logger *logrus.Entry, offer *e2ee.Offer, msg *channel.Message, circuitId string) error {
	if offer == nil || len(offer.Modes()) == 0 {
		return nil
	}

	mode, _, err := offer.Check(msg.Headers, circuitId)
	if err != nil {
		logger.WithError(err).Error("E2EE negotiation failed")
		return fmt.Errorf("E2EE negotiation failed: %w", err)
	}

	logger.WithField("e2eeMode", mode).Info("E2EE mode selected")

	if mode != e2ee.ModeLegacy {
		return fmt.Errorf("E2EE mode %q is not implemented", mode)
	}

	return nil
}
