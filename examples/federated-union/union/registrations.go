package union

import (
	"sort"
	"strings"
	"sync"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
)

// requirements is what c's identity provider holds the service whose
// Entity Identifier is entityID to: the ID token algorithm c requires of
// it, or nothing.
func (w *World) requirements(c country, entityID string) federation.EntityRequirements {
	for host, alg := range c.requires {
		if w.entityID(host) == entityID {
			return federation.EntityRequirements{IDToken: []fapi.SignatureAlgorithm{alg}}
		}
	}
	return federation.EntityRequirements{}
}

// registration is an identity provider's latest automatic registration
// of a service, or its refusal to register it, for the console's panel.
type registration struct {
	Provider, Service string

	// Lists is the ID token algorithms the service's metadata lists,
	// Requires the one the provider holds it to, and Registered the one
	// it was registered with. Each is "" when there is none.
	Lists, Requires, Registered string

	// Signs is what the service was registered to sign its client
	// assertions and request objects with.
	Signs string

	// Refused is why the provider refused to register the service, when
	// it did.
	Refused string
}

// registrationLog is each identity provider's latest registration of
// each service.
type registrationLog struct {
	mu     sync.Mutex
	latest map[[2]string]registration // by provider and service
}

func (l *registrationLog) record(r registration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.latest == nil {
		l.latest = map[[2]string]registration{}
	}
	l.latest[[2]string{r.Provider, r.Service}] = r
}

// registered records c's identity provider registering a service with
// algs, from its OnRegistered hook.
func (l *registrationLog) registered(w *World, c country, algs federation.RegisteredAlgorithms) {
	lists := strings.Join(algs.IDToken.Supported, ", ")
	if lists == "" {
		lists = algs.IDToken.Declared
	}
	l.record(registration{
		Provider: c.idpName, Service: w.displayName(algs.EntityID),
		Lists: lists, Requires: required(w.requirements(c, algs.EntityID)), Registered: joinAlgorithms(algs.IDToken.Registered),
		Signs: joinAlgorithms(algs.ClientAssertion.Registered) + " / " + joinAlgorithms(algs.RequestObject.Registered),
	})
}

// refused records c's identity provider refusing to register the
// service entityID, from its OnResolutionFailure hook. What a refused
// service lists is shown from the service itself: the provider never
// got as far as reading it, or wouldn't say.
func (l *registrationLog) refused(w *World, c country, entityID string, err error) {
	r := registration{
		Provider: c.idpName, Service: w.displayName(entityID),
		Requires: required(w.requirements(c, entityID)), Refused: err.Error(),
	}
	if rp := w.serviceByID(entityID); rp != nil {
		r.Lists = joinAlgorithms(rp.idTokenAlgorithms())
	}
	l.record(r)
}

// list is every provider's latest registration of every service,
// ordered by service, then provider.
func (l *registrationLog) list() []registration {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]registration, 0, len(l.latest))
	for _, r := range l.latest {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Service != out[j].Service {
			return out[i].Service < out[j].Service
		}
		return out[i].Provider < out[j].Provider
	})
	return out
}

// required is the ID token algorithm req holds a service to, or "".
func required(req federation.EntityRequirements) string {
	return joinAlgorithms(req.IDToken)
}

func joinAlgorithms(algs []fapi.SignatureAlgorithm) string {
	return strings.Join(algorithmNames(algs), ", ")
}

// algorithmNames is algs as metadata names them, nil for none.
func algorithmNames(algs []fapi.SignatureAlgorithm) []string {
	var names []string
	for _, alg := range algs {
		names = append(names, alg.String())
	}
	return names
}

// serviceByID is the demo's service whose Entity Identifier is id, or
// nil.
func (w *World) serviceByID(id string) *relyingParty {
	for _, rp := range w.services {
		if rp.entity.id == id {
			return rp
		}
	}
	return nil
}
