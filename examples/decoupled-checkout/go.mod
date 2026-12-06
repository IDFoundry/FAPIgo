module go.idfoundry.dev/fapigo/examples/decoupled-checkout

go 1.26.11

require (
	go.idfoundry.dev/fapigo v0.0.0-00010101000000-000000000000
	go.idfoundry.dev/fapigo/examples/internal/demokit v0.0.0-00010101000000-000000000000
)

// The demo always builds against this checkout of the library, not a
// published release, so a library change and the demo using it land
// together.
replace (
	go.idfoundry.dev/fapigo => ../..
	go.idfoundry.dev/fapigo/examples/internal/demokit => ../internal/demokit
)
