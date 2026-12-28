module go.idfoundry.dev/fapigo/conformance/server/production-as

go 1.27.5

require (
	github.com/jackc/pgx/v5 v5.13.0
	go.idfoundry.dev/fapigo v0.103.0
	go.idfoundry.dev/fapigo/sqlstore v0.0.0-00010101000000-000000000000
	modernc.org/sqlite v1.63.0
)

require (
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.3 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	golang.org/x/sync v0.24.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/text v0.41.0 // indirect
	modernc.org/libc v1.80.1 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)

// Always built against this checkout of the library and its sqlstore
// module, not a published release: the conformance run tests the commit
// it runs on.
replace (
	go.idfoundry.dev/fapigo => ../../..
	go.idfoundry.dev/fapigo/sqlstore => ../../../sqlstore
)
