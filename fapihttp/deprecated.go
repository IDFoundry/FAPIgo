package fapihttp

import "net/http"

// Client is Fetcher's earlier name.
//
// Deprecated: use Fetcher. The name is removed in the release after
// v0.103.0.
type Client = Fetcher

// Config is FetcherConfig's earlier name.
//
// Deprecated: use FetcherConfig. The name is removed in the release
// after v0.103.0.
type Config = FetcherConfig

// New is NewFetcher's earlier name.
//
// Deprecated: use NewFetcher. The name is removed in the release after
// v0.103.0.
func New(client HTTPClient, cfg Config) (*Client, error) { return NewFetcher(client, cfg) }

// NewClient is NewHTTPClient's earlier name.
//
// Deprecated: use NewHTTPClient. The name is removed in the release
// after v0.103.0.
func NewClient(cfg TransportConfig) (*http.Client, error) { return NewHTTPClient(cfg) }

// RecommendedConfig is RecommendedFetcherConfig's earlier name.
//
// Deprecated: use RecommendedFetcherConfig. The name is removed in the
// release after v0.103.0.
func RecommendedConfig() Config { return RecommendedFetcherConfig() }
