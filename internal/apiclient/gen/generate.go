// ABOUTME: Generates client.gen.go, the Go client for the agent operations, from openapi.json.
// ABOUTME: The generator is pinned in tools/go.mod; TestClientInStep fails when the committed file differs.

// Package gen holds the Go client generated from the committed OpenAPI document
// for the operations the API client wrapper calls.
package gen

//go:generate go tool -modfile=../../../tools/go.mod oapi-codegen -config oapi-codegen.yaml -o client.gen.go ../../../openapi.json
