package auth

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/url"

	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

const mcpChargedSendID = "cynative.MCPChargedSend"

var errMCPAWSPlaceholderSend = errors.New("cynative mcp: AWS SDK send outside the charged client")

// awsPlaceholderClient is the client the SDK holds under MCP. The SDK adds the
// custom CA bundle to it, but every service send goes through mcpChargedSend,
// so a request that reaches this client is refused before any dial.
func (e *Egress) awsPlaceholderClient() *awshttp.BuildableClient {
	return awshttp.NewBuildableClient().WithTransportOptions(func(tr *http.Transport) {
		tr.Proxy = func(*http.Request) (*url.URL, error) { return nil, errMCPAWSPlaceholderSend }
		tr.ForceAttemptHTTP2 = false
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	})
}

// mcpChargedSend is the terminal deserialize middleware under MCP. It sends
// through the charged client and never calls the SDK's own send handler.
type mcpChargedSend struct {
	client smithyhttp.ClientDo
}

func (mcpChargedSend) ID() string { return mcpChargedSendID }

func (m mcpChargedSend) HandleDeserialize(
	ctx context.Context, in middleware.DeserializeInput, _ middleware.DeserializeHandler,
) (middleware.DeserializeOutput, middleware.Metadata, error) {
	raw, metadata, err := smithyhttp.NewClientHandlerWithOptions(m.client).Handle(ctx, in.Request)

	return middleware.DeserializeOutput{RawResponse: raw}, metadata, err
}

func addMCPChargedSend(client *http.Client) func(*middleware.Stack) error {
	return func(stack *middleware.Stack) error {
		return stack.Deserialize.Add(mcpChargedSend{client: client}, middleware.After)
	}
}

// removeMCPChargedSend strips the shim from a stack that must use its own
// client, such as the container credential provider.
func removeMCPChargedSend(stack *middleware.Stack) error {
	if _, ok := stack.Deserialize.Get(mcpChargedSendID); !ok {
		return nil
	}
	_, err := stack.Deserialize.Remove(mcpChargedSendID)

	return err
}
