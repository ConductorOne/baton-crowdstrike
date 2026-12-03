package connector

import (
	"context"
	"fmt"
	"net/url"

	cfg "github.com/conductorone/baton-crowdstrike/pkg/config"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/cli"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	"github.com/conductorone/baton-sdk/pkg/uhttp"
	"github.com/crowdstrike/gofalcon/falcon"
	fClient "github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/user_management"
	"google.golang.org/grpc/codes"
)

type Connector struct {
	client             *fClient.CrowdStrikeAPISpecification
	httpClient         *uhttp.BaseHttpClient
	host               string
	ingestPasswordRisk bool
	// skipRoleResourceType reports whether role is excluded from the sync
	// filter. Named for the skip condition so the zero value is safe: main.go
	// registers a zero-value Connector{} as the capabilities factory.
	skipRoleResourceType bool
	// skipDeviceResourceType reports whether device is excluded from the sync
	// filter; host_group grants have device principals, so they must be skipped
	// when device is not synced. Zero value is safe (see skipRoleResourceType).
	skipDeviceResourceType bool
}

func (o *Connector) ResourceSyncers(ctx context.Context) []connectorbuilder.ResourceSyncerV2 {
	// Shared EDR-detection snapshot + identity index for mcp_server, endpoint_user, and
	// ai_tool. Optional types are gated by C1 OptInRequired (not connector config kill
	// switches) so List always attempts upstream when C1 schedules the type.
	mcpSrc := newMCPSource(o.httpClient, o.host)
	return []connectorbuilder.ResourceSyncerV2{
		userBuilder(o.client, o.skipRoleResourceType),
		roleBuilder(o.client),
		securityInsightBuilder(o.client, o.httpClient, o.host, o.ingestPasswordRisk),
		mcpServerBuilder(o.client, mcpSrc),
		endpointUserBuilder(mcpSrc),
		aiToolBuilder(mcpSrc),
		hostGroupBuilder(o.client, o.skipDeviceResourceType),
		deviceBuilder(o.client),
	}
}

func (o *Connector) Metadata(ctx context.Context) (*v2.ConnectorMetadata, error) {
	return &v2.ConnectorMetadata{
		DisplayName: "CrowdStrike",
		Description: "Connector syncing CrowdStrike users, roles, host groups, devices, identity risk scores, optional shadow MCP / AI tool inventory, and endpoint users to Baton.",
		AccountCreationSchema: &v2.ConnectorAccountCreationSchema{
			FieldMap: map[string]*v2.ConnectorAccountCreationSchema_Field{
				"email": {
					DisplayName: "Email",
					Required:    true,
					Description: "Email address for the new user. Used as both the login (uid) and the email.",
					Field: &v2.ConnectorAccountCreationSchema_Field_StringField{
						StringField: &v2.ConnectorAccountCreationSchema_StringField{},
					},
					Placeholder: "jane.doe@example.com",
					Order:       1,
				},
				profileFieldFirstName: {
					DisplayName: "First Name",
					Required:    false,
					Description: "Given name of the user.",
					Field: &v2.ConnectorAccountCreationSchema_Field_StringField{
						StringField: &v2.ConnectorAccountCreationSchema_StringField{},
					},
					Placeholder: "Jane",
					Order:       2,
				},
				profileFieldLastName: {
					DisplayName: "Last Name",
					Required:    false,
					Description: "Family name of the user.",
					Field: &v2.ConnectorAccountCreationSchema_Field_StringField{
						StringField: &v2.ConnectorAccountCreationSchema_StringField{},
					},
					Placeholder: "Doe",
					Order:       3,
				},
			},
		},
	}, nil
}

// Validates that the user has access to all relevant endpoints.
func (o *Connector) Validate(ctx context.Context) (annotations.Annotations, error) {
	var limit int64 = 1

	// get user ids
	_, err := o.client.UserManagement.QueryUserV1(
		&user_management.QueryUserV1Params{
			Limit:   &limit,
			Context: ctx,
		},
	)
	if err != nil {
		return nil, wrapCrowdStrikeError(err, "validate: unable to query user ids")
	}

	// get role ids
	roleIDs, err := o.client.UserManagement.QueriesRolesV1(
		&user_management.QueriesRolesV1Params{
			Context: ctx,
		},
	)
	if err != nil {
		return nil, wrapCrowdStrikeError(err, "validate: unable to query role ids")
	}

	// get role details
	_, err = o.client.UserManagement.EntitiesRolesV1(
		&user_management.EntitiesRolesV1Params{
			Ids:     roleIDs.Payload.Resources,
			Context: ctx,
		},
	)
	if err != nil {
		return nil, wrapCrowdStrikeError(err, "validate: unable to retrieve role details")
	}

	return nil, nil
}

// New returns the CrowdStrike connector.
func New(ctx context.Context, cc *cfg.Crowdstrike, opts *cli.ConnectorOpts) (connectorbuilder.ConnectorBuilderV2, []connectorbuilder.Opt, error) {
	var cloudRegion falcon.CloudType
	switch cc.Region {
	case "us-1":
		cloudRegion = falcon.CloudUs1
	case "us-2":
		cloudRegion = falcon.CloudUs2
	case "eu-1":
		cloudRegion = falcon.CloudEu1
	case "us-gov-1":
		cloudRegion = falcon.CloudUsGov1
	default:
		return nil, nil, uhttp.WrapErrors(codes.InvalidArgument, fmt.Sprintf("invalid region: %s", cc.Region))
	}

	client, err := falcon.NewClient(&falcon.ApiConfig{
		ClientId:     cc.CrowdstrikeClientId,
		ClientSecret: cc.CrowdstrikeClientSecret,
		Cloud:        cloudRegion,
		HostOverride: cc.BaseUrl,
		Context:      ctx,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to initialize SDK client: %w", err)
	}

	// Mirror gofalcon's HostOverride so the Identity Protection client can be
	// pointed at a test server too; falls back to the region host in production.
	host := cloudRegion.Host()
	if cc.BaseUrl != "" {
		host = cc.BaseUrl
	}

	// The Identity Protection (GraphQL) and Alerts APIs share the same OAuth2
	// client-credentials grant against the same host, so one uhttp base client
	// serves both.
	tokenURL, err := url.Parse("https://" + host + "/oauth2/token")
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse oauth2 token url: %w", err)
	}
	oauthCreds := uhttp.NewOAuth2ClientCredentials(cc.CrowdstrikeClientId, cc.CrowdstrikeClientSecret, tokenURL, nil)
	oauthClient, err := oauthCreds.GetClient(ctx, uhttp.WithUserAgent("baton-crowdstrike"))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create oauth2 http client: %w", err)
	}
	httpClient, err := uhttp.NewBaseHttpClientWithContext(ctx, oauthClient)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create base http client: %w", err)
	}

	return &Connector{
		client:             client,
		httpClient:         httpClient,
		host:               host,
		ingestPasswordRisk: cc.CrowdstrikeIngestPasswordRisk,
		// nil opts means no filter, so nothing is skipped.
		skipRoleResourceType:   opts != nil && !opts.WillSyncResourceType(RoleResourceTypeID),
		skipDeviceResourceType: opts != nil && !opts.WillSyncResourceType(DeviceResourceTypeID),
	}, nil, nil
}
