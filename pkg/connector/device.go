package connector

import (
	"context"
	"fmt"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	fClient "github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/hosts"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// deviceClient is the subset of the CrowdStrike hosts API this syncer uses;
// the vendored spec's client.Hosts (hosts.ClientService) satisfies it, so
// *fClient.CrowdStrikeAPISpecification provides it.
type deviceClient interface {
	QueryDevicesByFilter(params *hosts.QueryDevicesByFilterParams, opts ...hosts.ClientOption) (*hosts.QueryDevicesByFilterOK, error)
	GetDeviceDetailsV2(params *hosts.GetDeviceDetailsV2Params, opts ...hosts.ClientOption) (*hosts.GetDeviceDetailsV2OK, error)
}

type deviceResourceType struct {
	resourceType *v2.ResourceType
	client       deviceClient
}

func deviceBuilder(client *fClient.CrowdStrikeAPISpecification) *deviceResourceType {
	// client.Hosts is the vendored hosts.ClientService, which satisfies the
	// deviceClient seam above. A nil spec (zero-value Connector in tests)
	// yields a nil client; registration only ever reads ResourceType.
	var hc deviceClient
	if client != nil {
		hc = client.Hosts
	}
	return &deviceResourceType{resourceType: resourceTypeDevice, client: hc}
}

func (d *deviceResourceType) ResourceType(ctx context.Context) *v2.ResourceType {
	return d.resourceType
}

// deviceResource converts a CrowdStrike device into a Baton app resource keyed
// on the stable native device id (AID). DeviceDevice.Groups is deliberately
// ignored: membership grants are read only from host_group.Grants().
func deviceResource(dev *models.DeviceapiDeviceSwagger) (*v2.Resource, error) {
	if dev == nil || dev.DeviceID == nil {
		return nil, fmt.Errorf("device: missing device id")
	}

	displayName := dev.Hostname
	if displayName == "" {
		displayName = *dev.DeviceID
	}

	return rs.NewAppResource(displayName, resourceTypeDevice, *dev.DeviceID, nil,
		rs.WithExternalID(&v2.ExternalId{Id: *dev.DeviceID}),
		rs.WithResourceProfile(map[string]interface{}{"device_id": *dev.DeviceID, "hostname": dev.Hostname}))
}

// List returns CrowdStrike devices in two phases per page: a paged AID query,
// then one details call for that page's ids. Pagination termination is
// governed by the FIRST-phase response.
func (d *deviceResourceType) List(ctx context.Context, _ *v2.ResourceId, opts rs.SyncOpAttrs) ([]*v2.Resource, *rs.SyncOpResults, error) {
	bag, offset, err := parsePageToken(opts.PageToken.Token, &v2.ResourceId{ResourceType: resourceTypeDevice.Id})
	if err != nil {
		return nil, nil, err
	}

	resp, err := d.client.QueryDevicesByFilter(&hosts.QueryDevicesByFilterParams{
		Limit:   &ResourcesPageSize,
		Offset:  &offset,
		Context: ctx,
	})
	if err != nil {
		return nil, nil, wrapCrowdStrikeError(err, "device list: failed to query device ids")
	}

	var rateLimitInfo []RateLimitInfo

	rateLimitInfo = append(
		rateLimitInfo,
		NewRateLimitInfo(
			resp.XRateLimitLimit,
			resp.XRateLimitRemaining,
		),
	)

	if resp.Payload == nil {
		return nil, nil, fmt.Errorf("device list: empty payload")
	}

	if len(resp.Payload.Resources) == 0 {
		annos := WithRateLimitAnnotations(rateLimitInfo...)

		return nil, &rs.SyncOpResults{Annotations: annos}, nil
	}

	nextPage, err := handleNextPage(bag, offset+ResourcesPageSize)
	if err != nil {
		return nil, nil, err
	}

	details, err := d.client.GetDeviceDetailsV2(&hosts.GetDeviceDetailsV2Params{
		Ids:     resp.Payload.Resources,
		Context: ctx,
	})
	if err != nil {
		return nil, nil, wrapCrowdStrikeError(err, "device list: failed to get device details")
	}

	rateLimitInfo = append(
		rateLimitInfo,
		NewRateLimitInfo(
			details.XRateLimitLimit,
			details.XRateLimitRemaining,
		),
	)

	annos := WithRateLimitAnnotations(rateLimitInfo...)

	if details.Payload == nil {
		return nil, nil, fmt.Errorf("device list: empty payload")
	}

	var rv []*v2.Resource
	for _, dev := range details.Payload.Resources {
		dr, err := deviceResource(dev)
		if err != nil {
			return nil, nil, fmt.Errorf("device list: %w", err)
		}
		rv = append(rv, dr)
	}

	if resp.Payload.Meta == nil || resp.Payload.Meta.Pagination == nil {
		return rv, &rs.SyncOpResults{Annotations: annos}, nil
	}

	isLastPage, err := resp.Payload.Meta.Pagination.LastPage()
	if err != nil {
		return nil, nil, err
	}

	if isLastPage {
		return rv, &rs.SyncOpResults{Annotations: annos}, nil
	}

	return rv, &rs.SyncOpResults{NextPageToken: nextPage, Annotations: annos}, nil
}

// Entitlements returns no device-level entitlements; host groups own
// grantable membership.
func (d *deviceResourceType) Entitlements(ctx context.Context, resource *v2.Resource, opts rs.SyncOpAttrs) ([]*v2.Entitlement, *rs.SyncOpResults, error) {
	return nil, nil, nil
}

// Grants returns no device-level grants; host group membership is read from
// the host group side.
func (d *deviceResourceType) Grants(ctx context.Context, resource *v2.Resource, opts rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
	return nil, nil, nil
}
