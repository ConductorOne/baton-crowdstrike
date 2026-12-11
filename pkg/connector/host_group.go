package connector

import (
	"context"
	"fmt"
	"regexp"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	ent "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	grant "github.com/conductorone/baton-sdk/pkg/types/grant"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-sdk/pkg/uhttp"
	fClient "github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/host_group"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/go-openapi/swag/conv"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
)

const hostGroupMembership = "member"

// deviceAIDPattern matches a CrowdStrike AID: 32 hex characters. The device
// id is interpolated into a device_id FQL filter by
// buildPerformGroupActionBody, so it is validated before use — a value
// containing a quote would otherwise change which hosts the action selects.
var deviceAIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

// hostGroupClient is the subset of the CrowdStrike host_group API this
// syncer uses; the vendored spec's client.HostGroup (host_group.ClientService)
// satisfies it, so *fClient.CrowdStrikeAPISpecification provides it.
type hostGroupClient interface {
	QueryCombinedHostGroups(params *host_group.QueryCombinedHostGroupsParams, opts ...host_group.ClientOption) (*host_group.QueryCombinedHostGroupsOK, error)
	QueryCombinedGroupMembers(params *host_group.QueryCombinedGroupMembersParams, opts ...host_group.ClientOption) (*host_group.QueryCombinedGroupMembersOK, error)
	PerformGroupAction(params *host_group.PerformGroupActionParams, opts ...host_group.ClientOption) (*host_group.PerformGroupActionOK, error)
}

type hostGroupResourceType struct {
	resourceType *v2.ResourceType
	client       hostGroupClient
}

func hostGroupBuilder(client *fClient.CrowdStrikeAPISpecification, skipDeviceResourceType bool) *hostGroupResourceType {
	// client.HostGroup is the vendored host_group.ClientService, which satisfies
	// the hostGroupClient seam above. A nil spec (zero-value Connector in tests)
	// yields a nil client; registration only ever reads ResourceType.
	var hg hostGroupClient
	if client != nil {
		hg = client.HostGroup
	}
	// The type's only grants are device memberships, so when device is excluded
	// from the sync the grants pass is skipped too. Clone the package var (a
	// CLONE, never mutated — mirrors user.go's guard shape).
	rt := proto.Clone(resourceTypeHostGroup).(*v2.ResourceType)
	if skipDeviceResourceType {
		annos := annotations.Annotations(rt.GetAnnotations())
		annos.Update(&v2.SkipGrants{})
		rt.Annotations = annos
	}
	return &hostGroupResourceType{resourceType: rt, client: hg}
}

func (h *hostGroupResourceType) ResourceType(ctx context.Context) *v2.ResourceType {
	return h.resourceType
}

// hostGroupResource converts a CrowdStrike host group into a Baton group
// resource keyed on the stable native group id, with the group type carried
// in the profile.
func hostGroupResource(hg *models.HostGroupsHostGroupV1) (*v2.Resource, error) {
	if hg == nil || hg.ID == nil {
		return nil, fmt.Errorf("host group: missing id")
	}

	displayName := "Unknown"
	if hg.Name != nil {
		displayName = *hg.Name
	}
	description := ""
	if hg.Description != nil {
		description = *hg.Description
	}
	groupType := hg.GroupType

	return rs.NewGroupResource(
		displayName,
		resourceTypeHostGroup,
		*hg.ID,
		nil,
		rs.WithExternalID(&v2.ExternalId{Id: *hg.ID}),
		rs.WithResourceProfile(map[string]interface{}{
			"group_id":    *hg.ID,
			"name":        displayName,
			"description": description,
			"group_type":  groupType,
		}),
	)
}

// List returns CrowdStrike host groups, one paginated combined call per page.
func (h *hostGroupResourceType) List(ctx context.Context, _ *v2.ResourceId, opts rs.SyncOpAttrs) ([]*v2.Resource, *rs.SyncOpResults, error) {
	bag, offset, err := parsePageToken(opts.PageToken.Token, &v2.ResourceId{ResourceType: resourceTypeHostGroup.Id})
	if err != nil {
		return nil, nil, err
	}

	resp, err := h.client.QueryCombinedHostGroups(&host_group.QueryCombinedHostGroupsParams{
		Limit:   &ResourcesPageSize,
		Offset:  &offset,
		Context: ctx,
	})
	if err != nil {
		return nil, nil, wrapCrowdStrikeError(err, "host group list: failed to query combined host groups")
	}

	annos := WithRateLimitAnnotations(NewRateLimitInfo(resp.XRateLimitLimit, resp.XRateLimitRemaining))

	if resp.Payload == nil {
		return nil, nil, fmt.Errorf("host group list: empty payload")
	}

	if len(resp.Payload.Resources) == 0 {
		return nil, &rs.SyncOpResults{Annotations: annos}, nil
	}

	nextPage, err := handleNextPage(bag, offset+ResourcesPageSize)
	if err != nil {
		return nil, nil, err
	}

	var rv []*v2.Resource
	for _, hg := range resp.Payload.Resources {
		hgr, err := hostGroupResource(hg)
		if err != nil {
			return nil, nil, fmt.Errorf("host group list: %w", err)
		}
		rv = append(rv, hgr)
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

// Entitlements exposes a single "member" assignment on each host group that
// devices (hosts) are granted against.
func (h *hostGroupResourceType) Entitlements(ctx context.Context, resource *v2.Resource, opts rs.SyncOpAttrs) ([]*v2.Entitlement, *rs.SyncOpResults, error) {
	var rv []*v2.Entitlement

	assignmentOptions := []ent.EntitlementOption{
		ent.WithGrantableTo(resourceTypeDevice),
		ent.WithDisplayName(fmt.Sprintf("%s Member %s", resource.DisplayName, hostGroupMembership)),
		ent.WithDescription(fmt.Sprintf("Membership in CrowdStrike host group %s", resource.DisplayName)),
	}

	rv = append(rv, ent.NewAssignmentEntitlement(
		resource,
		hostGroupMembership,
		assignmentOptions...,
	))

	return rv, nil, nil
}

// Grants emits the device memberships of a host group, read from the
// group-members combined endpoint with the group's direct ID selector.
func (h *hostGroupResourceType) Grants(ctx context.Context, resource *v2.Resource, opts rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
	groupID := resource.Id.Resource

	bag, offset, err := parsePageToken(opts.PageToken.Token, &v2.ResourceId{ResourceType: resourceTypeHostGroup.Id, Resource: groupID})
	if err != nil {
		return nil, nil, err
	}

	resp, err := h.client.QueryCombinedGroupMembers(&host_group.QueryCombinedGroupMembersParams{
		ID:      &groupID,
		Limit:   &ResourcesPageSize,
		Offset:  &offset,
		Context: ctx,
	})
	if err != nil {
		return nil, nil, wrapCrowdStrikeError(err, "host group grants: failed to query group members")
	}

	annos := WithRateLimitAnnotations(NewRateLimitInfo(resp.XRateLimitLimit, resp.XRateLimitRemaining))

	if resp.Payload == nil {
		return nil, nil, fmt.Errorf("host group grants: empty payload")
	}

	var rv []*v2.Grant
	for _, dev := range resp.Payload.Resources {
		if dev.DeviceID == nil {
			return nil, nil, fmt.Errorf("host group grants: member of group %s has no device id", groupID)
		}

		deviceResID, err := rs.NewResourceID(resourceTypeDevice, *dev.DeviceID)
		if err != nil {
			return nil, nil, fmt.Errorf("host group grants: failed to create device resource id: %w", err)
		}

		deviceRes := resourceExternalID(v2.Resource_builder{Id: deviceResID}.Build(), *dev.DeviceID)
		rv = append(rv, grant.NewGrant(resource, hostGroupMembership, deviceRes))
	}

	nextPage, err := handleNextPage(bag, offset+ResourcesPageSize)
	if err != nil {
		return nil, nil, err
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

func (h *hostGroupResourceType) Grant(ctx context.Context, principal *v2.Resource, entitlement *v2.Entitlement) (annotations.Annotations, error) {
	l := ctxzap.Extract(ctx)

	if principal.Id.ResourceType != resourceTypeDevice.Id {
		l.Debug(
			"crowdstrike-connector grant: only devices can be granted host group membership",
			zap.String("principal_id", principal.Id.Resource),
			zap.String("principal_type", principal.Id.ResourceType),
		)

		return nil, uhttp.WrapErrors(codes.InvalidArgument, "only devices can be granted host group membership")
	}

	deviceID := resourceExternalIDOf(principal)
	if deviceID == "" {
		return nil, uhttp.WrapErrors(codes.InvalidArgument, fmt.Sprintf("device principal %s has no external id", principal.Id.Resource))
	}

	if !deviceAIDPattern.MatchString(deviceID) {
		return nil, uhttp.WrapErrors(codes.InvalidArgument, fmt.Sprintf("device principal external id %q is not a CrowdStrike AID (32 hex chars)", deviceID))
	}

	groupID := entitlement.Resource.Id.Resource

	return h.performGroupAction(ctx, true, "add-hosts", groupID, deviceID)
}

func (h *hostGroupResourceType) Revoke(ctx context.Context, grant *v2.Grant) (annotations.Annotations, error) {
	l := ctxzap.Extract(ctx)

	principal := grant.Principal

	if principal.Id.ResourceType != resourceTypeDevice.Id {
		l.Debug(
			"crowdstrike-connector revoke: only devices can have host group membership revoked",
			zap.String("principal_id", principal.Id.Resource),
			zap.String("principal_type", principal.Id.ResourceType),
		)

		return nil, uhttp.WrapErrors(codes.InvalidArgument, "only devices can have host group membership revoked")
	}

	deviceID := resourceExternalIDOf(principal)
	if deviceID == "" {
		return nil, uhttp.WrapErrors(codes.InvalidArgument, fmt.Sprintf("device principal %s has no external id", principal.Id.Resource))
	}

	if !deviceAIDPattern.MatchString(deviceID) {
		return nil, uhttp.WrapErrors(codes.InvalidArgument, fmt.Sprintf("device principal external id %q is not a CrowdStrike AID (32 hex chars)", deviceID))
	}

	groupID := grant.Entitlement.Resource.Id.Resource

	return h.performGroupAction(ctx, false, "remove-hosts", groupID, deviceID)
}

// buildPerformGroupActionBody constructs the PerformGroupAction request body.
// Contract per falconpy host_group.py perform_group_action: "ids: List of
// host group IDs to perform an action against"; action_parameters template
// [{"name": "filter", "value": <FQL>}]. Ids carries the HOST GROUP id; the
// filter selects the device. Idempotent upstream: duplicate add returns 200
// or 409 (mapped in performGroupAction), mirroring user.go's
// alreadyExists := err != nil && isConflictError(err) idiom.
func buildPerformGroupActionBody(groupID, deviceID string) *models.MsaEntityActionRequestV2 {
	return &models.MsaEntityActionRequestV2{
		Ids: []string{groupID},
		ActionParameters: []*models.MsaspecActionParameter{
			{Name: conv.Pointer("filter"), Value: conv.Pointer(fmt.Sprintf("device_id:'%s'", deviceID))},
		},
	}
}

// performGroupAction calls PerformGroupAction add-hosts/remove-hosts for one
// device against one host group and maps idempotent error shapes:
// conflict on grant → GrantAlreadyExists (duplicate add is a no-op success,
// citing user.go's alreadyExists := err != nil && isConflictError(err));
// not-found or conflict on revoke → already-revoked success (the API returns
// no annotations on the error path, so nil, nil is correct there). A not-found
// on GRANT is never mapped: a 404 on add-hosts means the group (or the API
// surface) is gone, and returning success would record membership that does
// not exist upstream — the error propagates via wrapCrowdStrikeError. A 2xx
// payload is also inspected for in-band per-entity Errors
// (models.HostGroupsRespV1.Errors); any in-band error fails closed the same way.
func (h *hostGroupResourceType) performGroupAction(ctx context.Context, isGrant bool, actionName, groupID, deviceID string) (annotations.Annotations, error) {
	resp, err := h.client.PerformGroupAction(&host_group.PerformGroupActionParams{
		ActionName:           actionName,
		DisableHostnameCheck: conv.Pointer(true), // params-struct field, NOT body (vendored perform_group_action_parameters.go)
		Body:                 buildPerformGroupActionBody(groupID, deviceID),
		Context:              ctx,
	})
	if err != nil {
		if !isGrant && isNotFoundError(err) {
			return nil, nil // already-revoked success; no annos exist on the error path
		}
		if isConflictError(err) {
			if isGrant {
				return annotations.New(&v2.GrantAlreadyExists{}), nil // duplicate-add idempotency
			}
			return nil, nil // duplicate-remove: already-revoked success
		}
		return nil, wrapCrowdStrikeError(err, fmt.Sprintf("host group %s: failed to perform group action", actionName))
	}

	// A 2xx response can still carry per-entity failures in the payload's
	// in-band Errors array (models.HostGroupsRespV1.Errors); treat any as an
	// error so a failed add/remove is never recorded as success.
	if resp.Payload != nil {
		for _, apiErr := range resp.Payload.Errors {
			if apiErr == nil {
				continue
			}
			return nil, wrapCrowdStrikeError(
				fmt.Errorf("in-band error (code %d): %s", conv.Value(apiErr.Code), conv.Value(apiErr.Message)),
				fmt.Sprintf("host group %s: failed to perform group action", actionName),
			)
		}
	}

	return WithRateLimitAnnotations(NewRateLimitInfo(resp.XRateLimitLimit, resp.XRateLimitRemaining)), nil
}
