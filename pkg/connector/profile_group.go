package connector

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	ent "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	"github.com/conductorone/baton-sdk/pkg/types/grant"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-sdk/pkg/uhttp"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	profileGroupMembership = "member"

	profileGroupActionAddUsers    = "add_users"
	profileGroupActionRemoveUsers = "remove_users"
)

type profileGroupDetails struct {
	ID          string                            `json:"id"`
	Name        string                            `json:"name"`
	Description string                            `json:"description"`
	Assignments map[string]profileGroupAssignment `json:"assignments"`
}

type profileGroupAssignment struct {
	RoleIDs      []string            `json:"role_ids"`
	UserGroupIDs []string            `json:"user_group_ids"`
	FgaObjectIDs map[string][]string `json:"fga_object_ids"`
}

type profileGroupEntitiesResponse struct {
	Resources []profileGroupDetails `json:"resources"`
}

type profileGroupMembersResponse struct {
	Resources []struct {
		GroupID   string   `json:"group_id"`
		UserUUIDs []string `json:"user_uuids"`
	} `json:"resources"`
}

type profileGroupClient struct {
	httpClient *uhttp.BaseHttpClient
	host       string
}

func (c *profileGroupClient) do(ctx context.Context, method, path string, query url.Values, body any, out any) (RateLimitInfo, error) {
	return c.doWithErrorBody(ctx, method, path, query, body, out, &crowdStrikeErrorBody{})
}

func (c *profileGroupClient) doWithErrorBody(ctx context.Context, method, path string, query url.Values, body any, out any, errBody *crowdStrikeErrorBody) (RateLimitInfo, error) {
	u := url.URL{Scheme: "https", Host: c.host, Path: path, RawQuery: query.Encode()}

	reqOpts := []uhttp.RequestOption{uhttp.WithAcceptJSONHeader()}
	if body != nil {
		reqOpts = append(reqOpts, uhttp.WithJSONBody(body))
	}

	req, err := c.httpClient.NewRequest(ctx, method, &u, reqOpts...)
	if err != nil {
		return RateLimitInfo{}, fmt.Errorf("failed to build request for %s: %w", path, err)
	}

	doOpts := []uhttp.DoOption{uhttp.WithErrorResponse(errBody)}
	if out != nil {
		doOpts = append(doOpts, uhttp.WithJSONResponse(out))
	}

	resp, err := c.httpClient.Do(req, doOpts...)
	if resp == nil {
		return RateLimitInfo{}, err
	}
	defer resp.Body.Close()

	return extractRateLimitInfo(resp), err
}

func (c *profileGroupClient) listIDs(ctx context.Context, offset, limit int64) (*models.MsaspecQueryResponse, RateLimitInfo, error) {
	q := url.Values{}
	q.Set("limit", strconv.FormatInt(limit, 10))
	q.Set("offset", strconv.FormatInt(offset, 10))

	var out models.MsaspecQueryResponse
	rl, err := c.do(ctx, http.MethodGet, "/user-management/queries/groups/v1", q, nil, &out)
	if err != nil {
		return nil, rl, err
	}

	return &out, rl, nil
}

func (c *profileGroupClient) getDetails(ctx context.Context, ids []string) ([]profileGroupDetails, RateLimitInfo, error) {
	var out profileGroupEntitiesResponse
	rl, err := c.do(ctx, http.MethodPost, "/user-management/entities/groups/GET/v1", nil, &models.MsaspecIdsRequest{Ids: ids}, &out)
	if err != nil {
		return nil, rl, err
	}

	return out.Resources, rl, nil
}

// getMembers calls POST /user-management/entities/group-users/GET/v1, which
// returns every member in one response. A 404 whose error names the group id
// means the group was deleted; a missing scope is a 403, so any other 404 is
// returned as Unknown.
func (c *profileGroupClient) getMembers(ctx context.Context, groupID string) ([]string, RateLimitInfo, error) {
	var out profileGroupMembersResponse
	errBody := &crowdStrikeErrorBody{}
	rl, err := c.doWithErrorBody(ctx, http.MethodPost, "/user-management/entities/group-users/GET/v1", nil, &models.MsaspecIdsRequest{Ids: []string{groupID}}, &out, errBody)
	if err != nil {
		if status.Code(err) == codes.NotFound && !errBody.namesID(groupID) {
			return nil, rl, uhttp.WrapErrors(codes.Unknown, fmt.Sprintf("unexpected 404 reading members of profile group %s", groupID), err)
		}
		return nil, rl, err
	}

	for _, entry := range out.Resources {
		if entry.GroupID == groupID {
			return entry.UserUUIDs, rl, nil
		}
	}

	return nil, rl, fmt.Errorf("profile group %s missing from members response", groupID)
}

func (c *profileGroupClient) changeMembership(ctx context.Context, action, groupID, userUUID string) (RateLimitInfo, error) {
	q := url.Values{}
	q.Set("action_name", action)

	userParam := "user_uuid"
	body := &models.MsaEntityActionRequestV2{
		Ids: []string{groupID},
		ActionParameters: []*models.MsaspecActionParameter{
			{Name: &userParam, Value: &userUUID},
		},
	}

	return c.do(ctx, http.MethodPost, "/user-management/entities/group-users-actions/v1", q, body, nil)
}

// classifyProfileGroupError maps CrowdStrike's 400 for a missing profile group
// to NotFound and gives a missing user a clearer InvalidArgument message.
func classifyProfileGroupError(err error, operation string) error {
	msg := strings.ToLower(err.Error())
	badRequest := status.Code(err) == codes.InvalidArgument

	switch {
	case badRequest && strings.Contains(msg, "no profile group found"):
		return uhttp.WrapErrors(codes.NotFound, fmt.Sprintf("baton-crowdstrike: %s: profile group not found", operation), err)
	case badRequest && strings.Contains(msg, "invalid user id"):
		return uhttp.WrapErrors(codes.InvalidArgument, fmt.Sprintf("baton-crowdstrike: %s: user does not exist in CrowdStrike", operation), err)
	default:
		return fmt.Errorf("baton-crowdstrike: %s: %w", operation, err)
	}
}

// syncReadError keeps a 404 on a sync read from reaching the SDK as NotFound,
// which it would treat as an empty result.
func syncReadError(err error, operation string) error {
	if status.Code(err) == codes.NotFound {
		return uhttp.WrapErrors(codes.PermissionDenied, fmt.Sprintf("baton-crowdstrike: %s", operation), err)
	}
	return fmt.Errorf("baton-crowdstrike: %s: %w", operation, err)
}

type profileGroupResourceType struct {
	resourceType *v2.ResourceType
	client       *profileGroupClient
}

func (p *profileGroupResourceType) ResourceType(_ context.Context) *v2.ResourceType {
	return p.resourceType
}

func profileGroupResource(group *profileGroupDetails) (*v2.Resource, error) {
	var roleIDs, hostGroupIDs, userGroupIDs []string

	cids := make([]string, 0, len(group.Assignments))
	for cid := range group.Assignments {
		cids = append(cids, cid)
	}
	sort.Strings(cids)

	for _, cid := range cids {
		a := group.Assignments[cid]
		roleIDs = append(roleIDs, a.RoleIDs...)
		hostGroupIDs = append(hostGroupIDs, a.FgaObjectIDs["host_group"]...)
		userGroupIDs = append(userGroupIDs, a.UserGroupIDs...)
	}

	profile := map[string]any{
		"profile_group_id":   group.ID,
		"profile_group_name": group.Name,
		"description":        group.Description,
		"role_ids":           strings.Join(roleIDs, ", "),
		"host_group_ids":     strings.Join(hostGroupIDs, ", "),
		"user_group_ids":     strings.Join(userGroupIDs, ", "),
	}

	return rs.NewGroupResource(
		group.Name,
		resourceTypeProfileGroup,
		group.ID,
		nil,
		rs.WithResourceProfile(profile),
		rs.WithDescription(group.Description),
	)
}

func (p *profileGroupResourceType) List(ctx context.Context, _ *v2.ResourceId, opts rs.SyncOpAttrs) ([]*v2.Resource, *rs.SyncOpResults, error) {
	bag, offset, err := parsePageToken(opts.PageToken.Token, &v2.ResourceId{ResourceType: resourceTypeProfileGroup.Id})
	if err != nil {
		return nil, nil, fmt.Errorf("baton-crowdstrike: profile group list: %w", err)
	}

	ids, idsRL, err := p.client.listIDs(ctx, offset, ResourcesPageSize)
	if err != nil {
		return nil, nil, syncReadError(err, "profile group list: failed to query group ids")
	}

	if len(ids.Resources) == 0 {
		return nil, &rs.SyncOpResults{Annotations: WithRateLimitAnnotations(idsRL)}, nil
	}

	details, detailsRL, err := p.client.getDetails(ctx, ids.Resources)
	if err != nil {
		return nil, nil, syncReadError(err, "profile group list: failed to retrieve group details")
	}

	rv := make([]*v2.Resource, 0, len(details))
	for i := range details {
		r, err := profileGroupResource(&details[i])
		if err != nil {
			return nil, nil, fmt.Errorf("baton-crowdstrike: failed to create profile group resource: %w", err)
		}
		rv = append(rv, r)
	}

	annos := WithRateLimitAnnotations(worseRateLimit(idsRL, detailsRL))

	next := offset + int64(len(ids.Resources))
	lastPage := int64(len(ids.Resources)) < ResourcesPageSize
	if ids.Meta != nil && ids.Meta.Pagination != nil && ids.Meta.Pagination.Total != nil {
		lastPage = next >= *ids.Meta.Pagination.Total
	}
	if lastPage {
		return rv, &rs.SyncOpResults{Annotations: annos}, nil
	}

	nextPage, err := handleNextPage(bag, next)
	if err != nil {
		return nil, nil, fmt.Errorf("baton-crowdstrike: profile group list: %w", err)
	}

	return rv, &rs.SyncOpResults{NextPageToken: nextPage, Annotations: annos}, nil
}

func (p *profileGroupResourceType) Entitlements(_ context.Context, _ *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Entitlement, *rs.SyncOpResults, error) {
	return nil, nil, nil
}

// StaticEntitlements leaves the display name empty so the SDK fills in each
// group's own name (pkg/sync/ledger_static_materialization.go).
func (p *profileGroupResourceType) StaticEntitlements(_ context.Context, _ rs.SyncOpAttrs) ([]*v2.Entitlement, *rs.SyncOpResults, error) {
	return []*v2.Entitlement{
		ent.NewAssignmentEntitlement(
			nil,
			profileGroupMembership,
			ent.WithDisplayName(""),
			ent.WithGrantableTo(resourceTypeUser),
		),
	}, nil, nil
}

func (p *profileGroupResourceType) Grants(ctx context.Context, resource *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
	members, rl, err := p.client.getMembers(ctx, resource.Id.Resource)
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return nil, nil, fmt.Errorf("baton-crowdstrike: profile group grants: profile group %s no longer exists: %w", resource.Id.Resource, err)
		}
		return nil, nil, syncReadError(err, "profile group grants: failed to read group members")
	}

	rv := make([]*v2.Grant, 0, len(members))
	for _, uuid := range members {
		userID, err := rs.NewResourceID(resourceTypeUser, uuid)
		if err != nil {
			return nil, nil, fmt.Errorf("baton-crowdstrike: profile group grants: failed to create user resource id: %w", err)
		}
		rv = append(rv, grant.NewGrant(resource, profileGroupMembership, userID))
	}

	return rv, &rs.SyncOpResults{Annotations: WithRateLimitAnnotations(rl)}, nil
}

func (p *profileGroupResourceType) Grant(ctx context.Context, principal *v2.Resource, entitlement *v2.Entitlement) (annotations.Annotations, error) {
	if principal.Id.ResourceType != resourceTypeUser.Id {
		ctxzap.Extract(ctx).Debug(
			"crowdstrike-connector grant: only users can be granted profile group membership",
			zap.String("principal_id", principal.Id.Resource),
			zap.String("principal_type", principal.Id.ResourceType),
		)

		return nil, uhttp.WrapErrors(codes.InvalidArgument, "baton-crowdstrike: grant: only users can be granted profile group membership")
	}

	return p.setMembership(ctx, principal.Id.Resource, entitlement.Resource.Id.Resource, true)
}

func (p *profileGroupResourceType) Revoke(ctx context.Context, g *v2.Grant) (annotations.Annotations, error) {
	principal := g.Principal
	if principal.Id.ResourceType != resourceTypeUser.Id {
		ctxzap.Extract(ctx).Debug(
			"crowdstrike-connector revoke: only users can have profile group membership revoked",
			zap.String("principal_id", principal.Id.Resource),
			zap.String("principal_type", principal.Id.ResourceType),
		)

		return nil, uhttp.WrapErrors(codes.InvalidArgument, "baton-crowdstrike: revoke: only users can have profile group membership revoked")
	}

	return p.setMembership(ctx, principal.Id.Resource, g.Entitlement.Resource.Id.Resource, false)
}

// setMembership adds or removes a user and verifies the result by re-reading
// the members: the action endpoint answers 200 even when it changed nothing,
// so the response alone is not proof.
func (p *profileGroupResourceType) setMembership(ctx context.Context, userUUID, groupID string, add bool) (annotations.Annotations, error) {
	verb, action := "revoke", profileGroupActionRemoveUsers
	if add {
		verb, action = "grant", profileGroupActionAddUsers
	}

	members, rl, err := p.client.getMembers(ctx, groupID)
	if err != nil {
		err = classifyProfileGroupError(err, fmt.Sprintf("%s: failed to read group members", verb))
		if !add && status.Code(err) == codes.NotFound {
			return annotations.New(&v2.GrantAlreadyRevoked{}), nil
		}
		return nil, err
	}

	if slices.Contains(members, userUUID) == add {
		annos := WithRateLimitAnnotations(rl)
		if add {
			annos.Update(&v2.GrantAlreadyExists{})
		} else {
			annos.Update(&v2.GrantAlreadyRevoked{})
		}
		return annos, nil
	}

	actionRL, err := p.client.changeMembership(ctx, action, groupID, userUUID)
	if err != nil {
		return nil, classifyProfileGroupError(err, fmt.Sprintf("%s: failed to change profile group membership", verb))
	}
	rl = worseRateLimit(rl, actionRL)

	members, verifyRL, err := p.client.getMembers(ctx, groupID)
	if err != nil {
		return nil, classifyProfileGroupError(err, fmt.Sprintf("%s: failed to verify group members", verb))
	}
	rl = worseRateLimit(rl, verifyRL)

	if slices.Contains(members, userUUID) != add {
		return nil, uhttp.WrapErrors(
			codes.Unknown,
			fmt.Sprintf("baton-crowdstrike: %s: CrowdStrike accepted the request but user %s membership in profile group %s did not change", verb, userUUID, groupID),
		)
	}

	return WithRateLimitAnnotations(rl), nil
}

func profileGroupBuilder(httpClient *uhttp.BaseHttpClient, host string) *profileGroupResourceType {
	return &profileGroupResourceType{
		resourceType: resourceTypeProfileGroup,
		client:       &profileGroupClient{httpClient: httpClient, host: host},
	}
}
