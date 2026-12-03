package connector

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/conductorone/baton-sdk/pkg/pagination"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	codes "google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/crowdstrike/gofalcon/falcon/client/host_group"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// int32Checked converts a page-size int64 to int32 with an explicit bounds
// check (gosec G115); tests only ever use the small ResourcesPageSize value.
func int32Checked(v int64) int32 {
	if v < math.MinInt32 || v > math.MaxInt32 {
		panic("int32Checked: out of int32 range")
	}
	return int32(v)
}

type fakeHostGroupClient struct {
	combinedGroups     *host_group.QueryCombinedHostGroupsOK
	combinedGroupsErr  error
	members            *host_group.QueryCombinedGroupMembersOK
	membersErr         error
	actionParams       *host_group.PerformGroupActionParams
	actionErr          error
	actionPayload      *models.HostGroupsRespV1
	actionCalls        int
	memberCalls        int
	combinedGroupCalls int

	combinedGroupsParams *host_group.QueryCombinedHostGroupsParams
	membersParams        *host_group.QueryCombinedGroupMembersParams
}

func (f *fakeHostGroupClient) QueryCombinedHostGroups(params *host_group.QueryCombinedHostGroupsParams, opts ...host_group.ClientOption) (*host_group.QueryCombinedHostGroupsOK, error) {
	f.combinedGroupCalls++
	f.combinedGroupsParams = params
	return f.combinedGroups, f.combinedGroupsErr
}

func (f *fakeHostGroupClient) QueryCombinedGroupMembers(params *host_group.QueryCombinedGroupMembersParams, opts ...host_group.ClientOption) (*host_group.QueryCombinedGroupMembersOK, error) {
	f.memberCalls++
	f.membersParams = params
	return f.members, f.membersErr
}

func (f *fakeHostGroupClient) PerformGroupAction(params *host_group.PerformGroupActionParams, opts ...host_group.ClientOption) (*host_group.PerformGroupActionOK, error) {
	f.actionCalls++
	f.actionParams = params
	if f.actionErr != nil {
		return nil, f.actionErr
	}
	ok := host_group.NewPerformGroupActionOK()
	ok.Payload = f.actionPayload
	return ok, nil
}

// hgPayload builds a combined-host-groups response with NO meta block,
// exercising the Payload.Meta == nil pagination tail.
func hgPayload(hgs ...*models.HostGroupsHostGroupV1) *host_group.QueryCombinedHostGroupsOK {
	ok := host_group.NewQueryCombinedHostGroupsOK()
	ok.Payload = &models.HostGroupsRespV1{Resources: hgs}
	return ok
}

func hgMembersPayload(devs ...*models.DeviceDevice) *host_group.QueryCombinedGroupMembersOK {
	ok := host_group.NewQueryCombinedGroupMembersOK()
	ok.Payload = &models.HostGroupsMembersRespV1{Resources: devs, Meta: &models.MsaMetaInfo{}}
	return ok
}

// validAID is a well-formed CrowdStrike AID (32 hex chars) used as a device
// principal external id in tests.
const validAID = "0123456789abcdef0123456789abcdef"

func devicePrincipal(id string) *v2.Resource {
	return resourceExternalID(
		v2.Resource_builder{
			Id: v2.ResourceId_builder{ResourceType: resourceTypeDevice.Id, Resource: id}.Build(),
		}.Build(),
		id,
	)
}

func hgEntitlement(groupID string) *v2.Entitlement {
	return v2.Entitlement_builder{
		Resource: v2.Resource_builder{Id: v2.ResourceId_builder{ResourceType: resourceTypeHostGroup.Id, Resource: groupID}.Build()}.Build(),
	}.Build()
}

func TestHostGroupResource_Mapping(t *testing.T) {
	gid, name, desc := "g1", "web-servers", "web group"

	hg := &models.HostGroupsHostGroupV1{ID: &gid, Name: &name, Description: &desc, GroupType: "static"}
	res, err := hostGroupResource(hg)
	if err != nil {
		t.Fatalf("valid host group: %v", err)
	}
	if res.Id.Resource != "g1" {
		t.Errorf("resource id = %q, want g1", res.Id.Resource)
	}
	if ext := resourceExternalIDOf(res); ext != "g1" {
		t.Errorf("external id = %q, want g1", ext)
	}
	if res.DisplayName != "web-servers" {
		t.Errorf("display name = %q, want web-servers", res.DisplayName)
	}
	if res.Id.ResourceType != "host_group" {
		t.Errorf("resource type = %q, want host_group", res.Id.ResourceType)
	}

	nameless := &models.HostGroupsHostGroupV1{ID: &gid, GroupType: "static"}
	res, err = hostGroupResource(nameless)
	if err != nil {
		t.Fatalf("nil-name host group: %v", err)
	}
	if res.DisplayName != "Unknown" {
		t.Errorf("nil-name display name = %q, want Unknown", res.DisplayName)
	}

	if _, err := hostGroupResource(&models.HostGroupsHostGroupV1{}); err == nil || !strings.Contains(err.Error(), "missing id") {
		t.Errorf("nil-id host group: want 'missing id' error, got %v", err)
	}
}

// TestBuildPerformGroupActionBody pins the PerformGroupAction body per
// falconpy host_group.py perform_group_action: ids carries the HOST GROUP id
// and the filter action parameter selects the device by device_id FQL.
func TestBuildPerformGroupActionBody(t *testing.T) {
	body := buildPerformGroupActionBody("g1", validAID)

	if len(body.Ids) != 1 || body.Ids[0] != "g1" {
		t.Errorf("Ids = %v, want [g1]", body.Ids)
	}
	if len(body.ActionParameters) != 1 {
		t.Fatalf("ActionParameters length = %d, want 1", len(body.ActionParameters))
	}
	if got := body.ActionParameters[0].Name; got == nil || *got != "filter" {
		t.Errorf("ActionParameters[0].Name = %v, want filter", got)
	}
	if got := body.ActionParameters[0].Value; got == nil || *got != "device_id:'"+validAID+"'" {
		t.Errorf("ActionParameters[0].Value = %v, want device_id:'"+validAID+"'", got)
	}
}

func TestHostGroup_Grant_PerformGroupActionParams(t *testing.T) {
	fake := &fakeHostGroupClient{}
	h := &hostGroupResourceType{resourceType: resourceTypeHostGroup, client: fake}

	annos, err := h.Grant(context.Background(), devicePrincipal(validAID), hgEntitlement("g1"))
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	if annos == nil {
		t.Error("grant: want rate-limit annotations, got nil")
	}

	if fake.actionParams == nil {
		t.Fatal("grant: no upstream PerformGroupAction call recorded")
	}
	if fake.actionParams.ActionName != "add-hosts" {
		t.Errorf("ActionName = %q, want add-hosts", fake.actionParams.ActionName)
	}
	if fake.actionParams.DisableHostnameCheck == nil || !*fake.actionParams.DisableHostnameCheck {
		t.Errorf("DisableHostnameCheck = %v, want true", fake.actionParams.DisableHostnameCheck)
	}
	body := fake.actionParams.Body
	if body == nil || len(body.Ids) != 1 || body.Ids[0] != "g1" {
		t.Errorf("Body.Ids = %v, want [g1]", body)
	}
	if len(body.ActionParameters) != 1 || *body.ActionParameters[0].Value != "device_id:'"+validAID+"'" {
		t.Errorf("Body.ActionParameters = %v, want filter device_id:'"+validAID+"'", body.ActionParameters)
	}

	// Conflict on duplicate add maps to GrantAlreadyExists, nil error.
	h.client = &fakeHostGroupClient{actionErr: errors.New("409 conflict")}
	annos, err = h.Grant(context.Background(), devicePrincipal(validAID), hgEntitlement("g1"))
	if err != nil {
		t.Fatalf("conflict grant: %v", err)
	}
	found := false
	for _, a := range annos {
		if a.MessageIs(&v2.GrantAlreadyExists{}) {
			found = true
		}
	}
	if !found {
		t.Errorf("conflict grant: want GrantAlreadyExists annotation, got %v", annos)
	}
}

func TestHostGroup_GrantRevoke_Guards(t *testing.T) {
	fake := &fakeHostGroupClient{}
	h := &hostGroupResourceType{resourceType: resourceTypeHostGroup, client: fake}

	userPrincipal := v2.Resource_builder{
		Id: v2.ResourceId_builder{ResourceType: resourceTypeUser.Id, Resource: "u1"}.Build(),
	}.Build()

	if _, err := h.Grant(context.Background(), userPrincipal, hgEntitlement("g1")); err == nil {
		t.Error("grant with user principal: want InvalidArgument error, got nil")
	} else if status.Code(err) != codes.InvalidArgument {
		t.Errorf("grant with user principal: code = %s, want InvalidArgument", status.Code(err))
	}
	if fake.actionCalls != 0 {
		t.Errorf("grant with user principal: %d upstream calls, want 0", fake.actionCalls)
	}

	noExternal := v2.Resource_builder{
		Id: v2.ResourceId_builder{ResourceType: resourceTypeDevice.Id, Resource: "d1"}.Build(),
	}.Build()
	if _, err := h.Grant(context.Background(), noExternal, hgEntitlement("g1")); err == nil || !strings.Contains(err.Error(), "external id") {
		t.Errorf("grant with nil external id: want 'external id' error, got %v", err)
	} else if status.Code(err) != codes.InvalidArgument {
		t.Errorf("grant with nil external id: code = %s, want InvalidArgument", status.Code(err))
	}
	if fake.actionCalls != 0 {
		t.Errorf("grant with nil external id: %d upstream calls, want 0", fake.actionCalls)
	}

	if _, err := h.Revoke(context.Background(), v2.Grant_builder{
		Principal:   userPrincipal,
		Entitlement: hgEntitlement("g1"),
	}.Build()); err == nil {
		t.Error("revoke with user principal: want InvalidArgument error, got nil")
	} else if status.Code(err) != codes.InvalidArgument {
		t.Errorf("revoke with user principal: code = %s, want InvalidArgument", status.Code(err))
	}
	if fake.actionCalls != 0 {
		t.Errorf("revoke with user principal: %d upstream calls, want 0", fake.actionCalls)
	}

	grantNoExternal := v2.Grant_builder{Principal: noExternal, Entitlement: hgEntitlement("g1")}.Build()
	if _, err := h.Revoke(context.Background(), grantNoExternal); err == nil || !strings.Contains(err.Error(), "external id") {
		t.Errorf("revoke with nil external id: want 'external id' error, got %v", err)
	} else if status.Code(err) != codes.InvalidArgument {
		t.Errorf("revoke with nil external id: code = %s, want InvalidArgument", status.Code(err))
	}
	if fake.actionCalls != 0 {
		t.Errorf("revoke with nil external id: %d upstream calls, want 0", fake.actionCalls)
	}
}

// TestHostGroup_GrantRevoke_AIDValidation pins that a device principal whose
// external id is not a 32-hex CrowdStrike AID is rejected with InvalidArgument
// BEFORE any upstream call: the id is interpolated into a device_id FQL filter
// by buildPerformGroupActionBody, so an unvalidated value could change which
// hosts add-hosts/remove-hosts selects.
func TestHostGroup_GrantRevoke_AIDValidation(t *testing.T) {
	fake := &fakeHostGroupClient{}
	h := &hostGroupResourceType{resourceType: resourceTypeHostGroup, client: fake}

	badAID := devicePrincipal(`abc'; device_id:'9999`)

	if _, err := h.Grant(context.Background(), badAID, hgEntitlement("g1")); err == nil || !strings.Contains(err.Error(), "not a CrowdStrike AID") {
		t.Errorf("grant with non-AID device id: want 'not a CrowdStrike AID' error, got %v", err)
	} else if status.Code(err) != codes.InvalidArgument {
		t.Errorf("grant with non-AID device id: code = %s, want InvalidArgument", status.Code(err))
	}
	if fake.actionCalls != 0 {
		t.Errorf("grant with non-AID device id: %d upstream calls, want 0", fake.actionCalls)
	}

	if _, err := h.Revoke(context.Background(), v2.Grant_builder{
		Principal:   badAID,
		Entitlement: hgEntitlement("g1"),
	}.Build()); err == nil || !strings.Contains(err.Error(), "not a CrowdStrike AID") {
		t.Errorf("revoke with non-AID device id: want 'not a CrowdStrike AID' error, got %v", err)
	} else if status.Code(err) != codes.InvalidArgument {
		t.Errorf("revoke with non-AID device id: code = %s, want InvalidArgument", status.Code(err))
	}
	if fake.actionCalls != 0 {
		t.Errorf("revoke with non-AID device id: %d upstream calls, want 0", fake.actionCalls)
	}

	// A 32-char non-hex id is also rejected.
	if _, err := h.Grant(context.Background(), devicePrincipal("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"), hgEntitlement("g1")); err == nil || status.Code(err) != codes.InvalidArgument {
		t.Errorf("grant with non-hex 32-char id: want InvalidArgument, got %v", err)
	}
}

func TestHostGroup_Revoke_NotFound(t *testing.T) {
	fake := &fakeHostGroupClient{actionErr: errors.New("404 not found")}
	h := &hostGroupResourceType{resourceType: resourceTypeHostGroup, client: fake}
	h.client = fake

	annos, err := h.Revoke(context.Background(), v2.Grant_builder{
		Principal:   devicePrincipal(validAID),
		Entitlement: hgEntitlement("g1"),
	}.Build())
	if err != nil {
		t.Fatalf("revoke not-found: %v", err)
	}
	if len(annos) != 0 {
		t.Errorf("revoke not-found: want nil annotations, got %v", annos)
	}
}

func TestHostGroup_Grants_MemberPaginationAndErrors(t *testing.T) {
	// Member with nil DeviceID is an error, never a skip.
	h := &hostGroupResourceType{resourceType: resourceTypeHostGroup, client: &fakeHostGroupClient{members: hgMembersPayload(&models.DeviceDevice{})}}

	res := v2.Resource_builder{
		Id: v2.ResourceId_builder{ResourceType: resourceTypeHostGroup.Id, Resource: "g1"}.Build(),
	}.Build()

	if _, _, err := h.Grants(context.Background(), res, rs.SyncOpAttrs{}); err == nil || !strings.Contains(err.Error(), "no device id") {
		t.Errorf("nil device id member: want error, got %v", err)
	}

	// Valid members become one device grant per member.
	d1, d2 := "d1", "d2"
	h.client = &fakeHostGroupClient{members: hgMembersPayload(
		&models.DeviceDevice{DeviceID: &d1},
		&models.DeviceDevice{DeviceID: &d2},
	)}

	grants, results, err := h.Grants(context.Background(), res, rs.SyncOpAttrs{})
	if err != nil {
		t.Fatalf("grants: %v", err)
	}
	if len(grants) != 2 {
		t.Fatalf("grants count = %d, want 2", len(grants))
	}
	for i, want := range []string{"d1", "d2"} {
		g := grants[i]
		if !strings.Contains(g.Entitlement.GetId(), "member") {
			t.Errorf("grants[%d] entitlement id = %q, want member entitlement", i, g.Entitlement.GetId())
		}
		if g.Principal.Id.ResourceType != resourceTypeDevice.Id {
			t.Errorf("grants[%d] principal type = %q, want device", i, g.Principal.Id.ResourceType)
		}
		if g.Principal.Id.Resource != want {
			t.Errorf("grants[%d] principal id = %q, want %s", i, g.Principal.Id.Resource, want)
		}
	}
	if results == nil {
		t.Error("grants: want non-nil SyncOpResults")
	}
	if results.NextPageToken != "" {
		t.Errorf("grants nil pagination: NextPageToken = %q, want empty", results.NextPageToken)
	}
}

func TestPagination_Tokens(t *testing.T) {
	// host_group.List: Total > offset+page → non-empty token.
	paged := host_group.NewQueryCombinedHostGroupsOK()
	paged.Payload = &models.HostGroupsRespV1{
		Resources: []*models.HostGroupsHostGroupV1{{ID: new("g1")}},
		Meta:      &models.MsaMetaInfo{Pagination: &models.MsaPaging{Total: new(int64(120)), Limit: new(int32Checked(ResourcesPageSize)), Offset: new(int32(0))}},
	}
	h := &hostGroupResourceType{resourceType: resourceTypeHostGroup, client: &fakeHostGroupClient{combinedGroups: paged}}

	rv, results, err := h.List(context.Background(), nil, rs.SyncOpAttrs{})
	if err != nil {
		t.Fatalf("host group list: %v", err)
	}
	if len(rv) != 1 || results.NextPageToken == "" {
		t.Errorf("host group list first page: rv=%d token=%q, want resources and a token", len(rv), results.NextPageToken)
	}

	// LastPage() true → empty token.
	paged.Payload.Meta.Pagination = &models.MsaPaging{Total: new(int64(50)), Limit: new(int32Checked(ResourcesPageSize)), Offset: new(int32(0))}
	_, results, err = h.List(context.Background(), nil, rs.SyncOpAttrs{})
	if err != nil {
		t.Fatalf("host group list last page: %v", err)
	}
	if results.NextPageToken != "" {
		t.Errorf("host group list last page: token = %q, want empty", results.NextPageToken)
	}

	// Meta.Pagination nil → empty token.
	paged.Payload.Meta.Pagination = nil
	_, results, err = h.List(context.Background(), nil, rs.SyncOpAttrs{})
	if err != nil {
		t.Fatalf("host group list nil pagination: %v", err)
	}
	if results.NextPageToken != "" {
		t.Errorf("host group list nil pagination: token = %q, want empty", results.NextPageToken)
	}

	// host_group.Grants: paginated members → non-empty token.
	membersPaged := host_group.NewQueryCombinedGroupMembersOK()
	d1 := "d1"
	membersPaged.Payload = &models.HostGroupsMembersRespV1{
		Resources: []*models.DeviceDevice{{DeviceID: &d1}},
		Meta:      &models.MsaMetaInfo{Pagination: &models.MsaPaging{Total: new(int64(120)), Limit: new(int32Checked(ResourcesPageSize)), Offset: new(int32(0))}},
	}
	h.client = &fakeHostGroupClient{members: membersPaged}
	gres := v2.Resource_builder{
		Id: v2.ResourceId_builder{ResourceType: resourceTypeHostGroup.Id, Resource: "g1"}.Build(),
	}.Build()
	_, results, err = h.Grants(context.Background(), gres, rs.SyncOpAttrs{})
	if err != nil {
		t.Fatalf("host group grants: %v", err)
	}
	if results.NextPageToken == "" {
		t.Error("host group grants first page: want non-empty token")
	}

	membersPaged.Payload.Meta.Pagination = &models.MsaPaging{Total: new(int64(50)), Limit: new(int32Checked(ResourcesPageSize)), Offset: new(int32(0))}
	_, results, err = h.Grants(context.Background(), gres, rs.SyncOpAttrs{})
	if err != nil {
		t.Fatalf("host group grants last page: %v", err)
	}
	if results.NextPageToken != "" {
		t.Errorf("host group grants last page: token = %q, want empty", results.NextPageToken)
	}

	// device.List shares the same skeleton; see device_test.go for the
	// two-phase variant.
}

func TestHostGroup_Revoke_PerformGroupActionParams(t *testing.T) {
	fake := &fakeHostGroupClient{}
	h := &hostGroupResourceType{resourceType: resourceTypeHostGroup, client: fake}

	if _, err := h.Revoke(context.Background(), v2.Grant_builder{
		Principal:   devicePrincipal(validAID),
		Entitlement: hgEntitlement("g1"),
	}.Build()); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if fake.actionParams == nil {
		t.Fatal("revoke: no upstream PerformGroupAction call recorded")
	}
	if fake.actionParams.ActionName != "remove-hosts" {
		t.Errorf("ActionName = %q, want remove-hosts", fake.actionParams.ActionName)
	}
	if fake.actionParams.DisableHostnameCheck == nil || !*fake.actionParams.DisableHostnameCheck {
		t.Errorf("DisableHostnameCheck = %v, want true", fake.actionParams.DisableHostnameCheck)
	}
	body := fake.actionParams.Body
	if body == nil || len(body.Ids) != 1 || body.Ids[0] != "g1" {
		t.Errorf("Body.Ids = %v, want [g1]", body)
	}
	apid := func() *models.MsaspecActionParameter {
		if len(body.ActionParameters) != 1 {
			return nil
		}
		return body.ActionParameters[0]
	}()
	if apid == nil || apid.Name == nil || *apid.Name != "filter" || apid.Value == nil || *apid.Value != "device_id:'"+validAID+"'" {
		t.Errorf("Body.ActionParameters = %v, want filter device_id:'%s'", body.ActionParameters, validAID)
	}
}

// TestPagination_ResumeFromToken covers plan row 2's "parsePageToken from
// token" sub-row: a second call carrying the first page's NextPageToken must
// resume at offset == ResourcesPageSize, and host_group.Grants must keep
// addressing the same group by the direct ID param.
func TestPagination_ResumeFromToken(t *testing.T) {
	paged := host_group.NewQueryCombinedHostGroupsOK()
	gid := "g1"
	paged.Payload = &models.HostGroupsRespV1{
		Resources: []*models.HostGroupsHostGroupV1{{ID: &gid}},
		Meta:      &models.MsaMetaInfo{Pagination: &models.MsaPaging{Total: new(int64(120)), Limit: new(int32Checked(ResourcesPageSize)), Offset: new(int32(0))}},
	}
	fake := &fakeHostGroupClient{combinedGroups: paged}
	h := &hostGroupResourceType{resourceType: resourceTypeHostGroup, client: fake}

	_, results, err := h.List(context.Background(), nil, rs.SyncOpAttrs{})
	if err != nil {
		t.Fatalf("host group list first page: %v", err)
	}
	if fake.combinedGroupCalls != 1 {
		t.Errorf("host group list calls = %d, want 1", fake.combinedGroupCalls)
	}
	tok := results.NextPageToken
	if tok == "" {
		t.Fatal("host group list first page: want non-empty token")
	}

	_, _, err = h.List(context.Background(), nil, rs.SyncOpAttrs{PageToken: pagination.Token{Token: tok}})
	if err != nil {
		t.Fatalf("host group list resume: %v", err)
	}
	if fake.combinedGroupsParams == nil || fake.combinedGroupsParams.Offset == nil || *fake.combinedGroupsParams.Offset != ResourcesPageSize {
		t.Errorf("resume offset = %v, want %d", fake.combinedGroupsParams.Offset, ResourcesPageSize)
	}

	// Grants resume: same token mechanics on the member stream, direct ID param.
	members := host_group.NewQueryCombinedGroupMembersOK()
	d1 := "d1"
	members.Payload = &models.HostGroupsMembersRespV1{
		Resources: []*models.DeviceDevice{{DeviceID: &d1}},
		Meta:      &models.MsaMetaInfo{Pagination: &models.MsaPaging{Total: new(int64(120)), Limit: new(int32Checked(ResourcesPageSize)), Offset: new(int32(0))}},
	}
	fake = &fakeHostGroupClient{members: members}
	h.client = fake

	res := v2.Resource_builder{
		Id: v2.ResourceId_builder{ResourceType: resourceTypeHostGroup.Id, Resource: "g1"}.Build(),
	}.Build()
	_, results, err = h.Grants(context.Background(), res, rs.SyncOpAttrs{})
	if err != nil {
		t.Fatalf("host group grants first page: %v", err)
	}
	_, _, err = h.Grants(context.Background(), res, rs.SyncOpAttrs{PageToken: pagination.Token{Token: results.NextPageToken}})
	if err != nil {
		t.Fatalf("host group grants resume: %v", err)
	}
	if fake.membersParams == nil {
		t.Fatal("grants resume: no members call recorded")
	}
	if fake.membersParams.ID == nil || *fake.membersParams.ID != "g1" {
		t.Errorf("grants resume: ID = %v, want direct param g1 (never an FQL filter)", fake.membersParams.ID)
	}
	if fake.membersParams.Offset == nil || *fake.membersParams.Offset != ResourcesPageSize {
		t.Errorf("grants resume offset = %v, want %d", fake.membersParams.Offset, ResourcesPageSize)
	}
	if fake.memberCalls != 2 {
		t.Errorf("grants member calls = %d, want 2 (first page + resume)", fake.memberCalls)
	}
}

// TestPagination_MetaNil covers the Payload.Meta == nil tail on host_group.List.
func TestPagination_MetaNil(t *testing.T) {
	h := &hostGroupResourceType{resourceType: resourceTypeHostGroup, client: &fakeHostGroupClient{combinedGroups: hgPayload(&models.HostGroupsHostGroupV1{ID: new("g1")})}}

	_, results, err := h.List(context.Background(), nil, rs.SyncOpAttrs{})
	if err != nil {
		t.Fatalf("host group list nil meta: %v", err)
	}
	if results.NextPageToken != "" {
		t.Errorf("host group list nil meta: token = %q, want empty", results.NextPageToken)
	}
}

// TestHostGroup_Grant_NotFound pins the amended fail-closed gate: a 404 on
// add-hosts is NOT idempotent success — the error propagates (Locked rule 1
// scopes 404→success to revoke only).
func TestHostGroup_Grant_NotFound(t *testing.T) {
	fake := &fakeHostGroupClient{actionErr: errors.New("404 not found")}
	h := &hostGroupResourceType{resourceType: resourceTypeHostGroup, client: fake}

	annos, err := h.Grant(context.Background(), devicePrincipal(validAID), hgEntitlement("g1"))
	if err == nil {
		t.Error("grant not-found: want error, got nil")
	}
	if len(annos) != 0 {
		t.Errorf("grant not-found: want no annotations, got %v", annos)
	}
}

// TestHostGroup_Revoke_Conflict pins the duplicate-remove arm: 409 on
// remove-hosts is already-revoked success (nil, nil).
func TestHostGroup_Revoke_Conflict(t *testing.T) {
	fake := &fakeHostGroupClient{actionErr: errors.New("409 conflict")}
	h := &hostGroupResourceType{resourceType: resourceTypeHostGroup, client: fake}

	annos, err := h.Revoke(context.Background(), v2.Grant_builder{
		Principal:   devicePrincipal(validAID),
		Entitlement: hgEntitlement("g1"),
	}.Build())
	if err != nil {
		t.Fatalf("revoke conflict: %v", err)
	}
	if len(annos) != 0 {
		t.Errorf("revoke conflict: want nil annotations, got %v", annos)
	}
}

// host_group's only grants are device memberships, so when device is excluded
// from the sync the grants pass is skipped (mirrors user.go's role guard).
func TestHostGroupResourceType_SkipAnnotation(t *testing.T) {
	inScope := hostGroupBuilder(nil, false).ResourceType(context.Background())
	if hasGuardAnno(inScope, &v2.SkipGrants{}) {
		t.Fatalf("device in scope: want no SkipGrants, got %v", inScope.GetAnnotations())
	}

	filtered := hostGroupBuilder(nil, true).ResourceType(context.Background())
	if !hasGuardAnno(filtered, &v2.SkipGrants{}) {
		t.Fatalf("device filtered: want SkipGrants, got %v", filtered.GetAnnotations())
	}

	if hasGuardAnno(resourceTypeHostGroup, &v2.SkipGrants{}) {
		t.Fatal("package-level resourceTypeHostGroup was mutated")
	}
}

func TestHostGroupResourceType_ZeroValueConnector_DoesNotSkipGrants(t *testing.T) {
	for _, s := range (&Connector{}).ResourceSyncers(context.Background()) {
		rt := s.ResourceType(context.Background())
		if rt.GetId() != resourceTypeHostGroup.GetId() {
			continue
		}
		if hasGuardAnno(rt, &v2.SkipGrants{}) {
			t.Fatal("zero-value Connector advertised SkipGrants")
		}
	}
}

// A 2xx PerformGroupAction payload that carries an in-band Errors entry must
// be treated as a failure, not as success.
func TestPerformGroupAction_InBandError(t *testing.T) {
	msg := "some hosts were not added"
	code := int32(404)
	fake := &fakeHostGroupClient{actionPayload: &models.HostGroupsRespV1{
		Errors: []*models.MsaAPIError{{Code: &code, Message: &msg}},
	}}
	h := &hostGroupResourceType{resourceType: resourceTypeHostGroup, client: fake}

	if _, err := h.Grant(context.Background(), devicePrincipal(validAID), hgEntitlement("g1")); err == nil {
		t.Fatal("in-band error payload: want error, got nil")
	}
}

func TestPerformGroupAction_CleanPayloadSuccess(t *testing.T) {
	fake := &fakeHostGroupClient{actionPayload: &models.HostGroupsRespV1{}}
	h := &hostGroupResourceType{resourceType: resourceTypeHostGroup, client: fake}

	if _, err := h.Grant(context.Background(), devicePrincipal(validAID), hgEntitlement("g1")); err != nil {
		t.Fatalf("clean payload: %v", err)
	}
}
